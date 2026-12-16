// A single live exchange over a separately connected and pinned owner stream.
use super::{
    Executable, current_uid, private_socket, protected_directory, remaining, retryable, same_file,
};
use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, UnixAddr, connect, getsockopt, socket,
    sockopt::PeerCredentials,
};
use serde::Deserialize;
use std::{
    fs::{self, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

const SETTINGS_NAME: &str = "trusted-owner.json";
const MAX_SETTINGS: u64 = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OwnerSettings {
    instance_id: String,
    workload_id: String,
    revision_id: String,
    payload_sha256: String,
    owner_pid: i32,
    owner_executable: PathBuf,
}

fn canonical_id(s: &str) -> bool {
    uuid::Uuid::parse_str(s).is_ok_and(|id| !id.is_nil() && id.to_string() == s)
}

fn private_settings(meta: &Metadata, uid: u32) -> bool {
    meta.is_file()
        && meta.uid() == uid
        && meta.mode() & 0o7777 == 0o600
        && meta.nlink() == 1
        && (1..=MAX_SETTINGS).contains(&meta.len())
}

impl OwnerSettings {
    fn read(installation: &Path) -> io::Result<Option<Self>> {
        let uid = current_uid()?;
        let path = installation.join(SETTINGS_NAME);
        let original = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        protected_directory(installation, uid)?;
        if !private_settings(&original, uid) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&path)?;
        let opened = file.metadata()?;
        if !same_file(&original, &opened) || !private_settings(&opened, uid) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Vec::new();
        (&file).take(MAX_SETTINGS + 1).read_to_end(&mut bytes)?;
        let after = file.metadata()?;
        let named = fs::symlink_metadata(&path)?;
        if bytes.len() as u64 != opened.len()
            || !private_settings(&after, uid)
            || !same_file(&named, &after)
            || after.ctime() != opened.ctime()
            || after.ctime_nsec() != opened.ctime_nsec()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let settings: Self =
            serde_json::from_slice(&bytes).map_err(|_| io::ErrorKind::InvalidData)?;
        if ![
            &settings.instance_id,
            &settings.workload_id,
            &settings.revision_id,
        ]
        .into_iter()
        .all(|s| canonical_id(s))
            || settings.payload_sha256.len() != 64
            || !settings
                .payload_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || settings.owner_pid <= 1
            || !settings.owner_executable.is_absolute()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(settings))
    }

    fn matches_witness(&self, bytes: &[u8]) -> bool {
        type Witness<'a> = (
            &'a str,
            &'a str,
            &'a str,
            &'a str,
            &'a str,
            &'a str,
            &'a str,
        );
        serde_json::from_slice::<Witness<'_>>(bytes).is_ok_and(
            |(instance, workload, revision, execution, attempt, trigger, digest)| {
                instance == self.instance_id
                    && workload == self.workload_id
                    && revision == self.revision_id
                    && canonical_id(execution)
                    && canonical_id(attempt)
                    && execution != attempt
                    && trigger == "SCHEDULE"
                    && digest == self.payload_sha256
            },
        )
    }
}

pub(crate) struct OwnerEndpoint {
    settings: OwnerSettings,
    route: PathBuf,
    route_pin: Metadata,
    proc_dir: fs::File,
    pin: Arc<Executable>,
}

impl OwnerEndpoint {
    pub(crate) fn load(installation: &Path) -> io::Result<Option<Arc<Self>>> {
        let Some(settings) = OwnerSettings::read(installation)? else {
            return Ok(None);
        };
        let route = installation.join("trusted-owner.sock");
        let uid = current_uid()?;
        let route_pin = private_socket(&route, uid)?;
        let pin = Arc::new(Executable::pin(&settings.owner_executable)?);
        let proc_dir = fs::File::open(format!("/proc/{}", settings.owner_pid))?;
        let endpoint = Arc::new(Self {
            settings,
            route,
            route_pin,
            proc_dir,
            pin,
        });
        endpoint.check_pins()?;
        Ok(Some(endpoint))
    }

    fn check_pins(&self) -> io::Result<()> {
        let uid = current_uid()?;
        let pid = self.settings.owner_pid;
        let proc = fs::metadata(format!("/proc/{pid}"))?;
        if !same_file(&self.proc_dir.metadata()?, &proc)
            || !self.pin.matches(pid, uid)?
            || !same_file(&self.route_pin, &private_socket(&self.route, uid)?)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    pub(crate) fn matches_witness(&self, witness: &[u8]) -> bool {
        self.settings.matches_witness(witness)
    }

    pub(crate) fn begin(
        self: &Arc<Self>,
        witness: &[u8],
        expires_at_us: i64,
        worker_pid: u32,
        deadline: Instant,
    ) -> io::Result<OwnerExchange> {
        if !self.matches_witness(witness) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.check_pins()?;
        if worker_pid <= 1 || i32::try_from(worker_pid).is_err() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if expires_at_us <= crate::now_us() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // Child retains its unchanged seven-field wire identity. Only the owner
        // gets the durable expiry and authenticated direct worker PID, and its
        // confirmation must echo all bytes.
        let identity: [String; 7] = serde_json::from_slice(witness)?;
        // A shared kernel clock carries the original local deadline, not a
        // restarted five-second allowance and not a movable wall clock.
        let raw = nix::time::ClockId::from_raw(nix::libc::CLOCK_MONOTONIC_RAW).now()?;
        let raw_ns = raw
            .tv_sec()
            .checked_mul(1_000_000_000)
            .and_then(|seconds| seconds.checked_add(raw.tv_nsec()))
            .ok_or(io::ErrorKind::InvalidData)?;
        let remaining = remaining(deadline)?;
        let cutoff_ns = raw_ns
            .checked_add(
                i64::try_from(remaining.as_nanos()).map_err(|_| io::ErrorKind::InvalidData)?,
            )
            .ok_or(io::ErrorKind::InvalidData)?;
        let owner_frame = serde_json::to_vec(&(identity, expires_at_us, worker_pid, cutoff_ns))?;
        let mut exchange = OwnerExchange::dial(
            &self.route,
            Arc::clone(&self.pin),
            self.settings.owner_pid,
            &owner_frame,
            deadline,
        )?;
        self.check_pins()?;
        exchange.endpoint = Some(Arc::clone(self));
        Ok(exchange)
    }
}

const MAX_WITNESS: usize = 1021;
const WITNESS_FRAME: u8 = 1;
const CONFIRM: u8 = 2;

pub(crate) struct OwnerExchange {
    stream: UnixStream,
    pin: Arc<Executable>,
    endpoint: Option<Arc<OwnerEndpoint>>,
    pid: i32,
    witness: Vec<u8>,
    sent: usize,
    confirmation: OwnerConfirmation,
    terminal: bool,
}

impl OwnerExchange {
    #[cfg(test)]
    pub(crate) fn connect_pinned(
        route: &Path,
        pin: Executable,
        pid: i32,
        witness: &[u8],
        deadline: Instant,
    ) -> io::Result<Self> {
        Self::dial(route, Arc::new(pin), pid, witness, deadline)
    }

    fn dial(
        route: &Path,
        pin: Arc<Executable>,
        pid: i32,
        witness: &[u8],
        deadline: Instant,
    ) -> io::Result<Self> {
        remaining(deadline)?;
        let uid = current_uid()?;
        protected_directory(route.parent().ok_or(io::ErrorKind::InvalidInput)?, uid)?;
        let original = private_socket(route, uid)?;
        let fd = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            None,
        )?;
        // A busy or asynchronous connection is not retried on this attempt.
        connect(fd.as_raw_fd(), &UnixAddr::new(route)?)?;
        if !same_file(&original, &private_socket(route, uid)?) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Self::from_connected(fd.into(), pin, pid, witness, deadline)
    }

    fn from_connected(
        stream: UnixStream,
        pin: impl Into<Arc<Executable>>,
        pid: i32,
        witness: &[u8],
        deadline: Instant,
    ) -> io::Result<Self> {
        remaining(deadline)?;
        let confirmation = OwnerConfirmation::new(witness, deadline)?;
        let mut frame = confirmation.frame.as_ref().unwrap().clone();
        frame[0] = WITNESS_FRAME;
        stream.set_nonblocking(true)?;
        let exchange = Self {
            stream,
            pin: pin.into(),
            endpoint: None,
            pid,
            witness: frame,
            sent: 0,
            confirmation,
            terminal: false,
        };
        exchange.check_peer()?;
        remaining(deadline)?;
        Ok(exchange)
    }

    fn check_peer(&self) -> io::Result<()> {
        if let Some(endpoint) = &self.endpoint {
            endpoint.check_pins()?;
        }
        let uid = current_uid()?;
        let peer = getsockopt(&self.stream, PeerCredentials)?;
        if peer.uid() != uid || peer.pid() != self.pid || !self.pin.matches(self.pid, uid)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    pub(crate) fn poll(&mut self) -> io::Result<bool> {
        if self.terminal {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let result = self.poll_live();
        self.terminal = !matches!(result, Ok(false));
        result
    }

    fn poll_live(&mut self) -> io::Result<bool> {
        self.check_peer()?;
        remaining(self.confirmation.deadline)?;
        if self.sent < self.witness.len() {
            match self.stream.write(&self.witness[self.sent..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.sent += n,
                Err(e) if retryable(&e) => {}
                Err(e) => return Err(e),
            }
            return Ok(false);
        }
        if !self.confirmation.poll(&mut self.stream, Instant::now())? {
            return Ok(false);
        }
        self.check_peer()?;
        remaining(self.confirmation.deadline)?;
        Ok(true)
    }
}

struct OwnerConfirmation {
    frame: Option<Vec<u8>>,
    read: usize,
    deadline: Instant,
}

impl OwnerConfirmation {
    fn new(witness: &[u8], deadline: Instant) -> io::Result<Self> {
        if witness.is_empty() || witness.len() > MAX_WITNESS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let len = (witness.len() as u16).to_be_bytes();
        let mut frame = vec![CONFIRM, len[0], len[1]];
        frame.extend_from_slice(witness);
        Ok(Self {
            frame: Some(frame),
            read: 0,
            deadline,
        })
    }

    // At most one read. Any refusal or completed confirmation permanently closes this gate.
    fn poll(&mut self, owner: &mut impl Read, now: Instant) -> io::Result<bool> {
        let frame = self.frame.take().ok_or(io::ErrorKind::PermissionDenied)?;
        if now >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let left = &frame[self.read..];
        let mut buffer = [0; MAX_WITNESS + 3];
        match owner.read(&mut buffer[..left.len().max(1)]) {
            Ok(0) if left.is_empty() => return Ok(true),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) if left.starts_with(&buffer[..n]) => self.read += n,
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
        self.frame = Some(frame);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Cursor, time::Duration};

    const WITNESS: &[u8] = b"exact owner witness for one scheduler attempt";

    fn receipt(witness: &[u8]) -> Vec<u8> {
        let len = (witness.len() as u16).to_be_bytes();
        let mut frame = vec![2, len[0], len[1]];
        frame.extend_from_slice(witness);
        frame
    }

    #[test]
    fn owner_exchange_requires_pinned_peer_and_complete_confirmation() {
        use super::super::fixture::{OwnedChild, installed_fixture};
        let install = installed_fixture();
        let child = OwnedChild::launch(
            &install.path().join("fixture"),
            "trusted_launch_transport::owner::tests::owner_exchange_entry",
            "owner-confirmation",
            std::path::Path::new(""),
        );
        assert!(child.status(Duration::from_secs(8)).success());
    }

    #[test]
    #[ignore = "exec from the protected temporary fixture installation"]
    fn owner_exchange_entry() {
        let exe = std::env::current_exe().unwrap();
        let pid = i32::try_from(std::process::id()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (wrong_peer, _) = UnixStream::pair().unwrap();
        assert!(
            OwnerExchange::from_connected(
                wrong_peer,
                Executable::pin(&exe).unwrap(),
                pid + 1,
                WITNESS,
                deadline
            )
            .is_err()
        );
        let (scheduler, mut owner) = UnixStream::pair().unwrap();
        let mut exchange = OwnerExchange::from_connected(
            scheduler,
            Executable::pin(&exe).unwrap(),
            pid,
            WITNESS,
            deadline,
        )
        .unwrap();
        assert!(!exchange.poll().unwrap());
        let mut witness = receipt(WITNESS);
        witness[0] = 1;
        let mut observed = vec![0; witness.len()];
        owner.read_exact(&mut observed).unwrap();
        assert_eq!(observed, witness);
        assert!(!exchange.poll().unwrap());
        owner.write_all(&receipt(WITNESS)).unwrap();
        assert!(!exchange.poll().unwrap());
        assert!(
            !exchange.poll().unwrap(),
            "bytes without EOF are not confirmation"
        );
        owner.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(exchange.poll().unwrap());
        assert!(exchange.poll().is_err());
        separate_owner_process(&exe);
        super::super::fixture::mark_completed();
    }

    fn separate_owner_process(exe: &std::path::Path) {
        use super::super::fixture::OwnedChild;
        let root = exe.parent().unwrap();
        let route = root.join("owner.sock");
        let deadline = Instant::now() + Duration::from_secs(3);
        assert!(
            OwnerExchange::connect_pinned(
                &route,
                Executable::pin(exe).unwrap(),
                1,
                WITNESS,
                deadline
            )
            .is_err()
        );
        let owner = OwnedChild::launch(
            exe,
            "trusted_launch_transport::owner::tests::owner_listener_entry",
            "owner-listener",
            &route,
        );
        while !root.join("owner-listening").is_file() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        let pid = i32::try_from(owner.0.id()).unwrap();
        let mut exchange = OwnerExchange::connect_pinned(
            &route,
            Executable::pin(exe).unwrap(),
            pid,
            WITNESS,
            deadline,
        )
        .unwrap();
        while !exchange.poll().unwrap() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(exchange.poll().is_err());
        drop(exchange);
        assert!(owner.status(Duration::from_secs(3)).success());
    }

    #[test]
    #[ignore = "separate owner process, launched from the private fixture"]
    fn owner_listener_entry() {
        use std::{
            fs,
            os::unix::{fs::PermissionsExt, net::UnixListener},
            path::PathBuf,
        };
        let route = PathBuf::from(std::env::var_os(super::super::fixture::ROUTE).unwrap());
        let exe = std::env::current_exe().unwrap();
        let root = exe.parent().unwrap();
        assert_eq!(route, root.join("owner.sock"));
        let listener = UnixListener::bind(&route).unwrap();
        fs::set_permissions(&route, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(root.join("owner-listening"), []).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let uid = current_uid().unwrap();
        let parent = nix::unistd::getppid().as_raw();
        let peer = getsockopt(&stream, PeerCredentials).unwrap();
        assert_eq!((peer.pid(), peer.uid()), (parent, uid));
        assert!(Executable::pin(&exe).unwrap().matches(parent, uid).unwrap());
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut want = receipt(WITNESS);
        want[0] = WITNESS_FRAME;
        let mut actual = vec![0; want.len()];
        stream.read_exact(&mut actual).unwrap();
        assert_eq!(actual, want);
        stream.write_all(&receipt(WITNESS)).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        super::super::fixture::mark_completed();
    }

    #[test]
    fn owner_settings_require_private_exact_installation_binding() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let config = root.path().join("trusted-owner.json");
        assert!(OwnerSettings::read(root.path()).unwrap().is_none());
        let instance = "00000000-0000-4000-8000-000000000001";
        let workload = "00000000-0000-4000-8000-000000000002";
        let revision = "00000000-0000-4000-8000-000000000003";
        let execution = "00000000-0000-4000-8000-000000000004";
        let attempt = "00000000-0000-4000-8000-000000000005";
        let digest = "a".repeat(64);
        let settings = serde_json::json!({"instanceId":instance,"workloadId":workload,"revisionId":revision,"payloadSha256":digest,"ownerPid":1234,"ownerExecutable":"/opt/canarias/events-exact-owner"});
        fs::write(&config, settings.to_string()).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(OwnerSettings::read(root.path()).is_err());
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let accepted = OwnerSettings::read(root.path()).unwrap().unwrap();
        assert!(
            OwnerEndpoint::load(root.path()).is_err(),
            "missing owner must not arm the installation"
        );
        assert!(
            accepted.matches_witness(
                &serde_json::to_vec(&(
                    instance, workload, revision, execution, attempt, "SCHEDULE", &digest
                ))
                .unwrap()
            )
        );
        for (i, w, r, e, a, t, d) in [
            (
                workload,
                workload,
                revision,
                execution,
                attempt,
                "SCHEDULE",
                digest.as_str(),
            ),
            (
                instance,
                workload,
                attempt,
                execution,
                attempt,
                "SCHEDULE",
                digest.as_str(),
            ),
            (
                instance,
                workload,
                revision,
                execution,
                attempt,
                "MANUAL",
                digest.as_str(),
            ),
            (
                instance,
                workload,
                revision,
                execution,
                execution,
                "SCHEDULE",
                digest.as_str(),
            ),
            (
                instance, workload, revision, execution, attempt, "SCHEDULE", "wrong",
            ),
        ] {
            assert!(
                !accepted.matches_witness(&serde_json::to_vec(&(i, w, r, e, a, t, d)).unwrap())
            );
        }
        fs::hard_link(&config, root.path().join("second-link")).unwrap();
        assert!(OwnerSettings::read(root.path()).is_err());
    }

    #[test]
    fn owner_confirmation_requires_exact_receipt_and_eof() {
        let now = Instant::now();
        let mut gate = OwnerConfirmation::new(WITNESS, now + Duration::from_secs(1)).unwrap();
        let mut owner = Cursor::new(receipt(WITNESS));
        assert!(!gate.poll(&mut owner, now).unwrap());
        assert!(gate.poll(&mut owner, now).unwrap());
        assert!(gate.poll(&mut owner, now).is_err());
    }

    #[test]
    fn owner_confirmation_refuses_mismatch_truncation_trailing_bytes_or_expiry() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(1);
        let mut trailing = receipt(WITNESS);
        trailing.push(0);
        let mut truncated = receipt(WITNESS);
        truncated.pop();
        for bytes in [receipt(b"wrong attempt"), truncated, trailing, vec![]] {
            let mut gate = OwnerConfirmation::new(WITNESS, deadline).unwrap();
            let mut owner = Cursor::new(bytes);
            let result = gate.poll(&mut owner, now).and_then(|done| {
                assert!(!done);
                gate.poll(&mut owner, now)
            });
            assert!(result.is_err());
            assert!(gate.poll(&mut Cursor::new(receipt(WITNESS)), now).is_err());
        }
        let mut gate = OwnerConfirmation::new(WITNESS, deadline).unwrap();
        let mut owner = Cursor::new(receipt(WITNESS));
        assert!(!gate.poll(&mut owner, now).unwrap());
        assert!(gate.poll(&mut owner, deadline).is_err());
        assert!(gate.poll(&mut owner, now).is_err());
        assert!(OwnerConfirmation::new(&[], deadline).is_err());
        assert!(OwnerConfirmation::new(&[0; 1022], deadline).is_err());
    }
}
