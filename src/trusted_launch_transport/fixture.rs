use super::*;
use std::{
    env,
    process::{Command, ExitStatus, Stdio},
};

pub(crate) const ROUTE: &str = "HARBOR_FIXTURE_ROUTE";
pub(crate) const MODE: &str = "HARBOR_FIXTURE_MODE";
const OFFER: &[u8] = b"fixture offer: attempt/identity/request";
const CLAIM: &[u8] = b"fixture claim: attempt/identity/request";
const COMPLETION: &str = "HARBOR_FIXTURE_COMPLETION";
const SUCCESS_FILE: &str = "complete";
const RUNNER: &str = "trusted_launch_transport::fixture::fixture_runner";
const CLIENT: &str = "trusted_launch_transport::fixture::fixture_client";
pub(crate) const FIXTURE_BUDGET: Duration = Duration::from_secs(5);

pub(crate) struct OwnedChild(pub(crate) Child, tempfile::TempDir);

impl OwnedChild {
    pub(crate) fn launch(exe: &Path, test: &str, mode: &str, route: &Path) -> Self {
        // Per invocation, so no previous runner or client can satisfy this check.
        let completion = tempfile::tempdir_in(exe.parent().unwrap()).unwrap();
        Self(
            Command::new(exe)
                .args(["--ignored", "--exact", test, "--nocapture"])
                .env_clear()
                .env(MODE, mode)
                .env(ROUTE, route)
                .env(COMPLETION, completion.path().join(SUCCESS_FILE))
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
            completion,
        )
    }

    pub(crate) fn status(mut self, budget: Duration) -> ExitStatus {
        let deadline = Instant::now() + budget;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(
                    !status.success() || self.1.path().join(SUCCESS_FILE).is_file(),
                    "fixture exited without a completion marker"
                );
                return status;
            }
            assert!(Instant::now() < deadline, "fixture did not exit");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub(crate) fn mark_completed() {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(env::var_os(COMPLETION).unwrap())
        .unwrap();
}

#[test]
fn frame_cap_includes_header() {
    let (mut writer, mut reader) = UnixStream::pair().unwrap();
    writer.set_nonblocking(true).unwrap();
    reader.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + FIXTURE_BUDGET;
    let at_cap = [0; 1021];
    send(&mut writer, deadline, Frame::Claim, &at_cap).unwrap();
    receive(&mut reader, deadline, Frame::Claim, &at_cap).unwrap();
    let beyond = [0; 1022];
    assert_eq!(
        send(&mut writer, deadline, Frame::Claim, &beyond)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    write_bytes(&mut writer, deadline, &[Frame::Claim as u8, 3, 254]).unwrap();
    write_bytes(&mut writer, deadline, &beyond).unwrap();
    assert_eq!(
        receive(&mut reader, deadline, Frame::Claim, &beyond)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

pub(crate) fn installed_fixture() -> tempfile::TempDir {
    // Both sides independently name the installed fixture executable and state
    // from their own exec, not from argv, environment or the socket peer.
    let install = tempfile::Builder::new()
        .prefix("ch-ipc-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let exe = install.path().join("fixture");
    fs::copy(env::current_exe().unwrap(), &exe).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
    install
}

#[test]
#[should_panic(expected = "fixture exited without a completion marker")]
fn fixture_rejects_success_when_no_exact_test_matched() {
    let install = installed_fixture();
    let _ = OwnedChild::launch(
        &install.path().join("fixture"),
        "trusted_launch_transport::fixture::no_such_test",
        "runner",
        Path::new(""),
    )
    .status(FIXTURE_BUDGET);
}

#[test]
fn real_direct_child_rendezvous() {
    let install = installed_fixture();
    let status = OwnedChild::launch(
        &install.path().join("fixture"),
        RUNNER,
        "runner",
        Path::new(""),
    )
    .status(Duration::from_secs(20));
    assert!(status.success(), "installed runner failed: {status}");
}

#[test]
#[ignore = "subprocess entrypoint, run by real_direct_child_rendezvous"]
fn fixture_runner() {
    assert_eq!(env::var(MODE).unwrap(), "runner");
    let exe = env::current_exe().unwrap();
    let install = exe.parent().unwrap();
    let pin = Executable::pin(&exe).unwrap();
    fs::copy(&exe, install.join("other-fixture")).unwrap();

    let attempt = Attempt::bind(install, FIXTURE_BUDGET).expect("private listener binds");
    let route = attempt.route().to_owned();
    let dir = route.parent().unwrap();
    let other = Attempt::bind(install, FIXTURE_BUDGET).unwrap();
    assert_ne!(other.route(), route);
    let other_path = other.route().to_owned();
    drop(other);
    assert!(!other_path.parent().unwrap().exists());
    assert_eq!(fs::symlink_metadata(dir).unwrap().mode() & 0o7777, 0o700);
    let meta = fs::symlink_metadata(&route).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.uid(), current_uid().unwrap());

    // Two actual owned children using the same installed ELF: PID is the
    // distinguishing check. A wrong connector must see no offer at all.
    let wrong = OwnedChild::launch(&exe, CLIENT, "wrong-child", &route);
    let ready = install.join("wrong-child-connected");
    let deadline = Instant::now() + FIXTURE_BUDGET;
    while !ready.exists() {
        assert!(Instant::now() < deadline, "wrong child never connected");
        thread::sleep(Duration::from_millis(5));
    }
    let mut child = OwnedChild::launch(&exe, CLIENT, "fresh", &route);
    let mut consumes = 0;
    attempt
        .exchange(&mut child.0, &pin, OFFER, CLAIM, || {
            assert!(
                !route.exists(),
                "one admitted child retires the route before consume"
            );
            consumes += 1;
            Some(FixtureKnownConsume::Ack)
        })
        .unwrap();
    assert_eq!(consumes, 1);
    assert!(wrong.status(FIXTURE_BUDGET).success());
    assert!(child.status(FIXTURE_BUDGET).success());
    assert!(!dir.exists());
    assert!(
        UnixStream::connect(&route).is_err(),
        "spent route cannot grant again"
    );

    let attempt = Attempt::bind(install, Duration::from_millis(25)).unwrap();
    let route = attempt.route().to_owned();
    let mut idle = OwnedChild::launch(&exe, CLIENT, "idle", &route);
    thread::sleep(Duration::from_millis(30));
    assert_eq!(
        attempt
            .exchange(&mut idle.0, &pin, OFFER, CLAIM, || panic!(
                "expired consume"
            ))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut,
    );
    assert!(!route.parent().unwrap().exists());
    drop(idle);

    for (mode, budget, refusal) in [
        ("closed", FIXTURE_BUDGET, Some(io::ErrorKind::UnexpectedEof)),
        ("oversize", FIXTURE_BUDGET, Some(io::ErrorKind::InvalidData)),
        ("trailing", FIXTURE_BUDGET, Some(io::ErrorKind::InvalidData)),
        (
            "wrong-claim",
            FIXTURE_BUDGET,
            Some(io::ErrorKind::InvalidData),
        ),
        (
            "drip",
            Duration::from_secs(1),
            Some(io::ErrorKind::TimedOut),
        ),
        // The child's pin error is exact; the parent can see exit or closed I/O.
        ("wrong-parent-pin", FIXTURE_BUDGET, None),
        (
            "wrong-child-pin",
            FIXTURE_BUDGET,
            Some(io::ErrorKind::PermissionDenied),
        ),
    ] {
        let start = Instant::now();
        let attempt = Attempt::bind(install, budget).unwrap();
        let route = attempt.route().to_owned();
        let mut child = OwnedChild::launch(&exe, CLIENT, mode, &route);
        let wrong_pin = Executable::pin(&install.join("other-fixture")).unwrap();
        let check = if mode == "wrong-child-pin" {
            &wrong_pin
        } else {
            &pin
        };
        let error = attempt
            .exchange(&mut child.0, check, OFFER, CLAIM, || {
                panic!("consume on {mode}")
            })
            .unwrap_err();
        if let Some(refusal) = refusal {
            assert_eq!(error.kind(), refusal, "{mode}: {error}");
        }
        if mode == "drip" {
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "drip reset the absolute deadline"
            );
        }
        assert!(!route.parent().unwrap().exists(), "{mode}: stale route");
        assert!(
            child.status(FIXTURE_BUDGET).success(),
            "{mode}: client failed"
        );
    }

    let attempt = Attempt::bind(install, FIXTURE_BUDGET).unwrap();
    let route = attempt.route().to_owned();
    let mut child = OwnedChild::launch(&exe, CLIENT, "denied-consume", &route);
    assert_eq!(
        attempt
            .exchange(&mut child.0, &pin, OFFER, CLAIM, || None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied,
    );
    assert!(child.status(FIXTURE_BUDGET).success());
    assert!(!route.parent().unwrap().exists());
    mark_completed();
}

#[test]
#[ignore = "subprocess entrypoint, run by real_direct_child_rendezvous"]
fn fixture_client() {
    exercise_fixture_client();
    mark_completed();
}

fn exercise_fixture_client() {
    let mode = env::var(MODE).unwrap();
    if mode == "idle" {
        thread::sleep(FIXTURE_BUDGET);
        return;
    }
    let path = PathBuf::from(env::var_os(ROUTE).unwrap());
    let exe = env::current_exe().unwrap();
    let install = exe.parent().unwrap();
    let pin = Executable::pin(&if mode == "wrong-parent-pin" {
        install.join("other-fixture")
    } else {
        exe.clone()
    })
    .unwrap();
    let deadline = Instant::now() + FIXTURE_BUDGET;
    match mode.as_str() {
        "fresh" => child_exchange(
            install,
            &path,
            &pin,
            deadline,
            OFFER,
            CLAIM,
            ExpectedAck::Frame,
        )
        .unwrap(),
        "wrong-parent-pin" => assert_eq!(
            child_exchange(
                install,
                &path,
                &pin,
                deadline,
                OFFER,
                CLAIM,
                ExpectedAck::Frame
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied,
        ),
        "denied-consume" => child_exchange(
            install,
            &path,
            &pin,
            deadline,
            OFFER,
            CLAIM,
            ExpectedAck::NoBytes,
        )
        .expect("denial writes no ACK bytes"),
        "wrong-child" | "wrong-child-pin" => {
            let (mut stream, _) = connect_parent(install, &path, &pin, deadline).unwrap();
            if mode == "wrong-child" {
                fs::write(install.join("wrong-child-connected"), []).unwrap();
            }
            require_eof(&mut stream, deadline).expect("wrong connector sees no offer");
        }
        "closed" | "oversize" | "trailing" | "wrong-claim" | "drip" => {
            let (mut stream, _) = connect_parent(install, &path, &pin, deadline).unwrap();
            receive(&mut stream, deadline, Frame::Offer, OFFER).unwrap();
            match mode.as_str() {
                "closed" => return,
                "oversize" => {
                    write_bytes(&mut stream, deadline, &[Frame::Claim as u8, 4, 1]).unwrap()
                }
                "trailing" => {
                    send(&mut stream, deadline, Frame::Claim, CLAIM).unwrap();
                    write_bytes(&mut stream, deadline, &[0]).unwrap();
                }
                "wrong-claim" => {
                    let mut different = CLAIM.to_vec();
                    different[0] = b'X';
                    send(&mut stream, deadline, Frame::Claim, &different).unwrap();
                }
                "drip" => {
                    let len = u16::try_from(CLAIM.len()).unwrap().to_be_bytes();
                    for byte in [Frame::Claim as u8, len[0], len[1]]
                        .into_iter()
                        .chain(CLAIM.iter().copied())
                    {
                        if let Err(error) = write_bytes(&mut stream, deadline, &[byte]) {
                            assert!(matches!(
                                error.kind(),
                                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                            ));
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
                _ => unreachable!(),
            }
            if mode != "drip" {
                let _ = stream.shutdown(Shutdown::Write);
            }
            // Keep the writer open for drip until the owner closes the channel.
            // A clean EOF or reset both establish no acknowledgement was received.
            match require_eof(&mut stream, deadline) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                Err(error) => panic!("{mode}: expected close without ACK, got {error}"),
            }
        }
        _ => panic!("unknown fixture mode"),
    }
}
