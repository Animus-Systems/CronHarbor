//! Private Linux native launch transport.

use std::{
    fs::{self, DirBuilder, File, Metadata},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::Child,
    time::{Duration, Instant},
};

use nix::{
    sys::socket::{
        AddressFamily, Backlog, SockFlag, SockType, UnixAddr, UnixCredentials, bind, getsockopt,
        listen, socket, sockopt::PeerCredentials,
    },
    unistd::{geteuid, getuid},
};

#[cfg(test)]
use nix::{errno::Errno, sys::socket::connect, unistd::getppid};
#[cfg(test)]
use std::{net::Shutdown, thread};

mod custody;
#[cfg(test)]
pub(crate) mod fixture;
#[path = "server/trusted_launch_owner.rs"]
pub(crate) mod owner;
pub(crate) use custody::retire_stale_route;

const HEADER_LEN: usize = 3;
const MAX_PAYLOAD: usize = 1024 - HEADER_LEN;
const MAX_WINDOW: Duration = Duration::from_secs(5);
const ACCEPT_LIMIT: usize = 4;
#[cfg(test)]
const POLL_INTERVAL: Duration = Duration::from_millis(2);
const SOCKET: &str = "launch.sock";
const PREFIX: &str = "attempt-";

pub(crate) struct Attempt {
    listener: UnixListener,
    route: Route,
    deadline: Instant,
}

struct Route {
    path: PathBuf,
    directory: PathBuf,
    bound: bool,
}

impl Route {
    fn unlink(&mut self) -> io::Result<()> {
        if self.bound {
            fs::remove_file(&self.path)?;
            self.bound = false;
        }
        Ok(())
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        let _ = self.unlink();
        let _ = fs::remove_dir(&self.directory);
    }
}

// Deliberately only a test seam. This says nothing about a durable commit.
#[cfg(test)]
pub(crate) enum FixtureKnownConsume {
    Ack,
    WithholdAck,
}

impl Attempt {
    pub(crate) fn bind(install: &Path, budget: Duration) -> io::Result<Self> {
        if budget.is_zero() || budget > MAX_WINDOW {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let deadline = Instant::now() + budget;
        let uid = current_uid()?;
        protected_directory(install, uid)?;
        let directory = install.join(format!("{PREFIX}{}", uuid::Uuid::new_v4().simple()));
        let path = directory.join(SOCKET);
        let address = UnixAddr::new(&path)?;
        DirBuilder::new().mode(0o700).create(&directory)?;
        let mut route = Route {
            path,
            directory,
            bound: false,
        };
        private_dir(&route.directory, uid)?;
        let fd = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            None,
        )?;
        bind(fd.as_raw_fd(), &address)?;
        route.bound = true;
        fs::set_permissions(&route.path, fs::Permissions::from_mode(0o600))?;
        private_socket(&route.path, uid)?;
        listen(&fd, Backlog::new(2)?)?;
        remaining(deadline)?;
        Ok(Self {
            listener: fd.into(),
            route,
            deadline,
        })
    }

    pub(crate) fn route(&self) -> &Path {
        &self.route.path
    }

    #[cfg(test)]
    pub(crate) fn exchange(
        self,
        child: &mut Child,
        pin: &Executable,
        offer: &[u8],
        claim: &[u8],
        consume: impl FnOnce() -> Option<FixtureKnownConsume>,
    ) -> io::Result<()> {
        let Self {
            listener,
            mut route,
            deadline,
        } = self;
        let uid = current_uid()?;
        let mut attempts = 0;
        let (mut stream, peer) = loop {
            remaining(deadline)?;
            if attempts == ACCEPT_LIMIT {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    attempts += 1;
                    let peer = getsockopt(&stream, PeerCredentials)?;
                    // Mismatched connectors see EOF without any protocol bytes.
                    if peer.pid() > 0
                        && peer.pid().cast_unsigned() == child.id()
                        && peer.uid() == uid
                    {
                        check_child(child, pin, peer, uid)?;
                        break (stream, peer);
                    }
                }
                Err(error) if retryable(&error) => pause(deadline)?,
                Err(error) => return Err(error),
            }
        };
        // Close before any protocol bytes, including already queued connections.
        drop(listener);
        route.unlink()?;
        stream.set_nonblocking(true)?;
        send(&mut stream, deadline, Frame::Offer, offer)?;
        receive(&mut stream, deadline, Frame::Claim, claim)?;
        require_eof(&mut stream, deadline)?;
        check_child(child, pin, peer, uid)?;
        remaining(deadline)?;
        let success = consume().ok_or(io::ErrorKind::PermissionDenied)?;
        check_child(child, pin, peer, uid)?;
        match success {
            FixtureKnownConsume::Ack => send(&mut stream, deadline, Frame::Ack, &[]),
            // Drop this stream without writing any ACK bytes, independent of timing.
            FixtureKnownConsume::WithholdAck => Ok(()),
        }
    }
}

fn current_uid() -> io::Result<u32> {
    let uid = geteuid();
    if getuid() != uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(uid.as_raw())
}

fn protected_ancestors(path: &Path, uid: u32) -> io::Result<()> {
    if !path.is_absolute() || path.canonicalize()?.as_os_str() != path.as_os_str() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for directory in path.ancestors() {
        let metadata = fs::symlink_metadata(directory)?;
        if !metadata.is_dir()
            || (metadata.uid() != 0 && metadata.uid() != uid)
            || (metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

fn protected_directory(path: &Path, uid: u32) -> io::Result<()> {
    protected_ancestors(path, uid)?;
    private_dir(path, uid).map(|_| ())
}

fn private_dir(path: &Path, uid: u32) -> io::Result<Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(meta)
}

fn private_socket(path: &Path, uid: u32) -> io::Result<Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() || meta.uid() != uid || meta.mode() & 0o7777 != 0o600 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(meta)
}

pub(crate) struct Executable {
    file: File,
    dev: u64,
    ino: u64,
}

impl Executable {
    pub(crate) fn pin(path: &Path) -> io::Result<Self> {
        let uid = current_uid()?;
        protected_ancestors(path.parent().ok_or(io::ErrorKind::InvalidInput)?, uid)?;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file()
            || (metadata.uid() != 0 && metadata.uid() != uid)
            || metadata.mode() & 0o6022 != 0
            || metadata.mode() & 0o100 == 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let file = File::open(path)?;
        let pinned = file.metadata()?;
        let mut magic = [0; 4];
        (&file).read_exact(&mut magic)?;
        if !same_file(&metadata, &pinned) || magic != *b"\x7fELF" {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            file,
            dev: pinned.dev(),
            ino: pinned.ino(),
        })
    }

    fn matches(&self, pid: i32, uid: u32) -> io::Result<bool> {
        if pid <= 0 {
            return Ok(false);
        }
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let exe = fs::metadata(proc.join("exe"))?;
        if (exe.dev(), exe.ino()) != (self.dev, self.ino) {
            return Ok(false);
        }
        let mut status = Vec::new();
        File::open(proc.join("status"))?
            .take(4096)
            .read_to_end(&mut status)?;
        let uids = status
            .split(|&b| b == b'\n')
            .find_map(|line| line.strip_prefix(b"Uid:"));
        let Some(uids) = uids else {
            return Ok(false);
        };
        let mut values = uids
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        Ok((0..2).all(|_| {
            values
                .next()
                .and_then(|field| str::from_utf8(field).ok())
                .and_then(|field| field.parse::<u32>().ok())
                == Some(uid)
        }))
    }
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

fn check_child(
    child: &mut Child,
    pin: &Executable,
    peer: UnixCredentials,
    uid: u32,
) -> io::Result<()> {
    // The sole supervisor owns this Child and does not reap it elsewhere.
    if peer.pid() <= 0
        || peer.pid().cast_unsigned() != child.id()
        || peer.uid() != uid
        || child.try_wait()?.is_some()
        || !pin.matches(peer.pid(), uid)?
        || child.try_wait()?.is_some()
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(test)]
fn check_parent(pid: i32, pin: &Executable, uid: u32) -> io::Result<()> {
    if pid <= 0 || getppid().as_raw() != pid || !pin.matches(pid, uid)? || getppid().as_raw() != pid
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(test)]
fn connect_parent(
    install: &Path,
    route: &Path,
    pin: &Executable,
    deadline: Instant,
) -> io::Result<(UnixStream, i32)> {
    remaining(deadline)?;
    let uid = current_uid()?;
    protected_directory(install, uid)?;
    let directory = route.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let attempt = directory
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(PREFIX));
    if route.file_name().is_none_or(|name| name != SOCKET)
        || directory.parent() != Some(install)
        || attempt.is_none_or(|id| id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    private_dir(directory, uid)?;
    private_socket(route, uid)?;
    let address = UnixAddr::new(route)?;
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    remaining(deadline)?;
    // Linux AF_UNIX EAGAIN (e.g. full backlog) refuses this one attempt.
    let pending = match connect(fd.as_raw_fd(), &address) {
        Ok(()) => false,
        Err(Errno::EINPROGRESS) => true,
        Err(error) => return Err(error.into()),
    };
    let stream = UnixStream::from(fd);
    if pending {
        loop {
            remaining(deadline)?;
            if let Some(error) = stream.take_error()? {
                return Err(error);
            }
            match stream.peer_addr() {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::NotConnected => pause(deadline)?,
                Err(error) => return Err(error),
            }
        }
    }
    let peer = getsockopt(&stream, PeerCredentials)?;
    if peer.uid() != uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    check_parent(peer.pid(), pin, uid)?;
    remaining(deadline)?;
    Ok((stream, peer.pid()))
}

#[cfg(test)]
#[derive(PartialEq, Eq)]
pub(crate) enum ExpectedAck {
    Frame,
    NoBytes,
    Abandon,
}

#[cfg(test)]
pub(crate) fn child_receive_offer(
    install: &Path,
    route: &Path,
    pin: &Executable,
    deadline: Instant,
    offer: &[u8],
) -> io::Result<UnixStream> {
    let (mut stream, pid) = connect_parent(install, route, pin, deadline)?;
    receive(&mut stream, deadline, Frame::Offer, offer)?;
    check_parent(pid, pin, current_uid()?)?;
    Ok(stream)
}

#[cfg(test)]
pub(crate) fn child_exchange(
    install: &Path,
    route: &Path,
    pin: &Executable,
    deadline: Instant,
    offer: &[u8],
    claim: &[u8],
    ack: ExpectedAck,
) -> io::Result<()> {
    let (mut stream, pid) = connect_parent(install, route, pin, deadline)?;
    receive(&mut stream, deadline, Frame::Offer, offer)?;
    check_parent(pid, pin, current_uid()?)?;
    send(&mut stream, deadline, Frame::Claim, claim)?;
    if let ExpectedAck::Abandon = ack {
        return stream.shutdown(Shutdown::Both);
    }
    stream.shutdown(Shutdown::Write)?;
    if let ExpectedAck::Frame = ack {
        receive(&mut stream, deadline, Frame::Ack, &[])?;
    }
    // In the negative case inspect the first raw byte, not EOF during decoding.
    require_eof(&mut stream, deadline)?;
    check_parent(pid, pin, current_uid()?)?;
    remaining(deadline).map(|_| ())
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Frame {
    Offer = 1,
    Claim = 2,
    Ack = 3,
}

#[cfg(test)]
fn send(stream: &mut UnixStream, deadline: Instant, frame: Frame, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_PAYLOAD {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let len = u16::try_from(bytes.len())
        .map_err(|_| io::ErrorKind::InvalidInput)?
        .to_be_bytes();
    write_bytes(stream, deadline, &[frame as u8, len[0], len[1]])?;
    write_bytes(stream, deadline, bytes)
}

#[cfg(test)]
fn receive(
    stream: &mut UnixStream,
    deadline: Instant,
    frame: Frame,
    expected: &[u8],
) -> io::Result<()> {
    let mut header = [0; HEADER_LEN];
    read_bytes(stream, deadline, &mut header)?;
    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    if header[0] != frame as u8 || len > MAX_PAYLOAD || len != expected.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buffer = [0; MAX_PAYLOAD];
    read_bytes(stream, deadline, &mut buffer[..len])?;
    if &buffer[..len] != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[cfg(test)]
fn read_bytes(
    stream: &mut UnixStream,
    deadline: Instant,
    mut remaining_bytes: &mut [u8],
) -> io::Result<()> {
    while !remaining_bytes.is_empty() {
        match read_some(stream, deadline, remaining_bytes)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            count => remaining_bytes = &mut remaining_bytes[count..],
        }
    }
    remaining(deadline).map(|_| ())
}

#[cfg(test)]
fn read_some(stream: &mut UnixStream, deadline: Instant, bytes: &mut [u8]) -> io::Result<usize> {
    loop {
        remaining(deadline)?;
        match stream.read(bytes) {
            Err(error) if retryable(&error) => pause(deadline)?,
            outcome => return outcome,
        }
    }
}

#[cfg(test)]
fn require_eof(stream: &mut UnixStream, deadline: Instant) -> io::Result<()> {
    if read_some(stream, deadline, &mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    remaining(deadline).map(|_| ())
}

#[cfg(test)]
fn write_bytes(stream: &mut UnixStream, deadline: Instant, mut bytes: &[u8]) -> io::Result<()> {
    // UnixStream::write uses Linux MSG_NOSIGNAL; no ancillary buffer is involved.
    while !bytes.is_empty() {
        remaining(deadline)?;
        match stream.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if retryable(&error) => pause(deadline)?,
            Err(error) => return Err(error),
        }
    }
    remaining(deadline).map(|_| ())
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

#[cfg(test)]
fn pause(deadline: Instant) -> io::Result<()> {
    thread::sleep(remaining(deadline)?.min(POLL_INTERVAL));
    Ok(())
}

pub(crate) enum ParentEvent {
    Pending,
    ClaimReady(u32),
    AckWritten,
    AckWriteFailed,
}

pub(crate) struct ParentPoll {
    endpoint: Endpoint,
    deadline: Instant,
    pin: Executable,
    offer: Vec<u8>,
    claim: Vec<u8>,
}

enum Endpoint {
    Listening(Attempt, usize),
    Connected(UnixStream, UnixCredentials, Phase),
}

enum Phase {
    Offer(usize),
    Claim(usize),
    ClaimEnd,
    AwaitCommit,
    Ack,
}

impl ParentPoll {
    pub(crate) fn new(attempt: Attempt, pin: Executable, tuple: &[u8]) -> io::Result<Self> {
        if tuple.len() > MAX_PAYLOAD {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let len = (tuple.len() as u16).to_be_bytes();
        let frame = |kind: Frame| {
            let mut bytes = vec![kind as u8, len[0], len[1]];
            bytes.extend_from_slice(tuple);
            bytes
        };
        Ok(Self {
            deadline: attempt.deadline,
            endpoint: Endpoint::Listening(attempt, 0),
            pin,
            offer: frame(Frame::Offer),
            claim: frame(Frame::Claim),
        })
    }

    pub(crate) fn executable_path(&self) -> PathBuf {
        // Exec the pinned inode, not a second lookup of the configured path.
        PathBuf::from(format!("/proc/self/fd/{}", self.pin.file.as_raw_fd()))
    }

    pub(crate) fn unexpired(&self) -> bool {
        Instant::now() < self.deadline
    }

    pub(crate) fn owner_deadline(&self) -> Instant {
        self.deadline
    }

    pub(crate) fn permit_ack(&mut self) -> io::Result<()> {
        if let Endpoint::Connected(_, _, phase @ Phase::AwaitCommit) = &mut self.endpoint {
            *phase = Phase::Ack;
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidInput.into())
        }
    }

    /// One accept or one byte-I/O syscall per scheduler tick; no waits or workers.
    pub(crate) fn poll(
        &mut self,
        child: &mut Child,
        before_ack: impl FnOnce() -> bool,
    ) -> io::Result<ParentEvent> {
        remaining(self.deadline)?;
        let uid = current_uid()?;
        match &mut self.endpoint {
            Endpoint::Listening(attempt, accepts) => {
                if child.try_wait()?.is_some() || *accepts >= ACCEPT_LIMIT {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                match attempt.listener.accept() {
                    Ok((stream, _)) => {
                        *accepts += 1;
                        let peer = getsockopt(&stream, PeerCredentials)?;
                        if peer.pid() > 0
                            && peer.pid().cast_unsigned() == child.id()
                            && peer.uid() == uid
                        {
                            check_child(child, &self.pin, peer, uid)?;
                            stream.set_nonblocking(true)?;
                            attempt.route.unlink()?;
                            self.endpoint = Endpoint::Connected(stream, peer, Phase::Offer(0));
                        }
                    }
                    Err(error) if retryable(&error) => {}
                    Err(error) => return Err(error),
                }
            }
            Endpoint::Connected(stream, peer, phase) => match phase {
                Phase::Offer(offset) => {
                    match stream.write(&self.offer[*offset..]) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(count) => *offset += count,
                        Err(error) if retryable(&error) => return Ok(ParentEvent::Pending),
                        Err(error) => return Err(error),
                    }
                    if *offset == self.offer.len() {
                        *phase = Phase::Claim(0);
                    }
                }
                Phase::Claim(offset) => {
                    let mut buffer = [0; MAX_PAYLOAD + HEADER_LEN];
                    match stream.read(&mut buffer[..self.claim.len() - *offset]) {
                        Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                        Ok(count) if buffer[..count] == self.claim[*offset..*offset + count] => {
                            *offset += count
                        }
                        Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
                        Err(error) if retryable(&error) => return Ok(ParentEvent::Pending),
                        Err(error) => return Err(error),
                    }
                    if *offset == self.claim.len() {
                        *phase = Phase::ClaimEnd;
                    }
                }
                Phase::ClaimEnd => match stream.read(&mut [0]) {
                    Ok(0) => {
                        check_child(child, &self.pin, *peer, uid)?;
                        remaining(self.deadline)?;
                        *phase = Phase::AwaitCommit;
                        return Ok(ParentEvent::ClaimReady(child.id()));
                    }
                    Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
                    Err(error) if retryable(&error) => return Ok(ParentEvent::Pending),
                    Err(error) => return Err(error),
                },
                Phase::AwaitCommit => return Err(io::ErrorKind::PermissionDenied.into()),
                Phase::Ack => {
                    check_child(child, &self.pin, *peer, uid)?;
                    remaining(self.deadline)?;
                    if !before_ack() {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    match stream.write(&[Frame::Ack as u8, 0, 0]) {
                        Ok(HEADER_LEN) => return Ok(ParentEvent::AckWritten),
                        Err(error) if retryable(&error) => return Ok(ParentEvent::Pending),
                        Ok(_) | Err(_) => return Ok(ParentEvent::AckWriteFailed),
                    }
                }
            },
        }
        Ok(ParentEvent::Pending)
    }
}
