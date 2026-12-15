use super::*;
use serde::{Deserialize, Serialize};
use std::{os::unix::fs::OpenOptionsExt, time::UNIX_EPOCH};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity {
    dev: u64,
    ino: u64,
    birth: Duration,
}

impl Identity {
    fn read(meta: &Metadata) -> io::Result<Self> {
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            birth: meta
                .created()?
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?,
        })
    }

    fn require(&self, meta: &Metadata) -> io::Result<()> {
        if *self != Self::read(meta)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    basename: String,
    install: Identity,
    directory: Identity,
    socket: Identity,
    socket_ctime: (i64, i64),
}

fn owned_socket(path: &Path, uid: u32) -> io::Result<Metadata> {
    let meta = private_socket(path, uid)?;
    if meta.nlink() != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(meta)
}

fn sync_directory(path: &Path, identity: &Identity) -> io::Result<()> {
    let fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(path)?;
    identity.require(&fd.metadata()?)?;
    fd.sync_all()
}

impl Attempt {
    // Persist this witness with START_REQUESTED, or leave the route without cleanup authority.
    pub(crate) fn durable_route(&self, install: &Path) -> io::Result<String> {
        let uid = current_uid()?;
        let directory = &self.route.directory;
        let Some(basename) = directory.file_name().and_then(|name| name.to_str()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        if directory.parent() != Some(install) || !valid_basename(basename) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        protected_ancestors(install, uid)?;
        let socket = owned_socket(&self.route.path, uid)?;
        let binding = Binding {
            basename: basename.into(),
            install: Identity::read(&private_dir(install, uid)?)?,
            directory: Identity::read(&private_dir(directory, uid)?)?,
            socket: Identity::read(&socket)?,
            socket_ctime: (socket.ctime(), socket.ctime_nsec()),
        };
        sync_directory(directory, &binding.directory)?;
        sync_directory(install, &binding.install)?;
        serde_json::to_string(&binding).map_err(io::Error::other)
    }
}

fn valid_basename(name: &str) -> bool {
    name.strip_prefix(PREFIX).is_some_and(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

pub(crate) fn retire_stale_route(install: &Path, encoded: &str) -> io::Result<()> {
    let binding: Binding = serde_json::from_str(encoded).map_err(io::Error::other)?;
    if !valid_basename(&binding.basename) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let uid = current_uid()?;
    protected_ancestors(install, uid)?;
    binding.install.require(&private_dir(install, uid)?)?;
    let directory = install.join(&binding.basename);
    binding.directory.require(&private_dir(&directory, uid)?)?;
    let route = directory.join(SOCKET);
    match owned_socket(&route, uid) {
        Ok(meta) => {
            binding.socket.require(&meta)?;
            if binding.socket_ctime != (meta.ctime(), meta.ctime_nsec()) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            // The Store owner lock serializes daemons; the private tree excludes other UIDs.
            fs::remove_file(&route)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // Only the recorded directory, and only if empty; never remove its other entries.
    fs::remove_dir(directory)
}
