//! Listening on a Unix socket.
//!
//! A Unix socket is a file. It stays when the program that made it ends
//! without removing it, and a second program cannot listen where a file
//! is. So before the service gives up on a path that is taken, it finds
//! out whether somebody answers there. If nobody does, the socket is what
//! an earlier service left behind, and is replaced.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

use warden_ipc::{Endpoint, Stream};

/// How long a write to a caller may take before the caller counts as
/// gone. A caller that has stopped reading is not waited for forever.
const WRITE_PATIENCE: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub(super) struct Listener {
    inner: UnixListener,
    path: PathBuf,
}

impl Listener {
    pub(super) fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        let path = endpoint.socket().to_path_buf();
        let inner = match UnixListener::bind(&path) {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                if UnixStream::connect(&path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("a service listens at {} already", path.display()),
                    ));
                }
                // Only a socket is removed. A file of another kind with
                // that name is somebody's, and stays.
                if !fs::symlink_metadata(&path)?.file_type().is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} is there and is not a socket", path.display()),
                    ));
                }
                fs::remove_file(&path)?;
                UnixListener::bind(&path)?
            }
            other => other?,
        };
        // For the user who runs the service and nobody else: in a terminal
        // the service does what that user may do, for that user.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(Self { inner, path })
    }

    pub(super) fn accept(&self) -> io::Result<Stream> {
        let (stream, _) = self.inner.accept()?;
        stream.set_write_timeout(Some(WRITE_PATIENCE))?;
        Ok(Stream::from(stream))
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // What is left behind is found and replaced the next time; this
        // only saves that the trouble.
        let _ = fs::remove_file(&self.path);
    }
}
