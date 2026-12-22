//! Listening on a Unix socket.
//!
//! A Unix socket is a file. It stays when the program that made it ends
//! without removing it, and a second program cannot listen where a file
//! is. So before the service gives up on a path that is taken, it finds
//! out whether somebody answers there. If nobody does, the socket is what
//! an earlier service left behind, and is replaced.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

use warden_ipc::Endpoint;

/// The service's end of a connection: a socket, which takes its limits
/// from the system.
#[derive(Debug)]
pub(super) struct Caller(UnixStream);

impl Caller {
    pub(super) fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(limit)
    }

    pub(super) fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(limit)
    }
}

impl Read for Caller {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Caller {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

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

    pub(super) fn accept(&self) -> io::Result<Caller> {
        let (stream, _) = self.inner.accept()?;
        Ok(Caller(stream))
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // What is left behind is found and replaced the next time; this
        // only saves that the trouble.
        let _ = fs::remove_file(&self.path);
    }
}
