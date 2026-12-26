//! Listening on a Unix socket.
//!
//! A Unix socket is a file. It stays when the program that made it ends
//! without removing it, and a second program cannot listen where a file
//! is. So before the service gives up on a path that is taken, it finds
//! out whether somebody answers there. If nobody does, the socket is what
//! an earlier service left behind, and is replaced.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use warden_engine::Rights;
use warden_ipc::{Endpoint, Identity};

use super::Callers;
use crate::who::{Own, Withheld};

/// The service's end of a connection: a socket, which takes its limits
/// from the system.
#[derive(Debug)]
pub(super) struct Caller {
    stream: UnixStream,
    /// Who owns the socket that the caller connected to.
    owner: Identity,
}

impl Caller {
    pub(super) fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(limit)
    }

    pub(super) fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(limit)
    }

    /// The socket is a file that only its owner may open, so whoever is
    /// at the other end is the owner, or root, who may open anything and
    /// is then taken for the owner and gets no more than the owner.
    #[allow(clippy::unnecessary_wraps)]
    pub(super) fn who(&mut self) -> io::Result<Identity> {
        Ok(self.owner.clone())
    }

    /// The owner's rights are the ones the service runs with.
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    pub(super) fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld> {
        Ok(Arc::new(Own))
    }
}

impl Read for Caller {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buffer)
    }
}

impl Write for Caller {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[derive(Debug)]
pub(super) struct Listener {
    inner: UnixListener,
    path: PathBuf,
    /// Who owns the socket, and so who its callers are.
    owner: Identity,
}

impl Listener {
    pub(super) fn bind(endpoint: &Endpoint, callers: Callers) -> io::Result<Self> {
        if callers == Callers::Users {
            // A socket for everybody would need the service to tell its
            // callers apart and to act with each one's rights, and
            // neither is built for this system.
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a service for every user of the computer is built for Windows only",
            ));
        }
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
        let uid = fs::metadata(&path)?.uid();
        let owner = Identity {
            user: format!("uid {uid}"),
            administrator: uid == 0,
        };
        Ok(Self { inner, path, owner })
    }

    /// Waits for the next caller. A socket hands over a caller that
    /// has left again like any other, so there is always one.
    pub(super) fn take(&self) -> io::Result<Option<Caller>> {
        let (stream, _) = self.inner.accept()?;
        Ok(Some(Caller {
            stream,
            owner: self.owner.clone(),
        }))
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // What is left behind is found and replaced the next time; this
        // only saves that the trouble.
        let _ = fs::remove_file(&self.path);
    }
}
