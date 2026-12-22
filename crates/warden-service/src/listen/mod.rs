//! Where the service waits for callers.
//!
//! A [`Listener`] is bound to an [`Endpoint`] and hands out one
//! connection for each caller that arrives: on Windows the server's end of
//! a named pipe, elsewhere of a Unix socket. [`serve`] is the loop around
//! it: every caller gets a thread of its own until there are as many as
//! the service takes, and the loop ends when the service is stopped.
//!
//! The connection is a [`Caller`], and not the stream that a caller has
//! of it: the service's end can be told how long a read or a write may
//! take, which is what lets the service give up on a caller that has
//! stopped talking or stopped listening.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use warden_engine::Rights;
use warden_ipc::{Endpoint, Identity, Timeouts};

use crate::server::Server;
use crate::who::{Known, Withheld};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as system;
#[cfg(windows)]
use windows as system;
#[cfg(windows)]
pub(crate) use windows::{asks_as_an_administrator, own_user};

/// How long a service that was stopped waits for its scans to end.
const STOP_PATIENCE: Duration = Duration::from_secs(10);

/// After how many failures in a row to take a caller the service gives up
/// listening.
const ACCEPT_FAILURES: u32 = 50;

/// Whom an endpoint lets in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Callers {
    /// Whoever owns the endpoint and nobody else: the user who runs the
    /// service. For a service that is its user's own program, as the one
    /// in a terminal is.
    #[default]
    Owner,
    /// Every user who is logged on at this computer. For a service that
    /// runs for all of them, and which then has to scan with each
    /// caller's own rights: see [`ScansAs::Caller`](crate::ScansAs).
    /// Only Windows has this.
    Users,
}

/// The service's end of an endpoint.
#[derive(Debug)]
pub struct Listener {
    endpoint: Endpoint,
    inner: system::Listener,
}

impl Listener {
    /// Starts listening at `endpoint`, for its owner.
    ///
    /// # Errors
    ///
    /// If somebody listens there already, or the system refuses.
    pub fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        Self::bind_for(endpoint, Callers::Owner)
    }

    /// Starts listening at `endpoint`, for `callers`.
    ///
    /// # Errors
    ///
    /// As [`bind`](Self::bind), and [`io::ErrorKind::Unsupported`] for
    /// [`Callers::Users`] on a system other than Windows.
    pub fn bind_for(endpoint: &Endpoint, callers: Callers) -> io::Result<Self> {
        Ok(Self {
            endpoint: endpoint.clone(),
            inner: system::Listener::bind(endpoint, callers)?,
        })
    }

    /// Where this listens.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Waits for the next caller and returns the connection to it.
    /// [`serve`] calls this in a loop; a program that wants to answer
    /// callers itself, a stand-in for the service in a test, can too.
    ///
    /// # Errors
    ///
    /// If the system fails to hand a caller over.
    pub fn accept(&self) -> io::Result<Caller> {
        self.inner.accept().map(Caller)
    }
}

/// The service's end of the connection to one caller.
///
/// It reads and writes as any stream does. Unlike the caller's end it
/// takes a limit for either, through [`Timeouts`]: a read or a write that
/// is not done in its time fails, and the connection is of no more use.
#[derive(Debug)]
pub struct Caller(system::Caller);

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

impl Known for Caller {
    /// On Windows the pipe is asked with whose rights the caller
    /// connected. Elsewhere the socket lets in its owner and nobody else,
    /// so a caller is the owner.
    fn who(&mut self) -> io::Result<Identity> {
        self.0.who()
    }

    /// On Windows what the pipe hands over, if the caller let it.
    /// Elsewhere a caller is the socket's owner, whose rights the
    /// service has: there is nothing to take on.
    fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld> {
        self.0.rights()
    }
}

impl Timeouts for Caller {
    fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(limit)
    }

    fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(limit)
    }
}

/// What stops a service that [`serve`] runs.
#[derive(Debug, Clone)]
pub struct Stopper {
    server: Arc<Server>,
    endpoint: Endpoint,
}

impl Stopper {
    /// What stops `server` while it listens at `endpoint`.
    #[must_use]
    pub fn new(server: &Arc<Server>, endpoint: &Endpoint) -> Self {
        Self {
            server: Arc::clone(server),
            endpoint: endpoint.clone(),
        }
    }

    /// Stops the service: its scans are asked to end, and [`serve`]
    /// returns when they have.
    pub fn stop(&self) {
        self.server.stop();
        // The loop waits for a caller and looks at nothing else in the
        // meantime. A caller that says nothing and leaves wakes it.
        let _ = self.endpoint.knock();
    }
}

/// Takes callers at `listener` and gives each a thread, until the service
/// is stopped. Then waits a while for the scans that still run to end.
///
/// # Errors
///
/// If taking callers fails again and again.
pub fn serve(server: &Arc<Server>, listener: &Listener) -> io::Result<()> {
    let mut failures = 0;
    loop {
        let stream = match listener.accept() {
            Ok(stream) => stream,
            Err(_) if server.is_stopping() => break,
            Err(error) => {
                failures += 1;
                if failures >= ACCEPT_FAILURES {
                    return Err(error);
                }
                // Out of handles, most likely. A moment later there may be
                // some again.
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        failures = 0;
        if server.is_stopping() {
            break;
        }
        let Some(admitted) = server.admit() else {
            server.turn_away(stream);
            continue;
        };
        let conversation = thread::Builder::new()
            .name("warden-caller".to_owned())
            .spawn(move || admitted.server().handle(stream));
        // If there was no thread to be had, the caller went with the
        // closure: it is counted out, and sees its connection close.
        drop(conversation);
    }
    // The scans were asked to end when the service was. Their reports are
    // still on their way.
    let _ = server.jobs().wait_until_idle(STOP_PATIENCE);
    Ok(())
}
