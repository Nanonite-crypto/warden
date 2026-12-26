//! Who a caller is.
//!
//! The service is written to run with more rights than its callers, so
//! what a caller may ask for depends on who the caller is, and that is
//! never taken from what a caller says. It is asked of the connection:
//! on Windows a pipe says with whose rights its caller connected, and a
//! caller cannot make it say anything else. It is asked before the
//! caller's first word, and the caller is whoever made the connection:
//! see [`Known::who`] for the one kind of caller that this leaves out.
//!
//! [`Known`] is that question, put to a connection. The service's end of
//! a pipe or a socket answers it from the system. Everything that is
//! decided from the answer, who may stop which scan and who is told of
//! it, is plain code that never asks the system anything, and is tested
//! with identities that the tests make up.
//!
//! # With whose rights
//!
//! Knowing a caller is not yet scanning for it. A service that has more
//! rights than its caller and scans with its own reads what the caller
//! may not, and tells the caller. So the connection is asked a second
//! thing: the caller's [`Rights`], for a scan to list and open with. On
//! Windows a pipe hands them over if the caller, when it connected, let
//! the other end act for it. A caller that only let itself be looked at
//! gets no scan from a service that scans with its callers' rights. It
//! is told why, and nothing is scanned with the service's rights
//! instead.

use std::io;
use std::sync::Arc;

use warden_engine::Rights;
pub use warden_ipc::Identity;
use warden_ipc::memory;

/// A connection that can say who is at its other end, and hand over
/// that caller's rights.
pub trait Known {
    /// Who is at the other end.
    ///
    /// The service asks once for every caller, when the caller has
    /// connected and before it has said anything. The answer is who made
    /// the connection, and it stays the answer whoever writes on the
    /// connection later.
    ///
    /// On Windows a caller chooses, when it opens the pipe, whether
    /// Windows notes who it is at that moment or takes that along with
    /// each message it writes. A caller of the second kind is nobody
    /// until it has written, and is whoever wrote last after that. The
    /// service takes callers of the first kind only: for the second,
    /// this fails.
    ///
    /// # Errors
    ///
    /// If the system does not say. The service then ends the
    /// conversation: a caller that it cannot name gets nothing. And if
    /// the system names a caller that no service takes, with
    /// [`BelowOrdinary`] as the error.
    fn who(&mut self) -> io::Result<Identity>;

    /// The rights of whoever is at the other end, for a scan on that
    /// caller's behalf to list and open with.
    ///
    /// Asked once for a caller, right after [`who`](Self::who), and only
    /// by a service that scans with its callers' rights. What is handed
    /// over describes the same caller as `who` did, for as long as it is
    /// kept: it does not go back to the connection to ask again.
    ///
    /// # Errors
    ///
    /// If the connection has none to give, and why: see [`Withheld`].
    fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld>;
}

/// A caller that the system names and that the service does not take:
/// a program that runs below the level of an ordinary program.
///
/// Windows gives every program a level. Ordinary programs are at the
/// medium one, those with an administrator's rights at the high one,
/// and below medium run the programs that are trusted least, such as
/// the part of a browser that reads web pages. Windows itself lets
/// nothing write to what is above its own level, so such a program
/// cannot send the service a request. It can open the service's pipe to
/// read from it, though, and would then hold a place. And whether a
/// caller has an administrator's rights is decided by a group, not by
/// the level: a program with that group below medium would be taken for
/// an administrator.
///
/// So below medium nobody is a caller. A connection whose system has
/// such levels answers [`Known::who`] with this, inside an
/// [`io::Error`], and the service lets the caller go before it has a
/// place or a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BelowOrdinary;

impl std::fmt::Display for BelowOrdinary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the caller runs below the level of an ordinary program")
    }
}

impl std::error::Error for BelowOrdinary {}

impl From<BelowOrdinary> for io::Error {
    fn from(refusal: BelowOrdinary) -> Self {
        Self::new(io::ErrorKind::PermissionDenied, refusal)
    }
}

impl BelowOrdinary {
    /// Whether `error` says this.
    #[must_use]
    pub fn is_said_by(error: &io::Error) -> bool {
        error.get_ref().is_some_and(|inner| inner.is::<Self>())
    }
}

/// Why a connection does not hand over its caller's rights.
#[derive(Debug)]
pub enum Withheld {
    /// The caller connected in a way that lets the other end see who it
    /// is, and not act for it.
    ByTheCaller,
    /// The system did not hand them over.
    BySystem(io::Error),
}

/// The rights of a caller that has the very rights the service runs
/// with: there is nothing to take on, and nothing to lay down.
///
/// That is a caller in the service's own process, and on systems other
/// than Windows every caller, because the socket lets in its owner and
/// nobody else.
#[derive(Debug, Clone, Copy, Default)]
pub struct Own;

impl Rights for Own {
    fn take_on(&self) -> io::Result<()> {
        Ok(())
    }

    fn lay_down(&self) {}
}

/// The identity of everything that shares the service's process: the
/// caller at the other end of a connection in memory.
#[must_use]
pub fn this_process() -> Identity {
    Identity {
        user: "this process".to_owned(),
        administrator: false,
    }
}

/// A connection in memory has both its ends in the service's own
/// process.
impl Known for memory::Stream {
    fn who(&mut self) -> io::Result<Identity> {
        Ok(this_process())
    }

    fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld> {
        Ok(Arc::new(Own))
    }
}
