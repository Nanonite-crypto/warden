//! Who a caller is.
//!
//! The service is written to run with more rights than its callers, so
//! what a caller may ask for depends on who the caller is, and that is
//! never taken from what a caller says. It is asked of the connection:
//! on Windows a pipe says with whose rights its caller connected, and a
//! caller cannot make it say anything else.
//!
//! [`Known`] is that question, put to a connection. The service's end of
//! a pipe or a socket answers it from the system. Everything that is
//! decided from the answer, who may stop which scan and who is told of
//! it, is plain code that never asks the system anything, and is tested
//! with identities that the tests make up.

use std::io;

pub use warden_ipc::Identity;
use warden_ipc::memory;

/// A connection that can say who is at its other end.
pub trait Known {
    /// Who is at the other end.
    ///
    /// The service asks once for every caller, after the caller's first
    /// message. On Windows a pipe does not say before something was read
    /// from it.
    ///
    /// # Errors
    ///
    /// If the system does not say. The service then ends the
    /// conversation: a caller that it cannot name gets nothing.
    fn who(&mut self) -> io::Result<Identity>;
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
}
