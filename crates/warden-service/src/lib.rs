//! Warden's service.
//!
//! The service keeps the scan engine, and other programs ask it over a
//! local connection: the command line first, the desktop app later. What
//! they say to each other is in `warden-ipc`; this crate is the side that
//! answers.
//!
//! - [`Server`] is what all callers share, and one conversation from
//!   `hello` to its end.
//! - [`Jobs`] is the scans that run, each with the number by which it is
//!   cancelled.
//! - [`request`] is the checks on what a caller asks for, before anything
//!   is done with it.
//! - [`Listener`] and [`serve`] are where callers arrive: a named pipe on
//!   Windows, a Unix socket elsewhere.
//!
//! # What there is so far
//!
//! The service runs in a terminal, started by a user, with that user's
//! rights and for that user alone: `warden-service run --console`. It
//! scans, reports progress while it does, and can be told to stop a scan.
//! Nothing is installed and nothing is kept between two runs. Running as a
//! Windows service for every user of a machine, and what that takes to be
//! safe, is the next step and is not in this crate yet.
//!
//! # Every caller is a stranger
//!
//! The conversation is built so that a caller cannot hurt the service or
//! another caller by what it sends or by what it fails to do:
//!
//! - what arrives is bounded in size and checked before it is used;
//! - a path has to be a full path on this computer that means what it
//!   says;
//! - only so many scans run and only so many callers are connected at a
//!   time;
//! - a scan does not wait for its caller, so a caller that stops reading
//!   cannot hold one up, and a caller that leaves has its scan stopped.
//!
//! Two things are not handled yet, and matter once callers are other
//! users: a caller that connects and never says a word keeps its
//! connection for as long as it likes, and on Windows so does one that
//! stops reading its report. Both take up one of the connections that the
//! service has to give.

pub mod jobs;
pub mod request;

mod listen;
mod server;

pub use jobs::{Job, Jobs, Refusal};
pub use listen::{Caller, Listener, Stopper, serve};
pub use server::{Config, Log, Patience, SERVICE_VERSION, Server};
