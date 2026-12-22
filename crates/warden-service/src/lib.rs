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
//! - [`Known`] is the question of who a caller is, which the service asks
//!   of the connection and never of the caller, and the caller's rights
//!   with it, for a scan on that caller's behalf.
//! - [`Listener`] and [`serve`] are where callers arrive: a named pipe on
//!   Windows, a Unix socket elsewhere.
//!
//! # What there is so far
//!
//! The service runs in a terminal, started by a user, with that user's
//! rights and for callers that have them: `warden-service run --console`.
//! That is the user, or, if the service was started with an
//! administrator's rights switched on, the administrators. It
//! scans, reports progress while it does, and can be told to stop a scan.
//! Nothing is installed and nothing is kept between two runs.
//!
//! What a service for every user of a machine takes to be safe is here,
//! and is not switched on by the program: a pipe that all users may call
//! at and none of them may serve ([`Callers::Users`]), and scans that
//! list and open with the caller's rights and never with the service's
//! ([`ScansAs::Caller`]). Running under Windows' service manager, which
//! is what makes use of the two, is the next step.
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
//!   cannot hold one up, and a caller that leaves has its scan stopped;
//! - every wait for a caller has an end, so a caller that says nothing,
//!   or that does not take what it is sent, loses its place;
//! - a scan belongs to the user who asked for it, and nobody else but an
//!   administrator can stop it or is told whose it is;
//! - one user can be held to a share of the places for callers and of
//!   the scans that run at a time;
//! - a service that has more rights than a caller reads with the
//!   caller's, or not at all.

pub mod jobs;
pub mod request;

mod listen;
mod server;
mod who;

pub use jobs::{Job, Jobs, Refusal};
pub use listen::{Caller, Callers, Listener, Stopper, serve};
pub use server::{Config, Log, Patience, SERVICE_VERSION, ScansAs, Server};
pub use who::{Identity, Known, Own, Withheld, this_process};
