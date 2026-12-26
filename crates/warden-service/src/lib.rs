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
//! - [`installed`] is the service as Windows' service manager runs it,
//!   and how it gets onto a computer and off it again.
//! - [`log`] is the file that an installed service writes what it does
//!   to.
//! - [`state`] is what the service keeps from one run to the next, and
//!   what it does with a file of its own that it cannot use: the
//!   settings, and the record of who changed what.
//! - [`history`] is the scans that it ran, as it keeps them.
//! - [`exclusions`] is the folders that its scans leave out, and
//!   [`places`] is what the system is asked about a folder for that.
//! - [`schedules`] is the scans that an administrator set for a time
//!   of day, as they are kept, and what the service remembers about
//!   each, and [`clock`] is the clock that they go by. Nothing runs
//!   them yet.
//! - [`quarantine`] is the quarantine that the service keeps for the
//!   whole computer: how a caller's file is taken into it with that
//!   caller's rights, who may see which entry, and how much it holds.
//! - [`packages`] is the way to a file's package for a scan that the
//!   service makes with its own rights, which goes by no name. No such
//!   scan is made yet, so nothing but the tests goes that way.
//!
//! # What there is so far
//!
//! The service runs in one of two ways.
//!
//! **In a terminal**, started by a user, with that user's rights and for
//! callers that have them: `warden-service run --console`. That is the
//! user, or, if the service was started with an administrator's rights
//! switched on, the administrators. Nothing is installed, and nothing
//! is kept between two runs unless the service is given a folder for
//! that.
//!
//! **Installed**, on Windows: `warden service install` registers it, and
//! Windows starts it with the computer, with the system's rights, for
//! every user who is logged on. What makes that safe is switched on by
//! the installed service and by nothing else: a pipe that all users may
//! call at and none of them may serve ([`Callers::Users`]), in a part
//! of the pipe names where no user can listen; scans that list and open
//! with the caller's rights and never with the service's
//! ([`ScansAs::Caller`]); and a share of the places and the scans for
//! every user ([`Config::installed`]).
//!
//! Either way it scans, reports progress while it does, and can be told
//! to stop a scan. With a folder for its state, which the installed
//! service always has, it keeps its settings, who changed them, which
//! scans it ran, and which folders its scans leave out.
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

pub mod clock;
pub mod exclusions;
pub mod history;
pub mod installed;
pub mod jobs;
pub mod log;
pub mod packages;
pub mod places;
pub mod quarantine;
pub mod request;
pub mod schedules;
pub mod state;

mod listen;
mod server;
mod who;
#[cfg(windows)]
mod win;

pub use jobs::{Job, Jobs, Refusal};
pub use listen::{Caller, Callers, Listener, Stopper, serve};
pub use server::{
    Config, LEFT_BEHIND_AT_MOST, LIST_EVERY, LOOK_EVERY, Log, NO_LOOK_SAID_AFTER, Patience,
    QUARANTINE_USERS_FILE, RECORD_FILE, SECOND_TRY, SERVICE_VERSION, ScansAs, Server, WATCH_LOOKS,
    kept_files,
};
pub use who::{BelowOrdinary, Identity, Known, Own, Withheld, this_process};
