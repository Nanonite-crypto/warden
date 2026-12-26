//! What Warden's service and its callers say to each other.
//!
//! The service keeps the scan engine, and other programs ask it: the
//! command line first, the desktop app later. They talk over a local
//! connection, a named pipe on Windows and a Unix socket elsewhere. This
//! crate is everything about that conversation that does not depend on
//! which of the two it is:
//!
//! - [`frame`]: how a message is told apart from the next one. Four bytes
//!   of length, then that many bytes.
//! - [`message`]: what the messages are. JSON, one object each.
//! - [`schedule`]: when a schedule runs, as a message and a person
//!   write it.
//! - [`Connection`]: both together, for either side.
//! - [`Client`]: the caller's half of a conversation, on top of that.
//! - [`memory`]: a connection that never leaves the process, for tests.
//!
//! And the one part that does depend on it:
//!
//! - [`transport`]: where the service listens, and how a caller gets
//!   there.
//!
//! The crate knows nothing of the scan engine. Where a message carries
//! something of the engine's, a detection or a report, it carries the
//! JSON that the engine writes, and whoever needs more than JSON reads it
//! with the engine's own types.
//!
//! # Whatever arrives is hostile
//!
//! The service runs with more rights than its callers, so a caller's
//! bytes are read like a file from the internet: a message has a largest
//! size, a length that lies is found out before memory is set aside for
//! it, and bytes that are not a message are an error and never a panic.
//! The other direction gets the same care, because a caller cannot be
//! sure that the program at the other end is the service.

pub mod client;
pub mod frame;
pub mod memory;
pub mod message;
#[cfg(windows)]
mod pipe;
pub mod schedule;
pub mod transport;

mod connection;

pub use client::{Client, ClientError, ScanEvent, ScanResult, ServiceInfo};
pub use connection::{Connection, Error, Timeouts};
pub use frame::{FrameError, MAX_FRAME};
pub use message::{
    Asked, By, Change, ClientMessage, Ending, ErrorCode, Exclusion, Exclusions, Found, History,
    Identity, LastRun, MAX_ENTRY, NotScanned, PART_BYTES, PROTOCOL, PassedOver, Past, PastScan,
    Progress, Quarantined, ReadAs, Record, ReportList, Returned, RunEnd, Runs, ScanEnd, ScanStart,
    ScheduleRuns, Scheduled, ScheduledFolder, Schedules, ServerMessage, Setting, Settings, Stands,
    Status, Taken, ToScan,
};
pub use schedule::{Days, NotATimeOfDay, NotDays, TimeOfDay};
#[cfg(windows)]
pub use transport::SYSTEM;
pub use transport::{Endpoint, EndpointError, Stream};
