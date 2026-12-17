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
//! - [`Connection`]: both together, for either side.
//! - [`memory`]: a connection that never leaves the process, for tests.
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

pub mod frame;
pub mod memory;
pub mod message;

mod connection;

pub use connection::{Connection, Error};
pub use frame::{FrameError, MAX_FRAME};
pub use message::{ClientMessage, ErrorCode, PROTOCOL, Progress, ServerMessage, Status};
