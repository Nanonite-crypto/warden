//! A connection: frames and messages together, for either side.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::frame::{self, FrameError};

/// Why a message could not be sent or received.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The frame around the message.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// What arrived is not a message that this side knows. The frame was
    /// whole, so the connection can still be used.
    #[error("not a message this side knows: {0}")]
    Unknown(#[source] serde_json::Error),
    /// A message could not be written as JSON. A mistake in this program.
    #[error("a message could not be written: {0}")]
    Encode(#[source] serde_json::Error),
}

impl Error {
    /// Whether the other side ended the conversation between two messages.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        matches!(self, Self::Frame(FrameError::Closed))
    }

    /// Whether the time ran out that a message was given: to arrive with
    /// [`Connection::receive_within`], or to be taken with
    /// [`Connection::send_within`].
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        matches!(
            self,
            Self::Frame(FrameError::Io(error))
                if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
        )
    }
}

/// A stream whose reads and writes can be given a time to finish in.
///
/// A read or a write that does not finish in its time fails with
/// [`io::ErrorKind::TimedOut`] or [`io::ErrorKind::WouldBlock`], whichever
/// the system has for it.
pub trait Timeouts {
    /// How long one read may wait for bytes. `None` is for ever.
    ///
    /// # Errors
    ///
    /// If the stream cannot be told.
    fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()>;

    /// How long one write may wait for room. `None` is for ever.
    ///
    /// # Errors
    ///
    /// If the stream cannot be told.
    fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()>;
}

fn out_of_time() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the time for the message ran out")
}

/// What is left of the time until `end`, if any is.
fn left_until(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(out_of_time)
}

/// Reads one message within limits: its first byte may take `wait`, and
/// from then on all of it has `whole`.
///
/// One limit for every read would not do. A side that sends a byte just
/// before each limit runs out would keep the other waiting for as long as
/// it likes, a megabyte long.
struct Paced<'a, S> {
    stream: &'a mut S,
    wait: Duration,
    whole: Duration,
    /// When the message has to be complete. Unknown until it has begun.
    end: Option<Instant>,
}

impl<S: Read + Timeouts> Read for Paced<'_, S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = match self.end {
            None => self.wait,
            Some(end) => left_until(end)?,
        };
        self.stream.set_read_timeout(Some(limit))?;
        let read = self.stream.read(buffer)?;
        if self.end.is_none() && read > 0 {
            self.end = Some(Instant::now() + self.whole);
        }
        Ok(read)
    }
}

/// Writes one message, all of which has to be taken by `end`.
struct Timed<'a, S> {
    stream: &'a mut S,
    end: Instant,
}

impl<S: Write + Timeouts> Write for Timed<'_, S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(left_until(self.end)?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Sends and receives messages over a stream of bytes.
///
/// The stream is anything that reads and writes: a named pipe, a Unix
/// socket, or the two ends that [`crate::memory::pair`] makes.
#[derive(Debug)]
pub struct Connection<S> {
    stream: S,
    frame: Vec<u8>,
}

impl<S: Read + Write> Connection<S> {
    /// A connection over `stream`.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            frame: Vec::new(),
        }
    }

    /// Sends one message.
    ///
    /// # Errors
    ///
    /// If the message does not fit a frame, or the stream refuses it.
    pub fn send<M: Serialize>(&mut self, message: &M) -> Result<(), Error> {
        let bytes = serde_json::to_vec(message).map_err(Error::Encode)?;
        frame::write_frame(&mut self.stream, &bytes)?;
        Ok(())
    }

    /// Waits for one message.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] if a whole frame arrived that is not an `M`;
    /// the next call reads the next frame. Any other error means that the
    /// connection is over.
    pub fn receive<M: DeserializeOwned>(&mut self) -> Result<M, Error> {
        frame::read_frame(&mut self.stream, &mut self.frame)?;
        serde_json::from_slice(&self.frame).map_err(Error::Unknown)
    }

    /// The stream underneath, for what only its kind can answer: who is
    /// at the other end of a pipe.
    pub fn stream(&self) -> &S {
        &self.stream
    }

    /// The stream underneath, for a question that changes it for a
    /// moment: a pipe is asked who its caller is by taking on the
    /// caller's identity and laying it down again.
    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }
}

impl<S: Read + Write + Timeouts> Connection<S> {
    /// Waits for one message, and not for ever: `wait` for its first
    /// byte, and from that byte on `whole` for all of it.
    ///
    /// This is how a side reads that takes the other for a stranger. A
    /// stranger may be silent, or begin a message and never end it.
    ///
    /// # Errors
    ///
    /// As [`receive`](Self::receive), and an error that
    /// [`is_timeout`](Error::is_timeout) if either time ran out. The
    /// connection is over then: part of a message may have been read.
    pub fn receive_within<M: DeserializeOwned>(
        &mut self,
        wait: Duration,
        whole: Duration,
    ) -> Result<M, Error> {
        let mut paced = Paced {
            stream: &mut self.stream,
            wait,
            whole,
            end: None,
        };
        let read = frame::read_frame(&mut paced, &mut self.frame);
        // The limits were for this message. What the connection does next
        // sets its own.
        let _ = self.stream.set_read_timeout(None);
        read?;
        serde_json::from_slice(&self.frame).map_err(Error::Unknown)
    }

    /// Sends one message, all of which the other side has to take within
    /// `limit`.
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send), and an error that
    /// [`is_timeout`](Error::is_timeout) if the time ran out. The
    /// connection is over then: part of the message may have been sent.
    pub fn send_within<M: Serialize>(&mut self, message: &M, limit: Duration) -> Result<(), Error> {
        let bytes = serde_json::to_vec(message).map_err(Error::Encode)?;
        let mut timed = Timed {
            stream: &mut self.stream,
            end: Instant::now() + limit,
        };
        let written = frame::write_frame(&mut timed, &bytes);
        let _ = self.stream.set_write_timeout(None);
        written?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;
    use crate::memory;
    use crate::message::{ClientMessage, PROTOCOL, ServerMessage};

    #[test]
    fn a_message_goes_over_and_the_answer_comes_back() {
        let (near, far) = memory::pair();
        let mut caller = Connection::new(near);
        let mut service = Connection::new(far);

        let hello = ClientMessage::Hello {
            protocol: PROTOCOL,
            client: "test".to_owned(),
        };
        caller.send(&hello).unwrap();
        assert_eq!(service.receive::<ClientMessage>().unwrap(), hello);

        let answer = ServerMessage::Accepted { id: 1, job: 2 };
        service.send(&answer).unwrap();
        assert_eq!(caller.receive::<ServerMessage>().unwrap(), answer);
    }

    #[test]
    fn a_frame_that_is_no_message_leaves_the_connection_usable() {
        let (mut near, far) = memory::pair();
        let mut service = Connection::new(far);
        frame::write_frame(&mut near, b"{\"type\":\"nonsense\"}").unwrap();
        frame::write_frame(&mut near, b"{\"type\":\"status\",\"id\":4}").unwrap();

        let error = service.receive::<ClientMessage>().unwrap_err();
        assert!(matches!(error, Error::Unknown(_)));
        assert!(!error.is_closed());
        assert_eq!(
            service.receive::<ClientMessage>().unwrap(),
            ClientMessage::Status { id: 4 }
        );
    }

    fn hello() -> ClientMessage {
        ClientMessage::Hello {
            protocol: PROTOCOL,
            client: "test".to_owned(),
        }
    }

    #[test]
    fn a_message_that_comes_in_time_is_received_and_the_limits_end_with_it() {
        let (near, far) = memory::pair();
        let mut caller = Connection::new(near);
        let mut service = Connection::new(far);
        caller
            .send_within(&hello(), Duration::from_secs(5))
            .unwrap();
        let heard: ClientMessage = service
            .receive_within(Duration::from_secs(5), Duration::from_secs(5))
            .unwrap();
        assert_eq!(heard, hello());

        // A read without a limit waits again for as long as it takes.
        let later = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            caller.send(&hello()).unwrap();
            caller
        });
        assert_eq!(service.receive::<ClientMessage>().unwrap(), hello());
        drop(later.join().unwrap());
    }

    #[test]
    fn silence_runs_out_of_time() {
        let (near, far) = memory::pair();
        let mut service = Connection::new(far);
        let started = Instant::now();
        let error = service
            .receive_within::<ClientMessage>(Duration::from_millis(80), Duration::from_secs(5))
            .unwrap_err();
        assert!(error.is_timeout(), "{error}");
        assert!(!error.is_closed());
        assert!(started.elapsed() >= Duration::from_millis(80));
        drop(near);
    }

    #[test]
    fn a_message_that_trickles_in_has_one_time_for_all_of_it() {
        // A byte every twenty thousandths of a second: each comes long
        // before a wait for the next byte would give up, and the message
        // would take more than a second to arrive.
        let (mut near, far) = memory::pair();
        let mut service = Connection::new(far);
        let long = ClientMessage::Hello {
            protocol: PROTOCOL,
            client: "a caller whose name is long enough to take a while".to_owned(),
        };
        let bytes = serde_json::to_vec(&long).unwrap();
        let mut framed = (bytes.len() as u32).to_le_bytes().to_vec();
        framed.extend(bytes);
        assert!(framed.len() > 80, "{}", framed.len());
        let trickle = std::thread::spawn(move || {
            for byte in framed {
                if near.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            near
        });

        let started = Instant::now();
        let error = service
            .receive_within::<ClientMessage>(Duration::from_secs(5), Duration::from_millis(200))
            .unwrap_err();
        let took = started.elapsed();
        assert!(error.is_timeout(), "{error}");
        assert!(took >= Duration::from_millis(200), "{took:?}");
        assert!(took < Duration::from_millis(900), "{took:?}");
        drop(service);
        drop(trickle.join().unwrap());
    }

    #[test]
    fn a_message_that_nobody_takes_runs_out_of_time() {
        // Room for sixteen bytes, and nobody reads.
        let (near, far) = memory::pair_with_room(16);
        let mut service = Connection::new(far);
        let started = Instant::now();
        let error = service
            .send_within(
                &ServerMessage::Accepted { id: 1, job: 2 },
                Duration::from_millis(80),
            )
            .unwrap_err();
        assert!(error.is_timeout(), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(80));
        drop(near);
    }

    #[test]
    fn the_other_side_going_away_is_told_apart_from_a_fault() {
        let (near, far) = memory::pair();
        let mut service = Connection::new(far);
        drop(near);
        assert!(service.receive::<ClientMessage>().unwrap_err().is_closed());
    }
}
