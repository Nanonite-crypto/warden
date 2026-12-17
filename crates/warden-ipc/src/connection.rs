//! A connection: frames and messages together, for either side.

use std::io::{Read, Write};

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
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn the_other_side_going_away_is_told_apart_from_a_fault() {
        let (near, far) = memory::pair();
        let mut service = Connection::new(far);
        drop(near);
        assert!(service.receive::<ClientMessage>().unwrap_err().is_closed());
    }
}
