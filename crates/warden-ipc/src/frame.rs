//! Frames: where one message ends and the next begins.
//!
//! A connection is a stream of bytes with no marks in it. A frame is four
//! bytes that say how many bytes follow, least significant byte first, and
//! then those bytes. Nothing else: no checksum, because the connection
//! never leaves the machine, and no type, because the bytes say what they
//! are.
//!
//! A frame holds at least one byte and at most [`MAX_FRAME`]. A length
//! outside of that is an error, and the connection is of no use afterwards:
//! what follows a wrong length cannot be told from a frame.

use std::io::{self, Read, Write};

/// The largest frame, in bytes: one mebibyte.
///
/// No message needs more: what can grow without a bound, the lists of a
/// report, is sent in parts (see [`crate::message`]). A length above the
/// limit is a mistake or an attack, and neither is given the memory.
pub const MAX_FRAME: usize = 1 << 20;

/// Why a frame could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The other side closed the connection between two frames. The
    /// orderly end of a conversation.
    #[error("the connection was closed")]
    Closed,
    /// The connection ended inside a frame.
    #[error("the connection ended inside a message: {got} of {expected} bytes arrived")]
    Truncated {
        /// How many bytes the frame said it had, its four bytes of length
        /// included.
        expected: usize,
        /// How many arrived.
        got: usize,
    },
    /// A frame said that it holds no bytes.
    #[error("a message of no bytes")]
    Empty,
    /// A frame is larger than [`MAX_FRAME`].
    #[error("a message of {length} bytes, where the largest is {MAX_FRAME}")]
    TooLarge {
        /// The length the frame has, or says it has.
        length: usize,
    },
    /// Reading or writing failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Reads one frame into `frame`, replacing what was in it.
///
/// Memory is taken as the bytes arrive, not as the length announces them:
/// a sender that promises a mebibyte and sends nothing costs four bytes.
///
/// # Errors
///
/// [`FrameError::Closed`] if the stream ends before the frame's first
/// byte, and the other errors as their names say.
pub fn read_frame(reader: &mut impl Read, frame: &mut Vec<u8>) -> Result<(), FrameError> {
    frame.clear();
    let mut length = [0_u8; 4];
    let mut got = 0;
    while got < length.len() {
        match reader.read(&mut length[got..]) {
            Ok(0) if got == 0 => return Err(FrameError::Closed),
            Ok(0) => {
                return Err(FrameError::Truncated {
                    expected: length.len(),
                    got,
                });
            }
            Ok(count) => got += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    // A length of 32 bits fits a `usize` on every system Warden builds for.
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 {
        return Err(FrameError::Empty);
    }
    if length > MAX_FRAME {
        return Err(FrameError::TooLarge { length });
    }
    let read = reader.take(length as u64).read_to_end(frame)?;
    if read < length {
        return Err(FrameError::Truncated {
            expected: 4 + length,
            got: 4 + read,
        });
    }
    Ok(())
}

/// Writes `bytes` as one frame, and hands it to the stream at once.
///
/// # Errors
///
/// [`FrameError::Empty`] and [`FrameError::TooLarge`] before anything is
/// written, so that a message that cannot be framed does not break the
/// connection for the ones after it.
pub fn write_frame(writer: &mut impl Write, bytes: &[u8]) -> Result<(), FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::Empty);
    }
    if bytes.len() > MAX_FRAME {
        return Err(FrameError::TooLarge {
            length: bytes.len(),
        });
    }
    // In one piece: a frame that is written in two parts can arrive in two
    // parts, and the other side would wake up for four bytes.
    let mut framed = Vec::with_capacity(4 + bytes.len());
    // The largest frame is far below what 32 bits hold.
    framed.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    framed.extend_from_slice(bytes);
    writer.write_all(&framed)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use proptest::prelude::*;

    use super::*;

    fn framed(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_frame(&mut out, bytes).unwrap();
        out
    }

    #[test]
    fn a_frame_is_its_length_and_its_bytes() {
        assert_eq!(framed(b"abc"), [3, 0, 0, 0, b'a', b'b', b'c']);
    }

    #[test]
    fn frames_come_back_one_at_a_time() {
        let mut stream = framed(b"first");
        stream.extend(framed(b"second"));
        let mut reader = Cursor::new(stream);
        let mut frame = Vec::new();
        read_frame(&mut reader, &mut frame).unwrap();
        assert_eq!(frame, b"first");
        read_frame(&mut reader, &mut frame).unwrap();
        assert_eq!(frame, b"second");
        assert!(matches!(
            read_frame(&mut reader, &mut frame),
            Err(FrameError::Closed)
        ));
    }

    #[test]
    fn an_end_inside_the_length_is_not_an_orderly_end() {
        let mut reader = Cursor::new(vec![5, 0]);
        let error = read_frame(&mut reader, &mut Vec::new()).unwrap_err();
        assert!(matches!(
            error,
            FrameError::Truncated {
                expected: 4,
                got: 2
            }
        ));
    }

    #[test]
    fn an_end_inside_the_bytes_says_how_far_it_got() {
        let mut stream = framed(b"hello");
        stream.truncate(6);
        let error = read_frame(&mut Cursor::new(stream), &mut Vec::new()).unwrap_err();
        assert!(matches!(
            error,
            FrameError::Truncated {
                expected: 9,
                got: 6
            }
        ));
    }

    #[test]
    fn no_bytes_are_no_frame() {
        assert!(matches!(
            write_frame(&mut Vec::new(), b""),
            Err(FrameError::Empty)
        ));
        let error = read_frame(&mut Cursor::new(vec![0, 0, 0, 0]), &mut Vec::new()).unwrap_err();
        assert!(matches!(error, FrameError::Empty));
    }

    #[test]
    fn the_largest_frame_goes_through_and_one_byte_more_does_not() {
        let largest = vec![b'x'; MAX_FRAME];
        let stream = framed(&largest);
        let mut frame = Vec::new();
        read_frame(&mut Cursor::new(stream), &mut frame).unwrap();
        assert_eq!(frame.len(), MAX_FRAME);

        let too_large = vec![b'x'; MAX_FRAME + 1];
        let mut out = Vec::new();
        assert!(matches!(
            write_frame(&mut out, &too_large),
            Err(FrameError::TooLarge { .. })
        ));
        assert!(
            out.is_empty(),
            "nothing is written of a frame that is refused"
        );
    }

    #[test]
    fn a_length_that_lies_gets_no_memory() {
        // Four gigabytes are announced and nothing follows.
        let mut frame = Vec::new();
        let error = read_frame(&mut Cursor::new(vec![0xFF; 4]), &mut frame).unwrap_err();
        assert!(matches!(
            error,
            FrameError::TooLarge {
                length: 0xFFFF_FFFF
            }
        ));
        assert_eq!(frame.capacity(), 0);

        // A mebibyte is announced, which is allowed, and three bytes follow.
        let mut stream = (MAX_FRAME as u32).to_le_bytes().to_vec();
        stream.extend_from_slice(b"abc");
        let error = read_frame(&mut Cursor::new(stream), &mut frame).unwrap_err();
        assert!(matches!(error, FrameError::Truncated { got: 7, .. }));
        assert!(
            frame.capacity() < 4096,
            "memory follows the bytes that arrive"
        );
    }

    /// A reader that hands out one byte at a time, as a connection may.
    struct Dribble(Cursor<Vec<u8>>);

    impl Read for Dribble {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let end = buffer.len().min(1);
            self.0.read(&mut buffer[..end])
        }
    }

    proptest! {
        #[test]
        fn what_is_written_is_what_is_read(
            messages in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..2000), 0..8),
        ) {
            let mut stream = Vec::new();
            for message in &messages {
                write_frame(&mut stream, message).unwrap();
            }
            let mut reader = Dribble(Cursor::new(stream));
            let mut frame = Vec::new();
            for message in &messages {
                read_frame(&mut reader, &mut frame).unwrap();
                prop_assert_eq!(&frame, message);
            }
            prop_assert!(matches!(read_frame(&mut reader, &mut frame), Err(FrameError::Closed)));
        }

        #[test]
        fn any_bytes_are_a_frame_or_an_error(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let mut reader = Cursor::new(bytes);
            let mut frame = Vec::new();
            // Read until the stream is used up; it must end in an error
            // and never in a panic or a loop.
            for _ in 0..64 {
                if read_frame(&mut reader, &mut frame).is_err() {
                    return Ok(());
                }
                prop_assert!(!frame.is_empty());
            }
            prop_assert!(false, "64 bytes cannot hold 64 frames");
        }
    }
}
