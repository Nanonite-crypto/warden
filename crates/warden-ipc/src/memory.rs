//! A connection that never leaves the process.
//!
//! Two ends, and what is written into one is read from the other. It
//! behaves as a pipe does where it matters: a read waits until there is
//! something, and when one end is dropped, the other reads the end of the
//! stream and its writes fail. Tests use it to put a caller and the
//! service into one process, on every system.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

/// One direction: the bytes on their way, and whether either end is gone.
#[derive(Debug, Default)]
struct Lane {
    state: Mutex<LaneState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct LaneState {
    bytes: VecDeque<u8>,
    writer_gone: bool,
    reader_gone: bool,
}

impl Lane {
    fn lock(&self) -> MutexGuard<'_, LaneState> {
        // A lock that was held by a thread that panicked still guards
        // plain bytes; they are as good as they were.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// One end of a connection in memory.
#[derive(Debug)]
pub struct Stream {
    incoming: Arc<Lane>,
    outgoing: Arc<Lane>,
}

/// Makes a connection in memory and returns its two ends.
#[must_use]
pub fn pair() -> (Stream, Stream) {
    let one = Arc::new(Lane::default());
    let other = Arc::new(Lane::default());
    (
        Stream {
            incoming: Arc::clone(&one),
            outgoing: Arc::clone(&other),
        },
        Stream {
            incoming: other,
            outgoing: one,
        },
    )
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.incoming.lock();
        while state.bytes.is_empty() && !state.writer_gone {
            state = self
                .incoming
                .changed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let count = buffer.len().min(state.bytes.len());
        for (slot, byte) in buffer.iter_mut().zip(state.bytes.drain(..count)) {
            *slot = byte;
        }
        Ok(count)
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut state = self.outgoing.lock();
        if state.reader_gone {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the other end of the connection is gone",
            ));
        }
        state.bytes.extend(bytes);
        drop(state);
        self.outgoing.changed.notify_all();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.outgoing.lock().writer_gone = true;
        self.outgoing.changed.notify_all();
        self.incoming.lock().reader_gone = true;
        self.incoming.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Duration;

    use super::*;

    #[test]
    fn what_goes_in_one_end_comes_out_of_the_other() {
        let (mut near, mut far) = pair();
        near.write_all(b"ping").unwrap();
        let mut buffer = [0_u8; 4];
        far.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"ping");

        far.write_all(b"pong").unwrap();
        near.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"pong");
    }

    #[test]
    fn a_read_waits_for_a_write_from_another_thread() {
        let (mut near, mut far) = pair();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            near.write_all(b"late").unwrap();
            near
        });
        let mut buffer = [0_u8; 4];
        far.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"late");
        drop(writer.join().unwrap());
    }

    #[test]
    fn a_dropped_end_is_the_end_of_the_stream_for_the_other() {
        let (mut near, mut far) = pair();
        near.write_all(b"last words").unwrap();
        drop(near);

        let mut rest = Vec::new();
        far.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"last words", "what was written before is still read");
        assert_eq!(
            far.write(b"anybody?").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn a_reader_that_waits_is_woken_when_the_writer_goes() {
        let (near, mut far) = pair();
        let dropper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            drop(near);
        });
        let mut buffer = [0_u8; 1];
        assert_eq!(far.read(&mut buffer).unwrap(), 0);
        dropper.join().unwrap();
    }
}
