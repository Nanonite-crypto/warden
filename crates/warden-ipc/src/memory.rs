//! A connection that never leaves the process.
//!
//! Two ends, and what is written into one is read from the other. It
//! behaves as a pipe does where it matters: a read waits until there is
//! something, and when one end is dropped, the other reads the end of the
//! stream and its writes fail. Tests use it to put a caller and the
//! service into one process, on every system.
//!
//! A pipe also has only so much room for what was written and not yet
//! read, and a write waits when it is full. [`pair`] makes a connection
//! with room for everything; [`pair_with_room`] makes one that can fill
//! up, for the tests of a side that stops reading. Reads and writes can
//! be given a time to finish in, as those of a pipe can.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::connection::Timeouts;

/// One direction: the bytes on their way, and whether either end is gone.
#[derive(Debug)]
struct Lane {
    state: Mutex<LaneState>,
    changed: Condvar,
    /// How many bytes can be on their way at a time.
    room: usize,
}

#[derive(Debug, Default)]
struct LaneState {
    bytes: VecDeque<u8>,
    writer_gone: bool,
    reader_gone: bool,
}

impl Lane {
    fn with_room(room: usize) -> Self {
        Self {
            state: Mutex::default(),
            changed: Condvar::new(),
            room,
        }
    }

    /// Waits for the lane to change, until `end` at the latest. Returns
    /// `None` if the time ran out.
    fn wait<'a>(
        &self,
        state: MutexGuard<'a, LaneState>,
        end: Option<Instant>,
    ) -> Option<MutexGuard<'a, LaneState>> {
        // A lock that a thread held when it panicked still guards plain
        // bytes.
        let Some(end) = end else {
            return Some(
                self.changed
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
        };
        let left = end.checked_duration_since(Instant::now())?;
        let (state, _) = self
            .changed
            .wait_timeout(state, left)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(state)
    }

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
    read_limit: Option<Duration>,
    write_limit: Option<Duration>,
}

/// Makes a connection in memory and returns its two ends. What is written
/// is taken at once, however much has not been read yet.
#[must_use]
pub fn pair() -> (Stream, Stream) {
    pair_with_room(usize::MAX)
}

/// Makes a connection in memory that holds at most `room` bytes on their
/// way in either direction. A write waits when there is no room, as a
/// write to a pipe does when its reader has stopped reading.
#[must_use]
pub fn pair_with_room(room: usize) -> (Stream, Stream) {
    let room = room.max(1);
    let one = Arc::new(Lane::with_room(room));
    let other = Arc::new(Lane::with_room(room));
    (
        Stream {
            incoming: Arc::clone(&one),
            outgoing: Arc::clone(&other),
            read_limit: None,
            write_limit: None,
        },
        Stream {
            incoming: other,
            outgoing: one,
            read_limit: None,
            write_limit: None,
        },
    )
}

fn timed_out(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, what)
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let end = self.read_limit.map(|limit| Instant::now() + limit);
        let mut state = self.incoming.lock();
        while state.bytes.is_empty() && !state.writer_gone {
            state = self
                .incoming
                .wait(state, end)
                .ok_or_else(|| timed_out("nothing arrived in time"))?;
        }
        let count = buffer.len().min(state.bytes.len());
        for (slot, byte) in buffer.iter_mut().zip(state.bytes.drain(..count)) {
            *slot = byte;
        }
        drop(state);
        // A writer that waited for room has some now.
        self.incoming.changed.notify_all();
        Ok(count)
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let gone = || {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the other end of the connection is gone",
            )
        };
        let end = self.write_limit.map(|limit| Instant::now() + limit);
        let mut state = self.outgoing.lock();
        loop {
            if state.reader_gone {
                return Err(gone());
            }
            let room = self.outgoing.room.saturating_sub(state.bytes.len());
            if room > 0 {
                // As much as fits; the rest is the caller's next write.
                let count = bytes.len().min(room);
                state.bytes.extend(&bytes[..count]);
                drop(state);
                self.outgoing.changed.notify_all();
                return Ok(count);
            }
            state = self
                .outgoing
                .wait(state, end)
                .ok_or_else(|| timed_out("the other end did not read in time"))?;
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Timeouts for Stream {
    fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.read_limit = limit;
        Ok(())
    }

    fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.write_limit = limit;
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
    fn a_connection_with_little_room_takes_no_more_until_it_is_read_from() {
        let (mut near, mut far) = pair_with_room(4);
        // Four bytes fit, and a write says how many it took.
        assert_eq!(near.write(b"abcdefgh").unwrap(), 4);
        let writer = thread::spawn(move || {
            near.write_all(b"efgh").unwrap();
            near
        });
        thread::sleep(Duration::from_millis(50));
        assert!(!writer.is_finished(), "wrote into a full connection");
        let mut buffer = [0_u8; 8];
        far.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"abcdefgh");
        drop(writer.join().unwrap());
    }

    #[test]
    fn a_read_and_a_write_with_a_limit_give_up_when_it_is_over() {
        let (mut near, mut far) = pair_with_room(4);
        far.set_read_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        let started = Instant::now();
        let error = far.read(&mut [0_u8; 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(40));

        near.write_all(b"full").unwrap();
        near.set_write_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        let started = Instant::now();
        let error = near.write(b"more").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(40));

        // Without a limit again, it waits for as long as it takes.
        near.set_write_timeout(None).unwrap();
        let reader = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            let mut buffer = [0_u8; 8];
            far.read_exact(&mut buffer).unwrap();
            buffer
        });
        near.write_all(b"more").unwrap();
        assert_eq!(&reader.join().unwrap(), b"fullmore");
    }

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
