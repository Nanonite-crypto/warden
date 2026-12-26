//! Calls that Windows can have wait for another program, and the watch
//! that keeps the service from waiting with them.
//!
//! A program can hold a file in a way that has Windows ask it before
//! the file is removed or given another name under it. Windows calls
//! that an oplock, here one for the handle, and it waits for the
//! program's answer with no limit of its own. An opening can be told
//! not to wait for such a program, and every opening that the service
//! makes for a caller is. A removal and a naming through a handle
//! cannot be told so.
//!
//! So such a call is made with a watch beside it: a thread that, when
//! the call has not come back after the time that the service waits,
//! tells Windows to give up what the calling thread is waiting for.
//! Microsoft documents that a call which waits for such a program can
//! be given up, and that it ends then with a word of its own. By that
//! word whoever made the call tells that it was given up, and nothing
//! was done by it.
//!
//! The watch gives a call up only while that call is not over: the
//! calling thread says "over" and the watch gives up under one lock,
//! so the thread is either still in the call or waiting for that lock.
//! Nothing that the thread does after the call is ever given up by the
//! watch of the call.
//!
//! The watch is a thread of its own, started before the call and ended
//! with it. It is never started with a caller's rights on: whoever
//! needs them for the call takes them on inside it.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_OPERATION_ABORTED, NTSTATUS, STATUS_CANCELLED,
};
use windows_sys::Win32::System::IO::{CancelIoEx, CancelSynchronousIo};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};

use crate::quarantine::PATIENCE_WITH_A_HOLDER;

/// How long after a call was told to be given up it is told again, if
/// it has not come back: Windows gives up what is waiting at that
/// moment, and a call can come to wait a moment later.
const AGAIN: Duration = Duration::from_millis(100);

/// What the layer below says of a call that was given up.
pub(super) const GIVEN_UP: NTSTATUS = STATUS_CANCELLED;

/// Whether `error` is what Windows says of a call that was given up.
pub(super) fn was_given_up(error: &io::Error) -> bool {
    error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_OPERATION_ABORTED)
}

/// Makes `call`, which is one call on the open `file` that Windows can
/// have wait for another program, and has it given up when it has not
/// come back after the time that the service waits for such a program.
/// What the call says then is Windows' word for a call that was given
/// up: see [`was_given_up`] and [`GIVEN_UP`].
///
/// Not to be called with a caller's rights on: see the
/// [module](self).
///
/// # Errors
///
/// If the watch could not be started. The call was not made then.
pub(super) fn not_waiting<T>(file: &File, call: impl FnOnce() -> T) -> io::Result<T> {
    within(PATIENCE_WITH_A_HOLDER, file, call)
}

/// Says that the call is over when it goes, however the call ended.
struct Over<'a> {
    over: &'a Mutex<bool>,
    said: &'a Condvar,
}

impl Drop for Over<'_> {
    fn drop(&mut self) {
        // Waits here for a watch that is giving the call up at this
        // moment, and goes on when it has.
        *self.over.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.said.notify_all();
    }
}

/// A handle of the thread that asks, which another thread can use to
/// say which thread it means.
fn this_thread() -> io::Result<OwnedHandle> {
    let mut real = ptr::null_mut();
    // SAFETY: the two functions return the names that a thread has for
    // itself and for its own process, which are good for this call.
    // `real` is a place for the handle that comes back.
    let made = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            GetCurrentThread(),
            GetCurrentProcess(),
            &raw mut real,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if made == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is an open handle that
    // nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(real) })
}

/// [`not_waiting`], for `patience`.
fn within<T>(patience: Duration, file: &File, call: impl FnOnce() -> T) -> io::Result<T> {
    // Whether the call is over. The watch gives up only with this in
    // its hand and the call not over.
    let over = Mutex::new(false);
    let said = Condvar::new();
    // Without it, the watch gives up what waits on the file's handle
    // alone.
    let thread = this_thread().ok();
    thread::scope(|scope| {
        thread::Builder::new()
            .name("warden-watch".to_owned())
            .spawn_scoped(scope, || {
                watch(patience, file, thread.as_ref(), &over, &said);
            })?;
        let _over = Over {
            over: &over,
            said: &said,
        };
        Ok(call())
    })
}

/// The watch of one call: waits until the call is over, and from the
/// end of `patience` on tells Windows again and again to give up what
/// the call waits for.
fn watch(
    patience: Duration,
    file: &File,
    thread: Option<&OwnedHandle>,
    over: &Mutex<bool>,
    said: &Condvar,
) {
    let mut is_over = over.lock().unwrap_or_else(PoisonError::into_inner);
    let mut until = Instant::now() + patience;
    loop {
        if *is_over {
            return;
        }
        let now = Instant::now();
        if now < until {
            is_over = said
                .wait_timeout(is_over, until - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            continue;
        }
        // The call is not over, and cannot be said to be while this
        // thread has the lock: what is given up here is the call, or
        // nothing. What is waiting on the file's handle, and what the
        // calling thread waits for by itself, which can be an opening
        // that Windows makes inside the call. Neither answer is looked
        // at: when nothing is waiting, both say so, and the call's own
        // answer is what counts.
        //
        // SAFETY: the handle of the file is open for as long as `file`
        // lives, and that of the thread for as long as `thread` does.
        // No structure of one request is named, so all that wait on
        // the handle are meant.
        unsafe {
            CancelIoEx(file.as_raw_handle(), ptr::null());
            if let Some(thread) = thread {
                CancelSynchronousIo(thread.as_raw_handle());
            }
        }
        until = now + AGAIN;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::mpsc;

    use super::*;

    #[test]
    fn a_call_that_comes_back_is_not_touched_and_its_watch_ends_with_it() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("x.bin");
        std::fs::write(&path, b"content").unwrap();
        let file = File::open(&path).unwrap();
        let began = Instant::now();
        let said = within(Duration::from_secs(30), &file, || {
            file.metadata().map(|m| m.len())
        });
        assert_eq!(said.unwrap().unwrap(), 7);
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "the watch did not end with the call: {:?}",
            began.elapsed()
        );
    }

    #[test]
    fn a_call_that_waits_for_nothing_of_windows_is_not_ended_by_its_watch() {
        // The watch gives up what Windows has waiting. A call that
        // only takes its time is not that: it comes back when it is
        // done, with its own answer, and what the same thread reads
        // from the file afterwards is not given up either.
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("x.bin");
        std::fs::write(&path, b"content").unwrap();
        let file = File::open(&path).unwrap();
        let (done, is_done) = mpsc::channel();
        let said = within(Duration::from_millis(50), &file, || {
            thread::sleep(Duration::from_millis(600));
            done.send(()).unwrap();
            41 + 1
        });
        assert_eq!(said.unwrap(), 42);
        is_done.try_recv().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"content");
        let mut content = String::new();
        io::Read::read_to_string(&mut &file, &mut content).unwrap();
        assert_eq!(content, "content");
    }
}
