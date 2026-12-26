//! A program that holds a file in a way that has Windows ask it before
//! somebody else gets the file, and that never answers: as a thread of
//! the test.
//!
//! Windows calls such a hold an oplock. One *for the handle* lets
//! other programs go on reading the file, and has Windows ask the
//! holder before the file is removed or given another name under it.
//! One for *the whole file* is given only to a program that has the
//! file to itself, and has Windows ask the holder before anybody else
//! opens it.
//!
//! Windows waits for the holder's answer and has no limit for it. The
//! holder here lets go when the test says so, and by itself after a
//! minute: whatever waits for the file then goes on, so that a test
//! which went wrong ends instead of waiting for good. One kind of
//! holder lets go as soon as Windows tells it, as a program does that
//! holds files so to be quicker with them.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, GENERIC_READ, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_REQUEST_BATCH_OPLOCK, FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE,
    OPLOCK_LEVEL_CACHE_READ, REQUEST_OPLOCK_CURRENT_VERSION, REQUEST_OPLOCK_INPUT_BUFFER,
    REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use super::text;

/// How a file is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// For reading and for the handle: see the [module](self).
    ForTheHandle,
    /// The whole file: see the [module](self).
    Whole,
}

/// How long a hold is tried for. Windows gives one only while nothing
/// that has the file open stands against it, and what looks at every
/// new file has it open for a moment.
const TRIED_FOR: Duration = Duration::from_secs(20);

/// After how long a holder lets go by itself.
const BY_ITSELF: Duration = Duration::from_secs(60);

/// A program that holds a file and does not answer when Windows tells
/// it that somebody else wants the file.
pub struct Holder {
    done: Option<mpsc::Sender<()>>,
    told: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Opens what `path` names for `access`, shared with everybody, and
/// asks Windows for the hold. The file, and the event that Windows
/// sets when it tells the holder.
fn once(path: &str, access: u32, hold: Hold) -> Result<(File, HANDLE), String> {
    let file = OpenOptions::new()
        .access_mode(access)
        .share_mode(7)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .open(path)
        .map_err(|error| format!("it was not opened: {error}"))?;
    // SAFETY: an event without a name and with the default rights,
    // which stays set once it is set.
    let told = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    assert!(!told.is_null(), "{}", io::Error::last_os_error());
    // Where Windows writes when it tells the holder, and what is asked
    // for and answered. None of them is ever given back: Windows may
    // read and write there for as long as the file is open, and a
    // little memory that a test keeps is the price of not having to
    // know exactly how long.
    let waiting: &'static mut OVERLAPPED = Box::leak(Box::new(OVERLAPPED {
        hEvent: told,
        ..Default::default()
    }));
    let asked = match hold {
        Hold::ForTheHandle => {
            let asked_for: &'static REQUEST_OPLOCK_INPUT_BUFFER =
                Box::leak(Box::new(REQUEST_OPLOCK_INPUT_BUFFER {
                    StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
                    StructureLength: size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
                    RequestedOplockLevel: OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE,
                    Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
                }));
            let answer: &'static mut REQUEST_OPLOCK_OUTPUT_BUFFER =
                Box::leak(Box::new(REQUEST_OPLOCK_OUTPUT_BUFFER::default()));
            // SAFETY: the file is open for as long as `file` lives.
            // What is handed over is readable and what is asked back
            // is writable for the lengths that are given with them,
            // and all three live for the rest of the program.
            unsafe {
                DeviceIoControl(
                    file.as_raw_handle(),
                    FSCTL_REQUEST_OPLOCK,
                    ptr::from_ref(asked_for).cast(),
                    size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
                    ptr::from_mut(answer).cast(),
                    size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
                    ptr::null_mut(),
                    &raw mut *waiting,
                )
            }
        }
        // SAFETY: the file is open for as long as `file` lives, the
        // request takes and gives no buffer, and `waiting` lives for
        // the rest of the program.
        Hold::Whole => unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_REQUEST_BATCH_OPLOCK,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &raw mut *waiting,
            )
        },
    };
    let error = io::Error::last_os_error();
    // Given, when Windows says that its answer is still to come: the
    // answer is the telling.
    if asked == 0 && error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_IO_PENDING) {
        return Ok((file, told));
    }
    // SAFETY: the event is open and this function's own.
    unsafe { CloseHandle(told) };
    Err(if asked == 0 {
        format!("the hold was not given: {error}")
    } else {
        "the hold was not given: Windows answered the request at once".to_owned()
    })
}

impl Holder {
    /// Holds what `path` names, opened for `access` and shared with
    /// everybody. Comes back when the hold is there.
    ///
    /// # Errors
    ///
    /// What Windows said last, if it gave no hold for as long as one
    /// is tried for.
    pub fn of(path: &Path, access: u32, hold: Hold) -> Result<Self, String> {
        Self::begin(&text(path), access, hold, TRIED_FOR, false)
    }

    /// The same, by a holder that lets go as soon as Windows tells it
    /// that somebody else wants the file.
    pub fn letting_go_when_told(path: &Path, access: u32, hold: Hold) -> Result<Self, String> {
        Self::begin(&text(path), access, hold, TRIED_FOR, true)
    }

    /// The same as [`of`](Self::of) for a name that is no path of a
    /// file alone, such as a stream of one, and tried for `tried_for`.
    pub fn of_named(
        name: &str,
        access: u32,
        hold: Hold,
        tried_for: Duration,
    ) -> Result<Self, String> {
        Self::begin(name, access, hold, tried_for, false)
    }

    fn begin(
        name: &str,
        access: u32,
        hold: Hold,
        tried_for: Duration,
        lets_go_when_told: bool,
    ) -> Result<Self, String> {
        let (ready, is_ready) = mpsc::channel();
        let (done, is_done) = mpsc::channel::<()>();
        let told = Arc::new(AtomicBool::new(false));
        let name = name.to_owned();
        let thread = {
            let told = Arc::clone(&told);
            std::thread::spawn(move || {
                // Asked for on this thread, which lives for as long as
                // the hold: Windows takes back what a thread asked for
                // when the thread ends.
                let began = Instant::now();
                let held = loop {
                    match once(&name, access, hold) {
                        Ok(held) => break Ok(held),
                        Err(why) if began.elapsed() >= tried_for => break Err(why),
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                };
                let (file, event) = match held {
                    Ok(held) => {
                        let _ = ready.send(Ok(()));
                        held
                    }
                    Err(why) => {
                        let _ = ready.send(Err(why));
                        return;
                    }
                };
                let until = Instant::now() + BY_ITSELF;
                // SAFETY: the event is open until this thread closes
                // it, below.
                let is_told = || unsafe { WaitForSingleObject(event, 0) } == WAIT_OBJECT_0;
                loop {
                    let over = !matches!(
                        is_done.recv_timeout(Duration::from_millis(20)),
                        Err(RecvTimeoutError::Timeout)
                    );
                    // Told. The holder that lets go does so now, by
                    // closing the file below. The other gives no
                    // answer, and the file stays held.
                    if is_told() {
                        told.store(true, Ordering::SeqCst);
                        if lets_go_when_told {
                            break;
                        }
                    }
                    if over || Instant::now() > until {
                        break;
                    }
                }
                // Letting go is closing the file.
                drop(file);
                // SAFETY: the event is this thread's own, and what
                // named it has ended with the file's handle.
                unsafe { CloseHandle(event) };
            })
        };
        match is_ready.recv() {
            Ok(Ok(())) => Ok(Self {
                done: Some(done),
                told,
                thread: Some(thread),
            }),
            Ok(Err(why)) => {
                let _ = thread.join();
                Err(why)
            }
            Err(_) => Err("the holder ended before it held anything".to_owned()),
        }
    }

    /// Whether Windows has told the holder that somebody else wants
    /// the file. The holder looks for that fifty times a second, so a
    /// "no" is said only after it has had the time to look.
    pub fn was_told(&self) -> bool {
        if !self.told.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(100));
        }
        self.told.load(Ordering::SeqCst)
    }

    /// Lets go of the file. Returns whether the holder was ever told.
    pub fn let_go(mut self) -> bool {
        self.end();
        self.told.load(Ordering::SeqCst)
    }

    fn end(&mut self) {
        drop(self.done.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.end();
    }
}

/// Waits until nothing else has the file at `path` open: what looks at
/// every new file has let go of it then. Found out by taking the whole
/// file for a moment, which Windows gives only to a program that has
/// the file to itself.
pub fn settled(path: &Path) {
    if let Ok(alone) = Holder::of(path, GENERIC_READ, Hold::Whole) {
        alone.let_go();
    }
}

/// What a call did that was made while a file was held.
pub struct Under<T> {
    /// Whether the call had not come back when it was given its time,
    /// and came back only when the holder let go.
    pub waited_for_the_holder: bool,
    /// Whether Windows told the holder that somebody wants the file.
    pub told: bool,
    /// How long the call took in all.
    pub took: Duration,
    /// What it said.
    pub said: T,
}

impl<T> Under<T> {
    /// What happened, in words for a line of the test.
    pub fn in_words(&self) -> String {
        format!(
            "{}; Windows {} the holder",
            if self.waited_for_the_holder {
                format!(
                    "it had not come back after its time, and came back when the holder let go, \
                     {} ms after it was made",
                    self.took.as_millis()
                )
            } else {
                format!(
                    "it came back by itself after {} ms, with the hold still on",
                    self.took.as_millis()
                )
            },
            if self.told { "told" } else { "did not tell" }
        )
    }
}

/// Makes `call` on a thread of its own while `hold` is on. If it has
/// not come back after `given`, the holder lets go, and the call is
/// waited for then: this is what a call does that nobody keeps from
/// waiting.
pub fn under<T: Send + 'static>(
    hold: Holder,
    given: Duration,
    call: impl FnOnce() -> T + Send + 'static,
) -> Under<T> {
    let (done, is_done) = mpsc::channel();
    let began = Instant::now();
    let thread = std::thread::spawn(move || {
        let _ = done.send(call());
    });
    let first = is_done.recv_timeout(given);
    let told = hold.let_go();
    let (waited_for_the_holder, said) = match first {
        Ok(said) => (false, said),
        Err(_) => (
            true,
            is_done
                .recv_timeout(Duration::from_secs(60))
                .expect("the call did not come back when the holder had let go"),
        ),
    };
    let took = began.elapsed();
    thread.join().unwrap();
    Under {
        waited_for_the_holder,
        told,
        took,
        said,
    }
}
