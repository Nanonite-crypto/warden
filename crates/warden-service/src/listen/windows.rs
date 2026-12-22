//! Listening on a named pipe.
//!
//! A named pipe has a name and, behind it, as many instances as its server
//! makes: one for each caller that is connected, and one that waits for
//! the next. The Rust standard library can open a pipe that is there and
//! cannot make one, so this module calls Windows for it.
//!
//! Three things decide who is at either end.
//!
//! - **The first instance, or none.** The first instance is created with
//!   the flag that makes Windows refuse if a pipe of that name exists. A
//!   program that took the name first is then not joined by the service:
//!   the service does not start. Windows applies the access rights of the
//!   first instance to all of them, so whoever creates it decides who may
//!   connect.
//! - **Only from this computer.** The pipe is created so that Windows
//!   turns away callers from other computers.
//! - **Only for whoever runs the service.** The pipe's access rights name
//!   its owner and nobody else. Without that, Windows lets every user of
//!   the computer open a pipe for reading, which is enough to take up one
//!   of its instances.
//!
//! And one thing keeps it that way: the listener never lets go of its
//! last instance. A pipe is gone when its last instance is closed, and
//! its name is then free for anybody. So the instance for the next caller
//! is made before the caller at hand is given away, and if it cannot be
//! made, the caller at hand is let go and its instance waits again.
//!
//! # A read or a write that can be given up
//!
//! Windows has no time limit for a read from a pipe or a write to one. A
//! caller that says nothing, or that stops reading what it asked for,
//! would hold its thread of the service for as long as it likes. So the
//! pipe is opened for what Windows calls overlapped work: a read or a
//! write is started and then waited for, and when the wait runs out of
//! time, the operation is cancelled. Every operation is waited for to its
//! end, finished or cancelled, before the function that started it
//! returns: until then Windows holds pointers into that function's
//! memory.
//!
//! This is the only module of the crate with `unsafe` code. Each block is
//! one call of a Windows function, with what makes it sound written next
//! to it.

#![allow(unsafe_code)]

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use warden_ipc::Endpoint;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

/// Access rights for the pipe, in the notation Windows has for them: a
/// list that is not added to from anywhere (`D:P`), with one entry that
/// allows (`A`) everything (`GA`) to the owner of the pipe (`OW`). The
/// owner is whoever runs the service.
const OWNER_ONLY: &str = "D:P(A;;GA;;;OW)";

/// Bytes that Windows keeps for each direction of an instance. Windows
/// takes more when a write needs it; this is what it sets aside.
const BUFFER_BYTES: u32 = 64 * 1024;

/// A security descriptor that Windows made from text, and the memory it
/// is in.
struct Descriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is memory that this value alone owns and that is
// only read after it was made, so it may be used from whichever thread
// holds the value.
unsafe impl Send for Descriptor {}
// SAFETY: as above: it is never written to, so any number of threads may
// read it.
unsafe impl Sync for Descriptor {}

impl Descriptor {
    fn from_text(text: &str) -> io::Result<Self> {
        let text = wide(text);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `text` is a string of 16-bit units that ends in a zero
        // and lives through the call. `descriptor` is a place for one
        // pointer, which the function fills in on success. The last
        // argument may be null: the size is not asked for.
        let made = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                ptr::null_mut(),
            )
        };
        if made == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the pointer came from the function above, which hands
        // out memory that is given back with `LocalFree`, and it is given
        // back once: here.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Text as Windows takes it: 16-bit units, with a zero at the end.
fn wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// An event that Windows sets when an operation on a pipe has ended.
///
/// It is of the kind that stays set until it is reset, which Windows
/// does itself when the next operation starts.
fn event() -> io::Result<OwnedHandle> {
    // SAFETY: both pointers may be null: no access rights of its own, and
    // no name. The second argument asks for an event that stays set, the
    // third for one that is not set to begin with.
    let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the function succeeded, so `handle` is an open handle that
    // nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// An operation that Windows knows nothing of yet: all zeroes, and the
/// event to set when it has ended.
fn operation(done: &OwnedHandle) -> OVERLAPPED {
    // SAFETY: the structure is plain numbers and pointers, and all zeroes
    // is the value that the documentation asks for before it is used.
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.hEvent = done.as_raw_handle();
    overlapped
}

/// Waits for an operation that was started on `pipe` to end, and returns
/// how many bytes it moved. `done` is the event that the operation was
/// started with.
///
/// With a `limit`, an operation that is not done in that time is
/// cancelled, and the answer is an error of the kind
/// [`io::ErrorKind::TimedOut`]. Either way this returns only when the
/// operation has ended, so that the operation's structure, and the buffer
/// that it reads into or writes from, may go when it returns.
///
/// The structure is passed as a pointer and never looked into here:
/// Windows writes to it while the operation is under way.
///
/// # Safety
///
/// `overlapped` points to the structure that an operation on `pipe` was
/// started with, and that structure and the operation's buffer are valid
/// until this returns.
unsafe fn wait_for(
    pipe: RawHandle,
    overlapped: *mut OVERLAPPED,
    done: &OwnedHandle,
    limit: Option<Duration>,
) -> io::Result<usize> {
    // No limit, or one in thousandths of a second: at least one, and less
    // than the number that means "for ever".
    let millis = limit.map_or(INFINITE, |limit| {
        u32::try_from(limit.as_millis())
            .unwrap_or(INFINITE - 1)
            .clamp(1, INFINITE - 1)
    });
    // SAFETY: the event is an open handle, and the call only waits on it.
    let waited = unsafe { WaitForSingleObject(done.as_raw_handle(), millis) };
    let in_time = waited == WAIT_OBJECT_0;
    // Kept before the next call replaces it: why the wait failed, if it
    // was not the time that ran out.
    let wait_failure = (!in_time && waited != WAIT_TIMEOUT).then(io::Error::last_os_error);
    if !in_time {
        // SAFETY: `pipe` is an open handle, and `overlapped` is the
        // operation that was started on it, as this function requires.
        // If the operation has ended in the meantime, the call fails and
        // changes nothing.
        unsafe {
            CancelIoEx(pipe, overlapped);
        }
    }
    let mut moved = 0_u32;
    // SAFETY: handle and operation are those of the start. The last
    // argument makes the call wait until the operation has ended, which a
    // cancelled one does at once. `moved` is a place for one number.
    let ended = unsafe { GetOverlappedResult(pipe, overlapped, &raw mut moved, 1) };
    if ended != 0 {
        // Done. If the time had run out a moment before, what was moved
        // was moved all the same, and is not thrown away.
        return Ok(moved as usize);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_OPERATION_ABORTED) {
        return Err(wait_failure.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "the caller did not keep up, and was not waited for any longer",
            )
        }));
    }
    Err(error)
}

/// The service's end of the connection to one caller: one instance of
/// the pipe.
pub(super) struct Caller {
    pipe: OwnedHandle,
    /// Set by Windows when a read or a write has ended. One at a time is
    /// under way: both take the caller exclusively.
    done: OwnedHandle,
    read_limit: Option<Duration>,
    write_limit: Option<Duration>,
}

impl std::fmt::Debug for Caller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Caller").finish_non_exhaustive()
    }
}

/// As many bytes as one call to Windows takes.
fn at_most_u32(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

impl Caller {
    #[allow(clippy::unnecessary_wraps)]
    pub(super) fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.read_limit = limit;
        Ok(())
    }

    #[allow(clippy::unnecessary_wraps)]
    pub(super) fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.write_limit = limit;
        Ok(())
    }
}

impl io::Read for Caller {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut overlapped = operation(&self.done);
        let overlapped = &raw mut overlapped;
        let pipe = self.pipe.as_raw_handle();
        // SAFETY: `pipe` is an open handle of a pipe that was made for
        // overlapped work. `buffer` is writable for the length that is
        // given, and it and the structure live until `wait_for` below has
        // seen the operation end. The count is asked for there, so its
        // pointer here is null.
        let started = unsafe {
            ReadFile(
                pipe,
                buffer.as_mut_ptr(),
                at_most_u32(buffer.len()),
                ptr::null_mut(),
                overlapped,
            )
        };
        let failure = (started == 0).then(io::Error::last_os_error);
        let read = match failure {
            // It did not start, so nothing is under way.
            Some(error)
                if error.raw_os_error().map(i32::cast_unsigned) != Some(ERROR_IO_PENDING) =>
            {
                Err(error)
            }
            // SAFETY: the operation was started with this structure on
            // this pipe, and structure and buffer outlive the call.
            _ => unsafe { wait_for(pipe, overlapped, &self.done, self.read_limit) },
        };
        match read {
            // The caller closed its end: that is the end of the stream,
            // as it is for a file that was read to its last byte.
            Err(error)
                if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_BROKEN_PIPE) =>
            {
                Ok(0)
            }
            other => other,
        }
    }
}

impl io::Write for Caller {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let mut overlapped = operation(&self.done);
        let overlapped = &raw mut overlapped;
        let pipe = self.pipe.as_raw_handle();
        // SAFETY: as for the read above, with a buffer that is only read
        // from: it and the structure live until `wait_for` has seen the
        // operation end.
        let started = unsafe {
            WriteFile(
                pipe,
                bytes.as_ptr(),
                at_most_u32(bytes.len()),
                ptr::null_mut(),
                overlapped,
            )
        };
        if started == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error().map(i32::cast_unsigned) != Some(ERROR_IO_PENDING) {
                // It did not start, so nothing is under way.
                return Err(error);
            }
        }
        // SAFETY: the operation was started with this structure on this
        // pipe, and structure and buffer outlive the call.
        unsafe { wait_for(pipe, overlapped, &self.done, self.write_limit) }
    }

    fn flush(&mut self) -> io::Result<()> {
        // What was written is in the pipe. Waiting until the caller has
        // read it would be waiting for the caller.
        Ok(())
    }
}

pub(super) struct Listener {
    /// The pipe's name, as Windows takes it.
    name: Vec<u16>,
    access: Descriptor,
    /// The instance that waits for the next caller.
    waiting: Mutex<Option<OwnedHandle>>,
    /// Set by Windows when a caller has connected to that instance.
    arrived: OwnedHandle,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener").finish_non_exhaustive()
    }
}

impl Listener {
    pub(super) fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        let listener = Self {
            name: wide(endpoint.pipe()),
            access: Descriptor::from_text(OWNER_ONLY)?,
            waiting: Mutex::new(None),
            arrived: event()?,
        };
        let first = listener.instance(true).map_err(|error| {
            // Windows answers "access denied" when the name is taken.
            if error.kind() == io::ErrorKind::PermissionDenied {
                io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "a pipe named {} is there already: another service runs, or another program has taken the name",
                        endpoint.pipe()
                    ),
                )
            } else {
                error
            }
        })?;
        *listener.lock() = Some(first);
        Ok(listener)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<OwnedHandle>> {
        // What the lock guards is one handle, whole or absent.
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates one instance of the pipe. `first` asks Windows to refuse
    /// if the pipe exists already.
    fn instance(&self, first: bool) -> io::Result<OwnedHandle> {
        let attributes = SECURITY_ATTRIBUTES {
            // The size of the structure, which is a few bytes.
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.access.0,
            // A program that the service starts does not get the pipe.
            bInheritHandle: 0,
        };
        // Overlapped: a read or a write on it can be given up. See the
        // top of this file.
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: `name` ends in a zero and `attributes` points to a
        // descriptor that lives as long as `self`; both live through the
        // call, and the function keeps neither pointer.
        let handle = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER_BYTES,
                BUFFER_BYTES,
                0,
                &raw const attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the function succeeded, so `handle` is an open handle
        // that nothing else owns. From here on it is closed when the
        // value is dropped, and only then.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    /// Lets go of whoever is connected to an instance, so that the
    /// instance can wait for a caller again.
    fn let_go(instance: &OwnedHandle) {
        // SAFETY: `instance` is an open handle of the server's end of a
        // pipe. If nobody is connected, the call fails and changes
        // nothing.
        unsafe {
            DisconnectNamedPipe(instance.as_raw_handle());
        }
    }

    /// Waits until a caller has connected to an instance.
    fn connect(&self, waiting: &OwnedHandle) -> io::Result<()> {
        let mut overlapped = operation(&self.arrived);
        let overlapped = &raw mut overlapped;
        let pipe = waiting.as_raw_handle();
        // SAFETY: `pipe` is an open handle of a pipe that this value
        // owns, made for overlapped work, so the call starts the wait for
        // a caller and returns. The structure lives until `wait_for`
        // below has seen that wait end.
        let connected = unsafe { ConnectNamedPipe(pipe, overlapped) };
        if connected != 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(i32::cast_unsigned) {
            // No caller yet. Waited for without a limit: when the service
            // stops, it connects to itself to end this wait.
            Some(ERROR_IO_PENDING) => {
                // SAFETY: the wait was started with this structure on
                // this pipe, and the structure outlives the call.
                unsafe { wait_for(pipe, overlapped, &self.arrived, None) }.map(|_| ())
            }
            // A caller connected between the making of the instance and
            // this call. That is a caller like any.
            Some(ERROR_PIPE_CONNECTED) => Ok(()),
            _ => Err(error),
        }
    }

    pub(super) fn accept(&self) -> io::Result<Caller> {
        loop {
            // Only one thread takes callers, so the instance is there. It
            // is put back on every way out of this loop but the last.
            let Some(waiting) = self.lock().take() else {
                return Err(io::Error::other(
                    "the pipe has no instance that waits for a caller",
                ));
            };
            if let Err(error) = self.connect(&waiting) {
                // A caller that connected and left again before it was
                // taken: the instance waits for the next one.
                let left_again =
                    error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_DATA);
                if left_again {
                    Self::let_go(&waiting);
                }
                *self.lock() = Some(waiting);
                if left_again {
                    continue;
                }
                return Err(error);
            }
            // What the caller's reads and writes are waited for with, and
            // the instance for the caller after this one. Without either,
            // this caller is let go and its instance waits again.
            let ready = event().and_then(|done| Ok((done, self.instance(false)?)));
            match ready {
                Ok((done, next)) => {
                    *self.lock() = Some(next);
                    return Ok(Caller {
                        pipe: waiting,
                        done,
                        read_limit: None,
                        write_limit: None,
                    });
                }
                Err(error) => {
                    Self::let_go(&waiting);
                    *self.lock() = Some(waiting);
                    return Err(error);
                }
            }
        }
    }
}
