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
//! This is the only module of the crate with `unsafe` code. Each block is
//! one call of a Windows function, with what makes it sound written next
//! to it.

#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::{Mutex, PoisonError};

use warden_ipc::{Endpoint, Stream};
use windows_sys::Win32::Foundation::{
    ERROR_NO_DATA, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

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

pub(super) struct Listener {
    /// The pipe's name, as Windows takes it.
    name: Vec<u16>,
    access: Descriptor,
    /// The instance that waits for the next caller.
    waiting: Mutex<Option<OwnedHandle>>,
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
        let mut open_mode = PIPE_ACCESS_DUPLEX;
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

    pub(super) fn accept(&self) -> io::Result<Stream> {
        loop {
            // Only one thread takes callers, so the instance is there. It
            // is put back on every way out of this loop but the last.
            let Some(waiting) = self.lock().take() else {
                return Err(io::Error::other(
                    "the pipe has no instance that waits for a caller",
                ));
            };
            // SAFETY: `waiting` is an open handle of a pipe that this
            // value owns. The second argument may be null for a handle
            // that was not opened for overlapped work, and then the call
            // returns when a caller has connected.
            let connected = unsafe { ConnectNamedPipe(waiting.as_raw_handle(), ptr::null_mut()) };
            if connected == 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error().map(i32::cast_unsigned) {
                    // A caller connected between the making of the
                    // instance and this call. That is a caller like any.
                    Some(ERROR_PIPE_CONNECTED) => {}
                    // A caller connected and left again before this call.
                    // The instance waits for the next one.
                    Some(ERROR_NO_DATA) => {
                        Self::let_go(&waiting);
                        *self.lock() = Some(waiting);
                        continue;
                    }
                    _ => {
                        *self.lock() = Some(waiting);
                        return Err(error);
                    }
                }
            }
            match self.instance(false) {
                Ok(next) => {
                    *self.lock() = Some(next);
                    return Ok(Stream::from(File::from(waiting)));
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
