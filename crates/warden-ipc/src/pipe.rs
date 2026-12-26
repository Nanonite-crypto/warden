//! What Windows says about a pipe that a caller has opened.
//!
//! One question so far, and it is the one a caller has before it trusts
//! the program at the other end: who owns the pipe. Whoever takes a
//! pipe's name first serves it, and a caller cannot see the program. It
//! can see the owner. A pipe that the system owns was made by a program
//! with the system's rights or an administrator's, because a user
//! without those cannot make anything that belongs to the system.
//!
//! This is the one module of the crate with `unsafe` code. Each block is
//! one call of a Windows function, with what makes it sound written next
//! to it.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

/// Memory that Windows handed out and that is given back with
/// `LocalFree`, once, when this is dropped.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a function of Windows that says
        // its memory is given back with `LocalFree`, and nothing else
        // gives it back.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Who owns the pipe behind `pipe`, in the form that Windows writes a
/// user or a group in: `S-1-5-18` is the system, `S-1-5-32-544` the
/// administrators of the computer.
pub(crate) fn owner(pipe: &File) -> io::Result<String> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is open for as long as `pipe` is borrowed. Only
    // the owner is asked for, so the pointers for the group and the two
    // lists may be null. `owner` and `descriptor` are each a place for
    // one pointer, which the function fills in on success.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    // The owner is a pointer into this memory, which lives to the end of
    // the function.
    let _descriptor = Local(descriptor);
    if owner.is_null() {
        return Err(io::Error::other("Windows names no owner for the pipe"));
    }

    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `owner` points to a user or group inside the descriptor
    // above, which is still there. `text` is a place for one pointer,
    // which the function fills in on success.
    let written = unsafe { ConvertSidToStringSidW(owner, &raw mut text) };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    let _text = Local(text.cast());
    let mut length = 0;
    // SAFETY: the function succeeded, so `text` points to 16-bit units
    // that end in a zero, and the loop reads no further than that zero.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: the `length` units before the zero were just read one by
    // one, and the memory is not given back before `_text` is dropped.
    let units = unsafe { std::slice::from_raw_parts(text, length) };
    Ok(String::from_utf16_lossy(units))
}
