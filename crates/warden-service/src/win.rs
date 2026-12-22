//! Small things that every part of the service needs when it talks to
//! Windows: text in Windows' form, and access rights made from the
//! notation Windows has for them.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;

/// Text as Windows takes it: 16-bit units, with a zero at the end.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// A path as Windows takes it.
pub(crate) fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// The text that `units` points to, up to its zero.
///
/// # Safety
///
/// `units` points to 16-bit units that end in a zero, and they stay
/// where they are for the length of the call.
pub(crate) unsafe fn text_at(units: *const u16) -> String {
    let mut length = 0;
    // SAFETY: the caller says that there is a zero, and the loop reads
    // no further than that.
    while unsafe { *units.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: the `length` units before the zero were just read one by
    // one.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(units, length) })
}

/// A security descriptor that Windows made from text, and the memory it
/// is in.
pub(crate) struct Descriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is memory that this value alone owns and that is
// only read after it was made, so it may be used from whichever thread
// holds the value.
unsafe impl Send for Descriptor {}
// SAFETY: as above: it is never written to, so any number of threads may
// read it.
unsafe impl Sync for Descriptor {}

impl Descriptor {
    pub(crate) fn from_text(text: &str) -> io::Result<Self> {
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

    /// The descriptor, for a function of Windows that takes one. It is
    /// there for as long as this value is.
    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.0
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
