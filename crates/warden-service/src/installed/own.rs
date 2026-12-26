//! What the program itself runs as: its user and its privileges.
//!
//! The installed service writes both into its log when it starts. That
//! is where it can be read off that Windows started it as the system,
//! and that the service manager took the privileges off it that it was
//! told to.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeNameW, TOKEN_PRIVILEGES, TOKEN_QUERY,
    TokenPrivileges,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// The user that this program runs as, in the form that Windows writes
/// one in: `S-1-5-18` is the system.
pub(super) fn user() -> io::Result<String> {
    crate::listen::own_user()
}

/// The token of this program, to be asked what it holds.
fn token() -> io::Result<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the first argument stands for this program. `token` is a
    // place for one handle, which the function fills in on success.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the function succeeded, so `token` is an open handle that
    // nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// The privileges that this program holds, by their names, in the order
/// of the alphabet. Whether one is switched on at the moment is not
/// said: a program can switch on what it holds.
pub(super) fn privileges() -> io::Result<Vec<String>> {
    let token = token()?;
    let mut needed = 0_u32;
    // SAFETY: the handle is open and may be asked what it describes. No
    // room is given, so nothing is written but `needed`, which is a
    // place for one number.
    let asked = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenPrivileges,
            ptr::null_mut(),
            0,
            &raw mut needed,
        )
    };
    if asked == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error().map(i32::cast_unsigned) != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(error);
        }
    }
    // In 64-bit pieces, so that the structure lies where it may lie.
    let mut answer = vec![0_u64; (needed as usize).div_ceil(8).max(1)];
    let room = (answer.len() * 8) as u32;
    // SAFETY: as above, and `answer` is writable for the size that is
    // given with it.
    let got = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenPrivileges,
            answer.as_mut_ptr().cast::<c_void>(),
            room,
            &raw mut needed,
        )
    };
    if got == 0 {
        return Err(io::Error::last_os_error());
    }
    let held = answer.as_ptr().cast::<TOKEN_PRIVILEGES>();
    // SAFETY: the call succeeded, so `answer` begins with the structure
    // that was asked for, in memory that is aligned for it.
    let count = unsafe { (*held).PrivilegeCount } as usize;
    // What Windows wrote has to lie inside what it was given.
    let fits = size_of::<u32>() + count * size_of::<LUID_AND_ATTRIBUTES>() <= answer.len() * 8;
    if !fits {
        return Err(io::Error::other(
            "Windows lists more privileges than it had room for",
        ));
    }
    // SAFETY: the structure ends in as many entries as its count says,
    // one after the other, and they lie inside `answer`: that was just
    // checked.
    let entries = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*held).Privileges).cast::<LUID_AND_ATTRIBUTES>(),
            count,
        )
    };

    let mut names = Vec::with_capacity(count);
    for entry in entries {
        let mut name = [0_u16; 128];
        let mut length = name.len() as u32;
        // SAFETY: no computer is named, which means this one.
        // `entry.Luid` is the number of a privilege as Windows just
        // gave it. `name` is writable for `length` units, and `length`
        // is a place for one number, which comes back as the length of
        // what was written.
        let found = unsafe {
            LookupPrivilegeNameW(
                ptr::null(),
                &raw const entry.Luid,
                name.as_mut_ptr(),
                &raw mut length,
            )
        };
        names.push(if found == 0 {
            format!(
                "a privilege without a name ({}:{})",
                entry.Luid.HighPart, entry.Luid.LowPart
            )
        } else {
            String::from_utf16_lossy(&name[..(length as usize).min(name.len())])
        });
    }
    names.sort_unstable();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_holds_the_privilege_that_every_program_holds() {
        // To pass through folders on the way to a file: every user has
        // it. The list is in the order of the alphabet and names
        // nothing twice.
        let held = privileges().expect("this program's privileges");
        assert!(
            held.iter().any(|name| name == "SeChangeNotifyPrivilege"),
            "{held:?}"
        );
        let mut sorted = held.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(held, sorted);
        assert!(user().expect("this program's user").starts_with("S-1-"));
    }
}
