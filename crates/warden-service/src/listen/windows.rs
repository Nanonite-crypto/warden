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
//! - **Only for the pipe's owner.** The pipe's access rights name its
//!   owner and nobody else. Without that, Windows lets every user of the
//!   computer open a pipe for reading, which is enough to take up one of
//!   its instances. The owner is the user who runs the service, with one
//!   exception that Windows makes: what a program creates that runs with
//!   an administrator's rights switched on belongs to the administrators
//!   as a group. A service that was started that way is then for callers
//!   that have those rights switched on, of whichever administrator, and
//!   not for the same user's programs without them. That is the right
//!   way round: such a service scans with those rights.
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
//! # Who a caller is
//!
//! Windows knows with whose rights a caller opened the pipe, and tells
//! the pipe's server in one way: the server's thread takes on the
//! caller's identity, looks at what it now is, and lays the identity
//! down again. The caller decides how far that goes. One that opens the
//! pipe as the command line opens a pipe that is not the system's lets
//! the server see who it is and nothing more. To know the caller, the
//! service asks for no more than that: it takes the identity on, keeps a
//! handle to what describes it, which Windows calls a token, and lays
//! the identity down in the next statements. If it cannot lay it down,
//! it ends itself, because a thread of the service that is somebody else
//! must not go on to do anything.
//!
//! This is done when a caller has connected, before it has written
//! anything. A pipe that was opened the plain way knows its caller from
//! the opening, and the caller is whoever opened it, whoever writes on
//! it afterwards. Windows has a second way, in which a caller's
//! identity travels with each message: such a caller is nobody until
//! its first message was read, and then whoever wrote what was read
//! last. Asked about one at the start, Windows answers with its error
//! 1368, and the service lets the caller go: who is calling must not
//! depend on who is handed the connection to write on.
//!
//! # With a caller's rights
//!
//! The token is kept for as long as the connection is, and it is asked
//! for once. Who the caller is and what the caller may open are read off
//! the same token, so the two cannot come apart, and nothing depends on
//! what the pipe would say if it were asked again later.
//!
//! A scan for the caller hands that token to each of its threads for
//! the moment of a listing or of an opening: [`AsCaller`] is what the
//! scan engine is given for it. Three things can make that less than it
//! looks, and each is checked where it would show:
//!
//! - **The caller let itself be looked at, not acted for.** The token
//!   says at which of the two levels it was handed over. Below the level
//!   that lets the service act, no rights are handed to a scan at all.
//! - **Windows lowers the level without a word.** A program that lacks
//!   the right to act for others is given a token that only lets it
//!   look, and the call that hands it over reports success. Every open
//!   would then fail, and a scan would end with nothing found because
//!   nothing was looked at. So the first time a token is on a thread,
//!   the thread is asked what it now has, and less than was asked for is
//!   a failure.
//! - **A thread that cannot become itself again.** As above: the service
//!   ends itself.
//!
//! This is the only module of the crate with `unsafe` code. Each block is
//! one call of a Windows function, with what makes it sound written next
//! to it.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use warden_engine::Rights;
use warden_ipc::{Endpoint, Identity};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_NO_TOKEN,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetSidSubAuthority, GetSidSubAuthorityCount,
    GetTokenInformation, PSID, RevertToSelf, SECURITY_ATTRIBUTES, SECURITY_IMPERSONATION_LEVEL,
    SecurityImpersonation, TOKEN_IMPERSONATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
    TokenImpersonationLevel, TokenIntegrityLevel, TokenUser, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, INFINITE, OpenProcessToken, OpenThreadToken,
    SetThreadToken, WaitForSingleObject,
};

use super::Callers;
use crate::who::{BelowOrdinary, Withheld};
use crate::win::{Descriptor, wide};

/// Access rights for the pipe, in the notation Windows has for them: a
/// list that is not added to from anywhere (`D:P`), with one entry that
/// allows (`A`) everything (`GA`) to the owner of the pipe (`OW`). The
/// owner is whoever runs the service, or the administrators as a group
/// if it runs with their rights switched on: see the top of this file.
const OWNER_ONLY: &str = "D:P(A;;GA;;;OW)";

/// Access rights for a pipe that every user of the computer may call
/// at: everything for the owner, for the system (`SY`) and for the
/// administrators (`BA`), and for the users who are logged on at this
/// computer (`IU`) the rights that [`USER_RIGHTS`] spells out.
const FOR_USERS: &str = "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";

/// What a user may do with the pipe, bit by bit, and what the number in
/// [`FOR_USERS`] is the sum of. A test holds the two together.
///
/// Windows has a short name for "read and write". It is not used here,
/// and that is the point of writing the bits out: for a pipe, the right
/// to add an instance, which is the right to serve the pipe's callers,
/// has the bit that for a file is the right to append, and "write"
/// includes it. A user who had it could answer the service's callers in
/// the service's place.
///
/// - `0x0001` read what the service sends, `0x0002` write to it;
/// - `0x0008` and `0x0010`, `0x0080` and `0x0100`: read and write the
///   pipe's attributes, which is how a caller asks about its end and
///   sets it up;
/// - `0x0002_0000` read who owns the pipe and who may use it: the look
///   that a caller takes before it lets the service act for it;
/// - `0x0010_0000` wait for a read or a write to end, which every plain
///   read and write does.
///
/// Not among them: `0x0004`, to add an instance.
#[cfg(test)]
const USER_RIGHTS: u32 =
    0x0001 | 0x0002 | 0x0008 | 0x0010 | 0x0080 | 0x0100 | 0x0002_0000 | 0x0010_0000;

/// The system, as an owner is written in that notation.
const OWNED_BY_THE_SYSTEM: &str = "O:SY";

/// Bytes that Windows keeps for each direction of an instance. Windows
/// takes more when a write needs it; this is what it sets aside.
const BUFFER_BYTES: u32 = 64 * 1024;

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
    /// What describes the caller, from the first time it was asked for.
    token: Option<Kept>,
}

/// A caller's token, as it is kept for the connection.
#[derive(Clone)]
struct Kept {
    token: Arc<OwnedHandle>,
    /// Whether it was opened to be handed to the threads of a scan, and
    /// not only to be looked at.
    lendable: bool,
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

/// The most bytes that Windows takes to write a user or a group down.
const MAX_SID_BYTES: usize = 68;

/// The user that a token is of, in the form that Windows writes one in:
/// `S-1-5-21-...`.
fn user_of(token: &OwnedHandle) -> io::Result<String> {
    // Room for the answer, which is a pointer and a number followed by
    // what the pointer points to. In 64-bit pieces, so that the pointer
    // lies where a pointer may lie.
    let mut answer = [0_u64; 32];
    let mut needed = 0_u32;
    // SAFETY: the handle is open and may be asked what it describes.
    // `answer` is writable for the size that is given with it, and
    // `needed` is a place for one number.
    let got = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            answer.as_mut_ptr().cast::<c_void>(),
            size_of_val(&answer) as u32,
            &raw mut needed,
        )
    };
    if got == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `answer` begins with the structure
    // that was asked for, in memory that is aligned for it, and the user
    // in it is a pointer into `answer`, which lives to the end of this
    // function.
    let user: PSID = unsafe { (*answer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `user` points to a user as Windows wrote it into `answer`.
    // `text` is a place for one pointer, which the function fills in on
    // success with memory that is given back below.
    let written = unsafe { ConvertSidToStringSidW(user, &raw mut text) };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut length = 0;
    // SAFETY: the function succeeded, so `text` points to 16-bit units
    // that end in a zero, and the loop reads no further than that zero.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: the `length` units before the zero were just read one by
    // one, and the memory is still there.
    let user = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    // SAFETY: the memory came from the function above, which hands out
    // memory that is given back with `LocalFree`, and it is given back
    // once: here.
    unsafe {
        LocalFree(text.cast::<c_void>());
    }
    Ok(user)
}

/// The level of an ordinary program, as the number at the end of the
/// name that Windows has for that level: `S-1-16-8192`, the medium one.
const ORDINARY_LEVEL: u32 = 0x2000;

/// The level that Windows has given whoever a token describes, as the
/// number at the end of the level's name. Windows compares these
/// numbers when it decides whether one thing may write to another:
/// 4096 for the low level, 8192 for the medium one, 12288 for the high
/// one, and there are others between and around them.
fn level_number_of(token: &OwnedHandle) -> io::Result<u32> {
    // Room for the answer, which is a pointer and a number followed by
    // what the pointer points to. In 64-bit pieces, so that the pointer
    // lies where a pointer may lie.
    let mut answer = [0_u64; 32];
    let mut needed = 0_u32;
    // SAFETY: the handle is open and may be asked what it describes.
    // `answer` is writable for the size that is given with it, and
    // `needed` is a place for one number.
    let got = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenIntegrityLevel,
            answer.as_mut_ptr().cast::<c_void>(),
            size_of_val(&answer) as u32,
            &raw mut needed,
        )
    };
    if got == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `answer` begins with the structure
    // that was asked for, in memory that is aligned for it, and the name
    // of the level in it is a pointer into `answer`, which lives to the
    // end of this function.
    let level: PSID = unsafe { (*answer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid };
    // SAFETY: `level` points to a name as Windows wrote it into
    // `answer`, and the function returns a pointer to the byte in it
    // that says how many numbers the name ends in.
    let numbers = unsafe { *GetSidSubAuthorityCount(level) };
    if numbers == 0 {
        return Err(io::Error::other(
            "Windows named a level that does not end in a number",
        ));
    }
    // SAFETY: as above, and the name has a number at this place: it is
    // the last of those that the name was just said to have.
    Ok(unsafe { *GetSidSubAuthority(level, u32::from(numbers) - 1) })
}

/// Whether a token has the administrators' group of this computer in a
/// way that counts. An administrator's programs have the group in their
/// list either way; unless they were started with those rights, it is
/// there only to deny.
fn is_administrator(token: &OwnedHandle) -> io::Result<bool> {
    counts_as_administrator(token.as_raw_handle())
}

/// Whether whoever the calling thread acts as has an administrator's
/// rights switched on: the program itself, or a user whose identity
/// the thread has taken on. That is whom Windows judged when it was
/// asked for the pipe.
///
/// The thread is asked for the token it has on, and only a thread that
/// has none is left to Windows to look up. Left to Windows while a
/// test's thread acted as a user without those rights, the question
/// did not come back with that user's answer.
pub(crate) fn asks_as_an_administrator() -> io::Result<bool> {
    match thread_token(TOKEN_QUERY, true) {
        Ok(taken_on) => is_administrator(&taken_on),
        // The thread acts as nobody but the program.
        Err(error) if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_TOKEN) => {
            counts_as_administrator(ptr::null_mut())
        }
        Err(error) => Err(error),
    }
}

/// Whether the administrators' group counts in `token`, or in what the
/// calling thread runs as if `token` is null.
fn counts_as_administrator(token: RawHandle) -> io::Result<bool> {
    // In 32-bit pieces: a user or group begins with bytes and goes on
    // with numbers of that size.
    let mut administrators = [0_u32; MAX_SID_BYTES / 4];
    let mut size = size_of_val(&administrators) as u32;
    // SAFETY: `administrators` is writable for `size` bytes, which is as
    // many as any user or group takes, and `size` is a place for one
    // number. The second argument may be null for a group that every
    // computer has.
    let made = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            administrators.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
        )
    };
    if made == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut member = 0;
    // SAFETY: the handle is null, which the function takes to mean the
    // calling thread, or it is open and of the kind this function
    // takes: it describes an identity that a thread had taken on.
    // `administrators` holds the group that was just written into it,
    // and `member` is a place for one number.
    let asked = unsafe {
        CheckTokenMembership(
            token,
            administrators.as_mut_ptr().cast::<c_void>(),
            &raw mut member,
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(member != 0)
}

/// Gives the calling thread its own identity back, or ends the program.
///
/// A thread that is still somebody else would do whatever it did next as
/// that somebody, or fail to do it. There is no way on from there.
fn become_itself_again() {
    // SAFETY: takes nothing, and gives this thread its own identity
    // back.
    let laid_down = unsafe { RevertToSelf() };
    if laid_down == 0 {
        std::process::abort();
    }
}

/// Whether Windows refused because of who is asking.
fn denied(error: &io::Error) -> bool {
    error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_ACCESS_DENIED)
}

/// Opens the token that the calling thread has on, for `access`:
/// with the program's own rights, or with those of the token itself.
fn thread_token(access: u32, as_itself: bool) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the first argument stands for this thread. `token` is a
    // place for one handle, which the function fills in on success.
    let opened = unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            access,
            i32::from(as_itself),
            &raw mut token,
        )
    };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the function succeeded, so `token` is an open handle that
    // nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// The token that the calling thread has on, to look at, and whether it
/// was also opened to be handed to other threads.
///
/// With the service's own rights first: a caller that only lets itself
/// be looked at cannot be looked at with its own. A token is closed to
/// everybody but its user and the system, though, and what it is open
/// for can differ. So there are three tries, each only after Windows
/// refused the one before because of who was asking:
///
/// 1. to look at and to hand on, as the service. The installed service
///    is the system and never gets further than this;
/// 2. to look at, as the service. That is all it takes to know a
///    caller, and it is what the service in a terminal did before there
///    was anything to hand on;
/// 3. to look at and to hand on, as the caller. That works if the
///    caller let the service act for it, and is how a service that is
///    neither the caller's user nor the system gets a token at all: the
///    tests run the service as an administrator.
fn token_of_this_thread() -> io::Result<(OwnedHandle, bool)> {
    match thread_token(TOKEN_QUERY | TOKEN_IMPERSONATE, true) {
        Ok(token) => return Ok((token, true)),
        Err(error) if !denied(&error) => return Err(error),
        Err(_) => {}
    }
    match thread_token(TOKEN_QUERY, true) {
        Ok(token) => return Ok((token, false)),
        Err(error) if !denied(&error) => return Err(error),
        Err(_) => {}
    }
    thread_token(TOKEN_QUERY | TOKEN_IMPERSONATE, false).map(|token| (token, true))
}

/// How far the calling thread may go with the token it has on.
fn level_of_this_thread() -> io::Result<SECURITY_IMPERSONATION_LEVEL> {
    let token = match thread_token(TOKEN_QUERY, true) {
        Err(error) if denied(&error) => thread_token(TOKEN_QUERY, false),
        other => other,
    }?;
    level_of(&token)
}

/// How far a token lets the thread that has it on go: only to look at
/// who it describes, or to act for them.
fn level_of(token: &OwnedHandle) -> io::Result<SECURITY_IMPERSONATION_LEVEL> {
    let mut level: SECURITY_IMPERSONATION_LEVEL = 0;
    let mut needed = 0_u32;
    // SAFETY: the handle is open and may be asked what it describes.
    // `level` is a place for the one number that is asked for, given
    // with its size, and `needed` a place for one number.
    let got = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenImpersonationLevel,
            (&raw mut level).cast::<c_void>(),
            size_of::<SECURITY_IMPERSONATION_LEVEL>() as u32,
            &raw mut needed,
        )
    };
    if got == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(level)
}

/// A caller's rights, for a scan to list and open with: the caller's
/// token, handed to a thread for as long as it lists or opens.
struct AsCaller {
    token: Arc<OwnedHandle>,
    /// Whether a thread that had the token on was asked what it then
    /// had, and the answer was what the token says.
    seen_to_hold: AtomicBool,
}

impl Rights for AsCaller {
    fn take_on(&self) -> io::Result<()> {
        // SAFETY: a null first argument stands for this thread, and the
        // handle is open and was opened to be handed over like this. On
        // success the thread acts for the caller until
        // `become_itself_again`.
        let taken_on = unsafe { SetThreadToken(ptr::null(), self.token.as_raw_handle()) };
        if taken_on == 0 {
            return Err(io::Error::last_os_error());
        }
        if self.seen_to_hold.load(Ordering::Relaxed) {
            return Ok(());
        }
        // The first time: Windows reports success also when it handed
        // the thread less than was asked for. So the thread is asked
        // what it has. That depends on the program and on the token, not
        // on the thread, so once is enough.
        match level_of_this_thread() {
            Ok(level) if level >= SecurityImpersonation => {
                self.seen_to_hold.store(true, Ordering::Relaxed);
                Ok(())
            }
            Ok(_) => {
                become_itself_again();
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Windows lets this program see who the caller is, and not act for the caller",
                ))
            }
            Err(error) => {
                become_itself_again();
                Err(error)
            }
        }
    }

    fn lay_down(&self) {
        become_itself_again();
    }
}

impl Caller {
    /// Who the caller is: the user, and whether with an administrator's
    /// rights. That is who opened the pipe, if the caller had Windows
    /// note it at the opening, which is what the service takes. A
    /// caller that has its identity taken along with its messages has
    /// none before the first one was read, and Windows says so with its
    /// error 1368.
    ///
    /// A caller that runs below the level of an ordinary program is not
    /// named: the answer for it is [`BelowOrdinary`]. Windows keeps
    /// such a program from writing to the pipe, and so from asking for
    /// anything. It does not keep it from opening the pipe to read,
    /// which would cost a place, and the administrators' group counts
    /// at any level. If the level cannot be read, that is an error like
    /// any other here, and the caller is let go as well.
    pub(super) fn who(&mut self) -> io::Result<Identity> {
        let token = self.token()?.token;
        if level_number_of(&token)? < ORDINARY_LEVEL {
            return Err(BelowOrdinary.into());
        }
        Ok(Identity {
            user: user_of(&token)?,
            administrator: is_administrator(&token)?,
        })
    }

    /// The caller's rights, if the caller let the service act for it.
    pub(super) fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld> {
        let kept = self.token().map_err(Withheld::BySystem)?;
        let level = level_of(&kept.token).map_err(Withheld::BySystem)?;
        if level < SecurityImpersonation {
            return Err(Withheld::ByTheCaller);
        }
        if !kept.lendable {
            return Err(Withheld::BySystem(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "what describes the caller could be looked at, and Windows did not open it to be handed to a scan",
            )));
        }
        Ok(Arc::new(AsCaller {
            token: kept.token,
            seen_to_hold: AtomicBool::new(false),
        }))
    }

    /// What describes the caller: its token. Asked of the pipe once, and
    /// kept.
    fn token(&mut self) -> io::Result<Kept> {
        if let Some(kept) = &self.token {
            return Ok(kept.clone());
        }
        // SAFETY: `pipe` is an open handle of the server's end of a pipe.
        // On success this thread is the caller until
        // `become_itself_again` below, as far as the caller let it be.
        let taken_on = unsafe { ImpersonateNamedPipeClient(self.pipe.as_raw_handle()) };
        if taken_on == 0 {
            return Err(io::Error::last_os_error());
        }
        // Between here and `become_itself_again` nothing is done but
        // opening the token.
        let opened = token_of_this_thread();
        become_itself_again();
        let (token, lendable) = opened?;
        let kept = Kept {
            token: Arc::new(token),
            lendable,
        };
        self.token = Some(kept.clone());
        Ok(kept)
    }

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

/// The user that this program runs as, in the form that Windows writes
/// one in.
pub(crate) fn own_user() -> io::Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the first argument stands for this program. `token` is a
    // place for one handle, which the function fills in on success.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the function succeeded, so `token` is an open handle that
    // nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    user_of(&token)
}

/// Whether this program runs as the system.
fn runs_as_the_system() -> io::Result<bool> {
    Ok(own_user()? == warden_ipc::SYSTEM)
}

/// The access rights of a pipe for `callers`, as text.
///
/// For a pipe that users call at, the owner is written in when this
/// program is the system. Left to itself, Windows makes the
/// administrators as a group the owner of what the system creates, and
/// a caller that looks at the owner before it lets the service act for
/// it looks for the system. Nobody but the system can write that owner
/// in, which is what makes it worth looking for.
fn access_for(callers: Callers, as_the_system: bool) -> String {
    match callers {
        Callers::Owner => OWNER_ONLY.to_owned(),
        Callers::Users if as_the_system => format!("{OWNED_BY_THE_SYSTEM}{FOR_USERS}"),
        Callers::Users => FOR_USERS.to_owned(),
    }
}

impl Listener {
    pub(super) fn bind(endpoint: &Endpoint, callers: Callers) -> io::Result<Self> {
        let as_the_system = callers == Callers::Users && runs_as_the_system()?;
        let listener = Self {
            name: wide(endpoint.pipe()),
            access: Descriptor::from_text(&access_for(callers, as_the_system))?,
            waiting: Mutex::new(None),
            arrived: event()?,
        };
        let first = listener.instance(true).map_err(|error| {
            if error.kind() != io::ErrorKind::PermissionDenied {
                return error;
            }
            // Windows answers "access denied" when the name is taken.
            // In the part of the names that it keeps for administrators
            // and the system, it answers the same to a program that has
            // no such rights, whether the name is taken or not. That is
            // said as what it is, or somebody goes looking for a second
            // service that is not there.
            if endpoint.is_protected() && !asks_as_an_administrator().unwrap_or(true) {
                return io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "a pipe named {} can only be made with an administrator's rights: Windows keeps that part of the pipe names for administrators and the system",
                        endpoint.pipe()
                    ),
                );
            }
            io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "a pipe named {} is there already: another service runs, or another program has taken the name",
                    endpoint.pipe()
                ),
            )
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
            lpSecurityDescriptor: self.access.as_ptr(),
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

    /// Waits for the next caller. None for one that connected and left
    /// again before it was taken: its instance waits for the next, and
    /// whoever called is told, because that is also how a service that
    /// waits here is made to look up.
    pub(super) fn take(&self) -> io::Result<Option<Caller>> {
        // Only one thread takes callers, so the instance is there. It is
        // put back on every way out of this function but the one that
        // hands it to a caller.
        let Some(waiting) = self.lock().take() else {
            return Err(io::Error::other(
                "the pipe has no instance that waits for a caller",
            ));
        };
        if let Err(error) = self.connect(&waiting) {
            let left_again = error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_DATA);
            if left_again {
                Self::let_go(&waiting);
            }
            *self.lock() = Some(waiting);
            return if left_again { Ok(None) } else { Err(error) };
        }
        // What the caller's reads and writes are waited for with, and
        // the instance for the caller after this one. Without either,
        // this caller is let go and its instance waits again.
        let ready = event().and_then(|done| Ok((done, self.instance(false)?)));
        match ready {
            Ok((done, next)) => {
                *self.lock() = Some(next);
                Ok(Some(Caller {
                    pipe: waiting,
                    done,
                    read_limit: None,
                    write_limit: None,
                    token: None,
                }))
            }
            Err(error) => {
                Self::let_go(&waiting);
                *self.lock() = Some(waiting);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rights_of_a_user_are_the_bits_that_are_spelled_out_and_not_the_one_to_serve() {
        // The number in the text is the sum of the bits.
        assert!(FOR_USERS.contains(&format!("(A;;{USER_RIGHTS:#x};;;IU)")));
        // What "write" would have brought along, and must not be there.
        const ADD_AN_INSTANCE: u32 = 0x0004;
        assert_eq!(USER_RIGHTS & ADD_AN_INSTANCE, 0);
        // What a caller asks for when it connects is among them: to
        // read, to write, and to read who owns the pipe.
        const A_CALLER_ASKS_FOR: u32 = 0x0001 | 0x0002 | 0x0002_0000;
        assert_eq!(USER_RIGHTS & A_CALLER_ASKS_FOR, A_CALLER_ASKS_FOR);
    }

    #[test]
    fn only_the_system_writes_itself_in_as_the_owner() {
        assert_eq!(access_for(Callers::Owner, false), OWNER_ONLY);
        assert_eq!(access_for(Callers::Users, false), FOR_USERS);
        let as_the_system = access_for(Callers::Users, true);
        assert!(as_the_system.starts_with("O:SY") && as_the_system.ends_with(FOR_USERS));
        // And Windows takes each of them for what it is.
        for text in [OWNER_ONLY, FOR_USERS] {
            Descriptor::from_text(text).expect("access rights that Windows can read");
        }
    }

    #[test]
    fn a_name_kept_for_administrators_is_refused_for_what_it_is() {
        // Windows says "access denied" when a name is taken, and says
        // the same to a program without an administrator's rights that
        // asks for a name in the part it keeps for administrators. The
        // listener tells the two apart. Which of the two this test sees
        // depends on where it runs: CI's tests are an administrator's
        // program, a developer's are usually not.
        let name = format!("warden-test-{}-kept-for-administrators", std::process::id());
        let endpoint = Endpoint::protected(&name).expect("a name for a pipe");
        let bound = Listener::bind(&endpoint, Callers::Owner);
        if asks_as_an_administrator().expect("this program's own rights") {
            let first = bound.expect("an administrator's pipe in that part of the names");
            let taken = Listener::bind(&endpoint, Callers::Owner).expect_err("the name is taken");
            assert_eq!(taken.kind(), io::ErrorKind::AddrInUse);
            drop(first);
        } else {
            let refused = bound.expect_err("a pipe that takes an administrator's rights");
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
            assert!(refused.to_string().contains("administrator's rights"));
        }
    }

    #[test]
    fn the_tests_do_not_run_as_the_system() {
        // On a developer's machine and on CI alike. The other answer is
        // first seen when the service is installed.
        assert!(!runs_as_the_system().expect("this program's own user"));
    }
}
