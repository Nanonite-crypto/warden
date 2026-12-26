//! A second user of the computer, for as long as a test needs one.
//!
//! Without one, "the caller's rights" and "the service's rights" are the
//! same rights, and nothing shows which were used. The tests that need
//! one make it here and remove it again. They run only where a variable
//! says in as many words that the machine may be changed: on the
//! machines of the continuous integration, which are thrown away after
//! each run, and in a virtual machine.
//!
//! This is the one place in the tests of the service that calls Windows
//! directly. Each `unsafe` block is one call, with what makes it sound
//! written next to it.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_3, NERR_Success, NERR_UserNotFound, NetApiBufferFree,
    NetLocalGroupAddMembers, NetUserAdd, NetUserDel, NetUserGetInfo, UF_DONT_EXPIRE_PASSWD,
    UF_SCRIPT, USER_INFO_1, USER_PRIV_USER,
};
use windows_sys::Win32::Security::Cryptography::ProcessPrng;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, DuplicateTokenEx, ImpersonateLoggedOnUser,
    LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW, LookupAccountSidW,
    RevertToSelf, SID_AND_ATTRIBUTES, SecurityImpersonation, SetTokenInformation, TOKEN_ALL_ACCESS,
    TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenImpersonation, TokenIntegrityLevel,
    WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinLowLabelSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    DDD_EXACT_MATCH_ON_REMOVE, DDD_REMOVE_DEFINITION, DefineDosDeviceW,
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, GetLogicalDrives, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessWithLogonW, GetCurrentProcess, GetExitCodeProcess,
    OpenProcessToken, PROCESS_INFORMATION, STARTUPINFOW, WaitForSingleObject,
};

/// What the variable has to say for this module to be used at all.
pub const MAY_BE_CHANGED: &str = "this-machine-may-be-changed";

/// The account's name. One name, so that an account which a run left
/// behind is found and removed by the next.
pub const NAME: &str = "warden-test-user";

/// What the account says about itself. An account of that name which
/// says anything else was not made here, and is left alone.
const COMMENT: &str = "Made by a test of Warden, for the length of the test. Safe to delete.";

/// Letters for a password. No vowels, so that it cannot spell the
/// account's name, which Windows may refuse in a password.
const LETTERS: &[u8] = b"bcdfghjkmnpqrstvwxzBCDFGHJKLMNPQRSTVWXZ23456789";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// A password that nobody knows: made here from the system's random
/// numbers, handed to Windows twice, and never shown, stored or
/// logged. It ends in four characters that make it pass for complex
/// whatever the random part came out as.
fn password() -> Vec<u16> {
    let mut random = [0_u8; 40];
    // SAFETY: the buffer is writable for the length that is given.
    let filled = unsafe { ProcessPrng(random.as_mut_ptr(), random.len()) };
    assert_ne!(filled, 0, "the system gave no random numbers");
    let mut text: Vec<u16> = random
        .iter()
        .map(|byte| u16::from(LETTERS[usize::from(*byte) % LETTERS.len()]))
        .collect();
    text.extend("xQ7!".encode_utf16());
    text.push(0);
    text
}

/// What an account of the tests' name says about itself, if there is
/// one.
fn comment_of_existing() -> Option<String> {
    let mut info: *mut u8 = ptr::null_mut();
    // SAFETY: both texts end in a zero. `info` is a place for one
    // pointer, which the function fills in on success with memory
    // that is given back below.
    let status = unsafe { NetUserGetInfo(ptr::null(), wide(NAME).as_ptr(), 1, &raw mut info) };
    if status == NERR_UserNotFound {
        return None;
    }
    assert_eq!(status, NERR_Success, "asking about the account {NAME}");
    // SAFETY: the call succeeded for level 1, so `info` points to a
    // structure of that level, whose comment is a text that ends in
    // a zero, or null.
    let comment = unsafe {
        let comment = (*info.cast::<USER_INFO_1>()).usri1_comment;
        if comment.is_null() {
            String::new()
        } else {
            let mut length = 0;
            while *comment.add(length) != 0 {
                length += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(comment, length))
        }
    };
    // SAFETY: the memory came from the function above, which says
    // that it is given back this way, and it is given back once.
    unsafe {
        NetApiBufferFree(info.cast::<c_void>());
    }
    Some(comment)
}

fn remove() -> u32 {
    // SAFETY: both arguments are null or a text that ends in a zero.
    unsafe { NetUserDel(ptr::null(), wide(NAME).as_ptr()) }
}

/// What this Windows calls the group of its ordinary users. The name
/// is in the language of the installation.
fn users_group() -> Vec<u16> {
    let mut sid = [0_u32; 17];
    let mut size = size_of_val(&sid) as u32;
    // SAFETY: `sid` is writable for `size` bytes, which is as many
    // as any user or group takes, and `size` is a place for one
    // number. The second argument may be null for a group that every
    // computer has.
    let made = unsafe {
        CreateWellKnownSid(
            WinBuiltinUsersSid,
            ptr::null_mut(),
            sid.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
        )
    };
    assert_ne!(made, 0, "{}", io::Error::last_os_error());
    let mut name = [0_u16; 257];
    let mut name_length = name.len() as u32;
    let mut domain = [0_u16; 257];
    let mut domain_length = domain.len() as u32;
    let mut kind = 0;
    // SAFETY: `sid` holds the group that was just written into it.
    // The two buffers are writable for the lengths that are given
    // with them, and the last argument is a place for one number.
    let found = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid.as_mut_ptr().cast::<c_void>(),
            name.as_mut_ptr(),
            &raw mut name_length,
            domain.as_mut_ptr(),
            &raw mut domain_length,
            &raw mut kind,
        )
    };
    assert_ne!(found, 0, "{}", io::Error::last_os_error());
    let mut group = name[..name_length as usize].to_vec();
    group.push(0);
    group
}

/// The second user, as long as this value lives.
pub struct User {
    /// As Windows writes a user: `S-1-5-21-...`.
    pub sid: String,
    password: Vec<u16>,
}

impl User {
    /// Makes the account, as an ordinary user of the computer.
    pub fn make() -> Self {
        // What an earlier run left behind, if it is ours.
        if let Some(comment) = comment_of_existing() {
            assert_eq!(
                comment, COMMENT,
                "there is an account named {NAME} that these tests did not make"
            );
            assert_eq!(
                remove(),
                NERR_Success,
                "removing the account of an earlier run"
            );
        }
        let mut name = wide(NAME);
        let mut password = password();
        let mut comment = wide(COMMENT);
        let info = USER_INFO_1 {
            usri1_name: name.as_mut_ptr(),
            usri1_password: password.as_mut_ptr(),
            usri1_password_age: 0,
            usri1_priv: USER_PRIV_USER,
            usri1_home_dir: ptr::null_mut(),
            usri1_comment: comment.as_mut_ptr(),
            usri1_flags: UF_SCRIPT | UF_DONT_EXPIRE_PASSWD,
            usri1_script_path: ptr::null_mut(),
        };
        let mut wrong_field = 0_u32;
        // SAFETY: `info` is a structure of the level that is named,
        // and every text in it ends in a zero and lives through the
        // call. The last argument is a place for one number.
        let status = unsafe {
            NetUserAdd(
                ptr::null(),
                1,
                (&raw const info).cast::<u8>(),
                &raw mut wrong_field,
            )
        };
        assert_eq!(
            status, NERR_Success,
            "making the account {NAME} (field {wrong_field})"
        );
        // From here on the account is removed when this value goes.
        let mut user = Self {
            sid: String::new(),
            password,
        };

        // Windows lets the members of this group log on at the
        // computer. An account that was just made is in no group.
        // The member is named with the computer in front, which is
        // how Windows writes an account of this computer in full.
        let computer = std::env::var("COMPUTERNAME").expect("the computer's name");
        let mut full_name = wide(&format!("{computer}\\{NAME}"));
        let member = LOCALGROUP_MEMBERS_INFO_3 {
            lgrmi3_domainandname: full_name.as_mut_ptr(),
        };
        // SAFETY: the group's name ends in a zero, and `member` is
        // one structure of the level that is named, whose text ends
        // in a zero and lives through the call.
        let status = unsafe {
            NetLocalGroupAddMembers(
                ptr::null(),
                users_group().as_ptr(),
                3,
                (&raw const member).cast::<u8>(),
                1,
            )
        };
        assert_eq!(
            status, NERR_Success,
            "adding {NAME} to the users of the computer"
        );

        user.sid = sid_of_account();
        user
    }

    /// Logs the user on, as somebody who sat down at the computer
    /// would be.
    pub fn log_on(&self) -> LoggedOn {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: the three texts end in a zero and live through the
        // call. `token` is a place for one handle, which the
        // function fills in on success.
        let logged_on = unsafe {
            LogonUserW(
                wide(NAME).as_ptr(),
                wide(".").as_ptr(),
                self.password.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &raw mut token,
            )
        };
        assert_ne!(
            logged_on,
            0,
            "logging {NAME} on: {}",
            io::Error::last_os_error()
        );
        // SAFETY: the function succeeded, so `token` is an open
        // handle that nothing else owns.
        LoggedOn(unsafe { OwnedHandle::from_raw_handle(token) })
    }
}

/// What a program did that the second user ran.
#[derive(Debug)]
pub struct Ran {
    /// The number it ended with.
    pub code: u32,
    /// What it wrote to its standard output.
    pub stdout: String,
    /// What it wrote to its standard error.
    pub stderr: String,
}

/// How long a program of the second user's is waited for.
const RUN_MILLIS: u32 = 120_000;

/// How often a program of the second user's has run, for the names of
/// the files that its output goes to.
static RUNS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

impl User {
    /// Runs `program` with `arguments` as this user, as a program of
    /// its own that Windows starts for the user, and waits for it to
    /// end.
    ///
    /// The program runs in `folder` and its two outputs go to files
    /// there, so the user has to be able to write to it. It gets the
    /// environment that Windows makes for the user, and nothing of
    /// this program's. It goes through the command interpreter, which
    /// is what sends the outputs to the files, so no argument may have
    /// a character that the interpreter reads as something else.
    pub fn run(&self, program: &Path, arguments: &[&str], folder: &Path) -> io::Result<Ran> {
        let run = RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let stdout = folder.join(format!("out-{run}.txt"));
        let stderr = folder.join(format!("err-{run}.txt"));
        let quoted = |text: &str| {
            assert!(
                !text.contains(['"', '^', '&', '|', '<', '>', '%', '!']),
                "{text:?} has a character that the command interpreter reads as something else"
            );
            format!("\"{text}\"")
        };
        let mut line = quoted(program.to_str().expect("a path that is text"));
        for argument in arguments {
            line.push(' ');
            line.push_str(&quoted(argument));
        }
        line.push_str(&format!(
            " > {} 2> {}",
            quoted(stdout.to_str().expect("a path that is text")),
            quoted(stderr.to_str().expect("a path that is text"))
        ));
        // With /s the interpreter takes off the first and the last
        // quote of what follows /c, and runs the rest as it is.
        let interpreter = Path::new(&std::env::var("SystemRoot").expect("where Windows is"))
            .join("System32")
            .join("cmd.exe");
        let mut command = wide(&format!("cmd.exe /d /s /c \"{line}\""));

        let startup = STARTUPINFOW {
            // The size of the structure, which is a hundred bytes or so.
            cb: size_of::<STARTUPINFOW>() as u32,
            lpReserved: ptr::null_mut(),
            lpDesktop: ptr::null_mut(),
            lpTitle: ptr::null_mut(),
            dwX: 0,
            dwY: 0,
            dwXSize: 0,
            dwYSize: 0,
            dwXCountChars: 0,
            dwYCountChars: 0,
            dwFillAttribute: 0,
            dwFlags: 0,
            wShowWindow: 0,
            cbReserved2: 0,
            lpReserved2: ptr::null_mut(),
            hStdInput: ptr::null_mut(),
            hStdOutput: ptr::null_mut(),
            hStdError: ptr::null_mut(),
        };
        let mut started = PROCESS_INFORMATION {
            hProcess: ptr::null_mut(),
            hThread: ptr::null_mut(),
            dwProcessId: 0,
            dwThreadId: 0,
        };
        // SAFETY: every text ends in a zero and lives through the call,
        // and the command line is in memory that the function may
        // write to. No flags for the logon: the user's profile is not
        // loaded, which would leave a folder behind. No environment is
        // given, so Windows makes the user's own. `startup` says its
        // own size and asks for nothing, and `started` is a place for
        // what the function fills in on success.
        let created = unsafe {
            CreateProcessWithLogonW(
                wide(NAME).as_ptr(),
                wide(".").as_ptr(),
                self.password.as_ptr(),
                0,
                wide_path(&interpreter).as_ptr(),
                command.as_mut_ptr(),
                CREATE_NO_WINDOW,
                ptr::null(),
                wide_path(folder).as_ptr(),
                &raw const startup,
                &raw mut started,
            )
        };
        if created == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the function succeeded, so both are open handles
        // that nothing else owns.
        let (process, _thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(started.hProcess),
                OwnedHandle::from_raw_handle(started.hThread),
            )
        };
        // SAFETY: the handle is open, and is one that can be waited
        // for.
        let waited = unsafe { WaitForSingleObject(process.as_raw_handle(), RUN_MILLIS) };
        if waited != WAIT_OBJECT_0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("the program did not end in {} s", RUN_MILLIS / 1000),
            ));
        }
        let mut code = 0_u32;
        // SAFETY: the handle is open, and `code` is a place for one
        // number.
        if unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let read = |file: &Path| {
            std::fs::read(file)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_default()
        };
        Ok(Ran {
            code,
            stdout: read(&stdout),
            stderr: read(&stderr),
        })
    }
}

impl Drop for User {
    fn drop(&mut self) {
        let status = remove();
        // Said, not asserted: this may run while a failed test
        // unwinds. The next run removes what this one left.
        if status != NERR_Success {
            println!("the account {NAME} was not removed: error {status}");
        }
    }
}

/// The account as Windows writes a user. Asked of PowerShell, which
/// every Windows has: it is one line there.
fn sid_of_account() -> String {
    let script = format!(
        "(New-Object System.Security.Principal.NTAccount($env:COMPUTERNAME, '{NAME}'))\
         .Translate([System.Security.Principal.SecurityIdentifier]).Value"
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("PowerShell");
    let sid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    assert!(
        sid.starts_with("S-1-5-21-"),
        "asking for the account's name as Windows writes it: {sid:?} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    sid
}

/// The second user, logged on.
pub struct LoggedOn(OwnedHandle);

/// Gives the thread its own identity back when it goes.
struct Itself;

impl Drop for Itself {
    fn drop(&mut self) {
        // SAFETY: takes nothing, and gives this thread its own
        // identity back.
        let laid_down = unsafe { RevertToSelf() };
        if laid_down == 0 {
            // A test thread that is somebody else must not go on.
            std::process::abort();
        }
    }
}

impl LoggedOn {
    /// Does `what` as the second user, on this thread.
    pub fn act<T>(&self, what: impl FnOnce() -> T) -> T {
        // SAFETY: the handle is open, and is of a user who was
        // logged on by this program.
        let taken_on = unsafe { ImpersonateLoggedOnUser(self.0.as_raw_handle()) };
        assert_ne!(taken_on, 0, "{}", io::Error::last_os_error());
        let _itself = Itself;
        what()
    }

    /// The same user at the low level: see [`a_copy`].
    pub fn at_the_low_level(&self) -> AtTheLowLevel {
        AtTheLowLevel(LoggedOn(
            a_copy(self.0.as_raw_handle(), true).expect("a copy at the low level"),
        ))
    }
}

/// An identity at the low level, for a thread to take on.
pub struct AtTheLowLevel(LoggedOn);

impl AtTheLowLevel {
    /// Does `what` with that identity, on this thread.
    pub fn act<T>(&self, what: impl FnOnce() -> T) -> T {
        self.0.act(what)
    }
}

/// This program's own identity at the low level. It changes nothing on
/// the machine and takes no rights: it is a copy for one thread to take
/// on, and a program may always lower the level of what it does.
pub fn itself_at_the_low_level() -> AtTheLowLevel {
    AtTheLowLevel(LoggedOn(
        a_copy_of_itself(true).expect("a copy at the low level"),
    ))
}

/// The same copy with the level left as it is. What this is let do and
/// the copy at the low level is not, the level has decided: nothing
/// else differs between the two.
pub fn itself_copied() -> LoggedOn {
    LoggedOn(a_copy_of_itself(false).expect("a copy of this program's identity"))
}

fn a_copy_of_itself(low: bool) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the handle of this process is always valid, and `token`
    // is a place for one handle.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY,
            &raw mut token,
        )
    };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the function succeeded, so this is an open handle that
    // nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    a_copy(token.as_raw_handle(), low)
}

/// In what describes a program to Windows, the mark of the entry that
/// says its level: `SE_GROUP_INTEGRITY` in Windows' headers.
const THE_ENTRY_IS_A_LEVEL: u32 = 0x20;

/// A copy of an identity for a thread to take on, at the low level if
/// `low` says so and at its own otherwise.
///
/// Windows gives every program a level and lets none write to what is
/// above its own, whatever the access rights say. Ordinary programs
/// are at the medium level, those with an administrator's rights at the
/// high one, and the low one is for programs that are trusted least:
/// the part of a browser that reads web pages runs there. What says
/// nothing about its own level, as the service's pipe does, counts as
/// medium.
fn a_copy(identity: HANDLE, low: bool) -> io::Result<OwnedHandle> {
    let mut copy: HANDLE = ptr::null_mut();
    // SAFETY: `identity` is an open handle that may be copied, no
    // access rights of its own are given, and `copy` is a place for
    // one handle. The copy is of the kind that a thread takes on.
    let copied = unsafe {
        DuplicateTokenEx(
            identity,
            TOKEN_ALL_ACCESS,
            ptr::null(),
            SecurityImpersonation,
            TokenImpersonation,
            &raw mut copy,
        )
    };
    if copied == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the function succeeded, so this is an open handle that
    // nothing else owns.
    let copy = unsafe { OwnedHandle::from_raw_handle(copy) };
    if !low {
        return Ok(copy);
    }

    let mut name = [0_u32; 17];
    let mut size = size_of_val(&name) as u32;
    // SAFETY: `name` is writable for `size` bytes, which is as many as
    // any such name takes, and `size` is a place for one number.
    let made = unsafe {
        CreateWellKnownSid(
            WinLowLabelSid,
            ptr::null_mut(),
            name.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
        )
    };
    if made == 0 {
        return Err(io::Error::last_os_error());
    }
    let level = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: name.as_mut_ptr().cast::<c_void>(),
            Attributes: THE_ENTRY_IS_A_LEVEL,
        },
    };
    // SAFETY: `copy` is an open handle with the right to change it.
    // `level` points at `name`, which holds the name that was just
    // written into it and lives through the call, and the length is
    // that of the two together, as Windows asks for it.
    let set = unsafe {
        SetTokenInformation(
            copy.as_raw_handle(),
            TokenIntegrityLevel,
            (&raw const level).cast::<c_void>(),
            size_of::<TOKEN_MANDATORY_LABEL>() as u32 + size,
        )
    };
    if set == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(copy)
}

/// What Windows answers when it is asked, without being handed a
/// token, whether the calling thread counts as an administrator.
pub fn an_administrator_says_windows_without_a_token() -> io::Result<bool> {
    let mut administrators = [0_u32; 17];
    let mut size = size_of_val(&administrators) as u32;
    // SAFETY: `administrators` is writable for `size` bytes, which
    // is as many as any user or group takes, and `size` is a place
    // for one number.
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
    // SAFETY: no token, which the function takes to mean the calling
    // thread. `administrators` holds the group that was just written
    // into it, and `member` is a place for one number.
    let asked = unsafe {
        CheckTokenMembership(
            ptr::null_mut(),
            administrators.as_mut_ptr().cast::<c_void>(),
            &raw mut member,
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(member != 0)
}

/// Tries to add an instance to a pipe that is there: to serve it.
/// The instance is asked for in the way the service asks for its
/// own, because Windows also refuses one that does not fit the
/// pipe. What comes back is that it was made, and it is closed at
/// once, or why there is none.
pub fn try_to_serve(pipe: &str) -> io::Result<()> {
    try_to_take(pipe, false)
}

/// Tries to make an instance of a pipe of this name, which makes
/// the pipe if there is none. With `first`, Windows is asked to
/// refuse if a pipe of the name is there already.
pub fn try_to_take(pipe: &str, first: bool) -> io::Result<()> {
    let first = if first {
        FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        0
    };
    // SAFETY: the name ends in a zero and lives through the call,
    // and the last argument may be null: no access rights of its
    // own.
    let handle = unsafe {
        CreateNamedPipeW(
            wide(pipe).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            ptr::null(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the function succeeded, so `handle` is an open handle
    // that nothing else owns. It is closed here.
    drop(unsafe { OwnedHandle::from_raw_handle(handle) });
    Ok(())
}

/// A drive letter that this user has nothing behind.
pub fn free_letter() -> char {
    // SAFETY: takes nothing and returns one bit for each letter.
    let taken = unsafe { GetLogicalDrives() };
    ('G'..='Z')
        .rev()
        .find(|letter| taken & (1 << (*letter as u32 - 'A' as u32)) == 0)
        .expect("a drive letter that is free")
}

/// A drive letter that stands for a folder, for whoever the thread
/// was when it was defined, until this value goes.
pub struct Drive {
    letter: Vec<u16>,
    folder: Vec<u16>,
}

impl Drive {
    /// Gives `letter` to `folder`, for the user that this thread
    /// acts as.
    pub fn define(letter: char, folder: &Path) -> Self {
        let drive = Self {
            letter: wide(&format!("{letter}:")),
            folder: wide_path(folder),
        };
        // SAFETY: both texts end in a zero and live through the
        // call.
        let defined = unsafe { DefineDosDeviceW(0, drive.letter.as_ptr(), drive.folder.as_ptr()) };
        assert_ne!(defined, 0, "{}", io::Error::last_os_error());
        drive
    }
}

impl Drop for Drive {
    fn drop(&mut self) {
        // As whoever the thread is now. For the second user's
        // letter that is not the user who defined it, and the call
        // fails: that letter goes with the user's logon.
        // SAFETY: both texts end in a zero and live through the
        // call.
        unsafe {
            DefineDosDeviceW(
                DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE,
                self.letter.as_ptr(),
                self.folder.as_ptr(),
            );
        }
    }
}

/// Whether this machine may be given a second user for a test.
pub fn may_be_made() -> bool {
    std::env::var("WARDEN_SECOND_USER_TESTS").is_ok_and(|value| value == MAY_BE_CHANGED)
}

/// Runs `icacls` on `path`. The tests of the scan engine close folders
/// the same way.
pub fn icacls(path: &Path, arguments: &[&str]) {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "icacls {arguments:?}: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// The users of this computer, and its administrators and the system,
/// as `icacls` takes them.
pub const USERS: &str = "*S-1-5-32-545";
pub const ADMINISTRATORS: &str = "*S-1-5-32-544";
pub const THE_SYSTEM: &str = "*S-1-5-18";
