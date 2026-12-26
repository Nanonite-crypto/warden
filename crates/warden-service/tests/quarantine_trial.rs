//! A trial for the layout of the quarantine in the service: what Windows
//! does at the places where that layout says "Windows lets".
//!
//! The layout has a file leave its place through one handle, opened with
//! the rights of whoever asked, and come back through folders that are
//! opened one from the other. It was written from what is known about
//! Windows, and reviewed by somebody who tried nine of its sentences on
//! one machine, as an administrator. This file tries them where the
//! tests run, as an administrator and as a second user, and tries what
//! nobody has: a user who may delete in a folder and not the file
//! itself, a disk with another file system, the list of tasks reached
//! with a user's rights on the thread.
//!
//! It is a trial and not a test. It prints what Windows did, one line
//! for each thing, and asserts only what it stands on itself: that its
//! folder could be made, that its copy of a program runs. What Windows
//! answers is what it is run to learn, and a refusal where the layout
//! hoped for a yes is a line like any other. When it was first run, no
//! code of the piece was written. What has been built since is used
//! where a later question needs it: the service's listener, and its
//! quarantine as far as the first two steps go.
//!
//! It changes the machine: it makes a second user, a folder at the top
//! of the system's drive, tasks and services that start nothing, a
//! service that stands in for the installed one for a moment, and two
//! small disks in files, and removes each again. So it runs only where
//! a variable says in as many words that the machine may be changed,
//! on CI's runner, and it is built so that it can go into a kit for the
//! virtual machine: CI's machine is a Windows Server and that one a
//! Windows 11, and these are the things in which the two may differ.
//! One part does more, and is done on CI's runner and nowhere else: it
//! moves the Startup folder of the user that it runs as aside and puts
//! a link where it was, and moves it back.
//!
//! The program that it runs "from a file" is a copy of this test
//! program, started so that it runs one test that only sleeps:
//! [`the_sleeper`]. The stand-in for the service and its caller are
//! copies of it too: [`the_stand_in_for_the_service`] and
//! [`the_caller_of_the_stand_in`]. Nothing else is started but tools of
//! Windows.

#![cfg(windows)]
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used)]

mod common;

use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT,
    FileProcessIdsUsingFileInformation, FileRenameInformation, NtCreateFile,
    NtQueryInformationFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError,
    UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeNameW, SE_PRIVILEGE_ENABLED,
    TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenImpersonationLevel,
    TokenIntegrityLevel, TokenPrivileges, TokenType, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, CreateHardLinkW, DELETE, FILE_ADD_FILE,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_EXECUTE, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_READ_DATA, FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FileAttributeTagInfo, FileBasicInfo,
    FileDispositionInfo, FileDispositionInfoEx, FileIdInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetVolumeInformationW, OPEN_EXISTING, READ_CONTROL, ReOpenFile,
    SYNCHRONIZE, SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};

use warden_service::places::{Started, of_this_computer};

use common::second;

/// The variable that switches the trial on, and what it has to say.
const SWITCH: &str = "WARDEN_QUARANTINE_TRIAL";

/// The rights that the layout's first step asks for in one opening: to
/// read the file, to remove it, and to be told about it.
const AS_THE_LAYOUT_OPENS: u32 =
    DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

/// Everybody may go on doing everything with the file.
const SHARED_WITH_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// What the copy of this program is told so that it only sleeps.
const SLEEPS: &str = "trial-sleeper-sleeps";

/// The same, and it holds its own file open and shares it with nobody.
const HOLDS: &str = "trial-sleeper-holds";

/// The same, and it opens the file whose path follows the word, to
/// read, and shares it with everybody.
const READS: &str = "trial-sleeper-reads=";

/// How long the sleeper sleeps. The trial ends it long before.
const SLEEP: Duration = Duration::from_secs(90);

/// Whether the trial runs here.
fn switched_on() -> bool {
    std::env::var(SWITCH).is_ok_and(|value| value == second::MAY_BE_CHANGED)
}

/// One line of what the trial learned.
fn say(who: &str, what: &str, how: &str) {
    println!("TRIAL [{who}] {what}: {how}");
}

/// A path as Windows' functions take one.
fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// An error as the trial prints it: Windows' number, which reads the
/// same in every language.
fn number(error: &io::Error) -> String {
    error
        .raw_os_error()
        .map_or_else(|| error.to_string(), |code| format!("error {code}"))
}

/// "goes", or "refused" with the number.
fn outcome<T>(result: &io::Result<T>) -> String {
    match result {
        Ok(_) => "goes".to_owned(),
        Err(error) => format!("refused, {}", number(error)),
    }
}

/// Opens a file that is there, a link at the end not followed.
fn open(path: &Path, access: u32, share: u32) -> io::Result<OwnedHandle> {
    open_with(path, access, share, FILE_FLAG_OPEN_REPARSE_POINT)
}

/// Opens a folder that is there.
fn open_folder(path: &Path, access: u32) -> io::Result<OwnedHandle> {
    open_with(
        path,
        access,
        SHARED_WITH_ALL,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    )
}

fn open_with(path: &Path, access: u32, share: u32, flags: u32) -> io::Result<OwnedHandle> {
    let name = wide(path);
    // SAFETY: the name ends in a zero and lives through the call. No
    // security attributes and no template are given.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            share,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is an open handle that
    // nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Tells Windows to remove the file when its last handle closes, the
/// usual way, or takes that back.
fn dispose(file: &OwnedHandle, remove: bool) -> io::Result<()> {
    let how = FILE_DISPOSITION_INFO { DeleteFile: remove };
    set(
        file,
        FileDispositionInfo,
        (&raw const how).cast(),
        size_of::<FILE_DISPOSITION_INFO>(),
    )
}

/// The newer way, with its flags.
fn dispose_with(file: &OwnedHandle, flags: u32) -> io::Result<()> {
    let how = FILE_DISPOSITION_INFO_EX { Flags: flags };
    set(
        file,
        FileDispositionInfoEx,
        (&raw const how).cast(),
        size_of::<FILE_DISPOSITION_INFO_EX>(),
    )
}

fn set(file: &OwnedHandle, class: i32, what: *const c_void, bytes: usize) -> io::Result<()> {
    // SAFETY: the handle is open, and `what` points to a structure of
    // the class that is named, readable for the length that is given.
    let done = unsafe {
        SetFileInformationByHandle(file.as_raw_handle().cast(), class, what, bytes as u32)
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Gives the open file another name, and never in the place of
/// something: in the folder that `from` is open on, or without one in
/// the folder that the file is in.
///
/// Through Windows' layer below the usual one. The usual one was tried
/// first, in the trial's first run: it reads a bare name against the
/// folder that the program was started in, and a name with an open
/// folder before it not at all.
fn rename(file: &OwnedHandle, from: Option<HANDLE>, name: &str) -> io::Result<()> {
    let name: Vec<u16> = name.encode_utf16().collect();
    // The structure of the layer below is laid out as the usual
    // layer's, field for field.
    let bytes = size_of::<FILE_RENAME_INFO>() + name.len() * 2;
    // Words of eight bytes, so that the structure at their start is
    // aligned as it has to be.
    let mut room = vec![0_u64; bytes.div_ceil(8) + 1];
    let info = room.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `room` is zeroed, aligned for the structure and long
    // enough for it and the name behind it. The name is written where
    // the structure's last field begins, within the room.
    unsafe {
        (*info).RootDirectory = from.unwrap_or_default();
        (*info).FileNameLength = (name.len() * 2) as u32;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            name.len(),
        );
    }
    let mut how_it_went = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open. `info` points to the structure and
    // the name behind it, readable for the length that is given, and
    // `how_it_went` is a place for what the function writes.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle().cast(),
            &raw mut how_it_went,
            info.cast_const().cast(),
            bytes as u32,
            FileRenameInformation,
        )
    };
    if status < 0 {
        return Err(in_words(status));
    }
    Ok(())
}

/// The file's number the older way, which every file system answers:
/// the volume's number and the file's.
fn older_identity(file: &OwnedHandle) -> io::Result<(u32, u64)> {
    let mut about = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open, and `about` is writable.
    let asked = unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &raw mut about) };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        about.dwVolumeSerialNumber,
        (u64::from(about.nFileIndexHigh) << 32) | u64::from(about.nFileIndexLow),
    ))
}

/// Takes the read-only mark off the open file, through its handle.
fn not_read_only(file: &OwnedHandle) -> io::Result<()> {
    // Times of zero are left as they are.
    let how = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: FILE_ATTRIBUTE_NORMAL,
    };
    set(
        file,
        FileBasicInfo,
        (&raw const how).cast(),
        size_of::<FILE_BASIC_INFO>(),
    )
}

/// Puts the read-only mark on the open file, through its handle.
fn read_only_again(file: &OwnedHandle) -> io::Result<()> {
    let how = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: FILE_ATTRIBUTE_READONLY,
    };
    set(
        file,
        FileBasicInfo,
        (&raw const how).cast(),
        size_of::<FILE_BASIC_INFO>(),
    )
}

/// The newer way of removal with the flag that passes over a read-only
/// mark and the one that has Windows look for programs which use the
/// file as a program or a library, whatever its other names.
const WITH_A_LOOK: u32 = FILE_DISPOSITION_FLAG_DELETE
    | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE
    | FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK;

/// The same with the flag for the way of other systems, in which the
/// name goes when the handle is closed and not when the last reader
/// lets go. The review of the trial asked for all three together.
const ALL_THREE: u32 = WITH_A_LOOK | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS;

/// The identity of the open file on its volume: the volume's number
/// and the file's.
fn identity(file: &OwnedHandle) -> io::Result<(u64, u128)> {
    let mut about = FILE_ID_INFO::default();
    // SAFETY: the handle is open, and `about` is writable for the
    // length that is given.
    let asked = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle().cast(),
            FileIdInfo,
            (&raw mut about).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        about.VolumeSerialNumber,
        u128::from_le_bytes(about.FileId.Identifier),
    ))
}

/// How many names the open file has.
fn names(file: &OwnedHandle) -> io::Result<u32> {
    let mut about = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open, and `about` is writable.
    let asked = unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &raw mut about) };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(about.nNumberOfLinks)
}

fn in_words(status: NTSTATUS) -> io::Error {
    // SAFETY: the function takes a number and gives a number.
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)
}

/// Which programs use the open file, as Windows says of the file's own
/// handle: their numbers.
fn users_of(file: &OwnedHandle) -> io::Result<Vec<usize>> {
    // A number of how many, and then so many numbers, each a word.
    let mut room = vec![0_usize; 512];
    let mut how_it_went = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open. `room` is writable for the length
    // that is given, and `how_it_went` is a place for what the function
    // writes.
    let status = unsafe {
        NtQueryInformationFile(
            file.as_raw_handle().cast(),
            &raw mut how_it_went,
            room.as_mut_ptr().cast(),
            (room.len() * size_of::<usize>()) as u32,
            FileProcessIdsUsingFileInformation,
        )
    };
    if status < 0 {
        return Err(in_words(status));
    }
    // The count is the first four bytes, and the list begins at the
    // next word.
    let count = (room[0] & 0xffff_ffff).min(room.len() - 1);
    Ok(room[1..=count].to_vec())
}

/// Opens or makes something by one name in Windows' layer below the
/// usual one: in the folder that `from` is open on, or, where the name
/// begins with a colon, a stream of the file that `from` is open on.
fn below(from: HANDLE, name: &str, access: u32, share: u32, make: bool) -> io::Result<OwnedHandle> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let bytes = (name.len() * 2) as u16;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    let what = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: from,
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut handle: HANDLE = ptr::null_mut();
    let mut how_it_went = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` and `how_it_went` are places for what the
    // function writes. `what` and the name that it points to live
    // through the call, and the name's buffer is readable for the
    // length that is given with it. `from` is a handle that the caller
    // holds open.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const what,
            &raw mut how_it_went,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            if make { FILE_CREATE } else { FILE_OPEN },
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(in_words(status));
    }
    // SAFETY: the call succeeded, so this is an open handle that
    // nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Ends a program by its number and waits until it has ended. Returns
/// the moment at which Windows said that it had.
fn end(process: u32) -> io::Result<Instant> {
    // SAFETY: a number is handed over, and a handle or nothing comes
    // back.
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, process) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is an open handle that
    // nothing else owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    // SAFETY: the handle is open and was asked for the right to end.
    if unsafe { TerminateProcess(handle.as_raw_handle().cast(), 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is open and was asked for the right to wait.
    unsafe { WaitForSingleObject(handle.as_raw_handle().cast(), 30_000) };
    Ok(Instant::now())
}

#[link(name = "ntdll")]
unsafe extern "system" {
    /// Asks Windows about a program. The trial asks with one class
    /// that Microsoft does not write down, 44: whether the program
    /// runs from the file that a handle is open on.
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> NTSTATUS;
}

/// A second opening of a file from the open file itself, by no name.
fn again(file: &OwnedHandle, access: u32, share: u32) -> io::Result<OwnedHandle> {
    // SAFETY: the handle is open, and a handle or the value for none
    // comes back.
    let handle = unsafe { ReOpenFile(file.as_raw_handle().cast(), access, share, 0) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is an open handle that
    // nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Whether the program with the number `process` runs from the file
/// that `file` is open on, as Windows says when it is asked with the
/// program opened for `rights`.
fn runs_from(process: u32, rights: u32, file: &OwnedHandle) -> String {
    // SAFETY: a number is handed over, and a handle or nothing comes
    // back.
    let handle = unsafe { OpenProcess(rights, 0, process) };
    if handle.is_null() {
        return format!(
            "the program could not be opened to be asked, {}",
            number(&io::Error::last_os_error())
        );
    }
    // SAFETY: the call succeeded, so this is an open handle that
    // nothing else owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut of_the_file: HANDLE = file.as_raw_handle().cast();
    // SAFETY: both handles are open, and what is handed over is one
    // handle, readable for the length that is given.
    let status = unsafe {
        NtQueryInformationProcess(
            handle.as_raw_handle().cast(),
            44,
            (&raw mut of_the_file).cast(),
            size_of::<HANDLE>() as u32,
            ptr::null_mut(),
        )
    };
    match status {
        0 => "yes".to_owned(),
        status => format!("not yes: {:#010x}", status.cast_unsigned()),
    }
}

/// The path that Windows gives for the file that a program runs from:
/// the usual one, or the one of the layer below.
fn image_name(process: u32, of_the_layer_below: bool) -> String {
    // SAFETY: a number is handed over, and a handle or nothing comes
    // back.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process) };
    if handle.is_null() {
        return format!("not said, {}", number(&io::Error::last_os_error()));
    }
    // SAFETY: the call succeeded, so this is an open handle that
    // nothing else owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut name = vec![0u16; 1024];
    let mut length = name.len() as u32;
    // SAFETY: the handle is open, `name` is writable for the length
    // that is given, and the length is written back.
    let asked = unsafe {
        QueryFullProcessImageNameW(
            handle.as_raw_handle().cast(),
            u32::from(of_the_layer_below),
            name.as_mut_ptr(),
            &raw mut length,
        )
    };
    if asked == 0 {
        return format!("not said, {}", number(&io::Error::last_os_error()));
    }
    String::from_utf16_lossy(&name[..length as usize])
}

/// Whether a program still runs.
fn still_runs(process: u32) -> bool {
    // SAFETY: a number is handed over, and a handle or nothing comes
    // back.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, process) };
    if handle.is_null() {
        return false;
    }
    // SAFETY: the call succeeded, so this is an open handle that
    // nothing else owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    // SAFETY: the handle is open and was asked for the right to wait.
    // 258 is what a wait says that ran out.
    unsafe { WaitForSingleObject(handle.as_raw_handle().cast(), 0) == 258 }
}

/// The sleeper's arguments: one test of this program, by its whole
/// name, and the word that makes it sleep.
fn sleeper_arguments(word: &str) -> [&str; 4] {
    ["the_sleeper", "--exact", "--nocapture", word]
}

/// Where a copy of this program writes its number when it sleeps.
fn number_file(copy: &Path) -> PathBuf {
    copy.with_extension("pid")
}

/// Waits for a sleeper to say its number, half a minute at the most.
fn sleeper_number(copy: &Path) -> Option<u32> {
    let file = number_file(copy);
    let waited = Instant::now();
    while waited.elapsed() < Duration::from_secs(30) {
        if let Ok(text) = fs::read_to_string(&file)
            && let Ok(process) = text.trim().parse()
        {
            return Some(process);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// Starts a copy of this program as this program's own user, so that it
/// only sleeps. Returns its number.
fn start_sleeper(copy: &Path, word: &str) -> io::Result<u32> {
    let _ = fs::remove_file(number_file(copy));
    let child = Command::new(copy)
        .args(sleeper_arguments(word))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let process = child.id();
    // It is ended by its number, and nothing waits for it.
    drop(child);
    Ok(process)
}

/// Not a test of anything: what a copy of this program does when the
/// trial starts it. It writes its number beside itself, holds its own
/// file if it was told to, opens another file to read if it was told
/// which, and sleeps. Run with the other tests it returns at once.
#[test]
fn the_sleeper() {
    let arguments: Vec<String> = std::env::args().collect();
    let holds = arguments.iter().any(|argument| argument == HOLDS);
    let reads = arguments
        .iter()
        .find_map(|argument| argument.strip_prefix(READS));
    if !holds && reads.is_none() && !arguments.iter().any(|argument| argument == SLEEPS) {
        return;
    }
    let own = std::env::current_exe().unwrap();
    let _held = holds.then(|| open(&own, FILE_READ_DATA | SYNCHRONIZE, 0));
    let _read = reads.map(|other| {
        open(
            Path::new(other),
            FILE_READ_DATA | SYNCHRONIZE,
            SHARED_WITH_ALL,
        )
    });
    fs::write(number_file(&own), std::process::id().to_string()).unwrap();
    std::thread::sleep(SLEEP);
}

/// A folder of the trial's own at the top of the system's drive, which
/// the second user may read and write, removed when this goes.
struct Scratch(PathBuf);

impl Scratch {
    fn make(user: Option<&second::User>) -> Self {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        let path = PathBuf::from(format!(r"{drive}\warden-trial-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        if let Some(user) = user {
            let grant = format!("*{}:(OI)(CI)M", user.sid);
            second::icacls(&path, &["/grant", &grant]);
        }
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Read-only files do not go with the folder otherwise.
        let _ = Command::new("attrib")
            .args(["-R", "/S", "/D"])
            .arg(self.0.join("*"))
            .output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Does `what` with the second user's rights on, or as it is.
fn acting<T>(user: Option<&second::LoggedOn>, what: impl FnOnce() -> T) -> T {
    match user {
        Some(user) => user.act(what),
        None => what(),
    }
}

/// A user who may delete in a folder and not the file itself, and the
/// other way round, and neither: the opening of the layout's first
/// step.
fn who_could_delete(folder: &Path, user: &second::User, logged_on: &second::LoggedOn) {
    let admins = format!("{}:(OI)(CI)F", second::ADMINISTRATORS);
    let system = format!("{}:(OI)(CI)F", second::THE_SYSTEM);
    let admins_on_the_file = format!("{}:F", second::ADMINISTRATORS);
    // The rights by the names that `icacls` has for single ones: to
    // read and to pass through (GR, GE), to delete what is in a folder
    // (DC), to delete the thing itself (DE).
    for (number, what, on_the_folder, on_the_file) in [
        (
            1,
            "may delete in the folder, may read the file and not delete it",
            "(GR,GE,DC)",
            "(GR,GE)",
        ),
        (
            2,
            "may read the folder, may read and delete the file",
            "(GR,GE)",
            "(GR,GE,DE)",
        ),
        (3, "may read the folder and the file", "(GR,GE)", "(GR,GE)"),
        (
            4,
            "may delete in the folder, may not read the file",
            "(GR,GE,DC)",
            "",
        ),
    ] {
        let dir = folder.join(format!("could-delete-{number}"));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("file.bin");
        fs::write(&file, b"a file of the trial").unwrap();
        let for_the_folder = format!("*{}:{on_the_folder}", user.sid);
        let for_the_file = format!("*{}:{on_the_file}", user.sid);
        let dir_text = dir.to_str().unwrap();
        let file_text = file.to_str().unwrap();
        let mut on_file = vec![file_text, "/inheritance:r", "/grant", &admins_on_the_file];
        if !on_the_file.is_empty() {
            on_file.extend(["/grant", for_the_file.as_str()]);
        }
        let (file_set, file_said) = tool("icacls", &on_file);
        let (dir_set, dir_said) = tool(
            "icacls",
            &[
                dir_text,
                "/inheritance:r",
                "/grant",
                &admins,
                "/grant",
                &system,
                "/grant",
                &for_the_folder,
            ],
        );
        if !file_set || !dir_set {
            say(
                "second user",
                &format!("a user who {what}"),
                &format!("the rights could not be set: {file_said} {dir_said}"),
            );
            continue;
        }
        let opened = logged_on.act(|| open(&file, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
        say(
            "second user",
            &format!("a user who {what}: the opening for reading and deleting"),
            &outcome(&opened),
        );
        drop(opened);
        let to_delete = logged_on.act(|| open(&file, DELETE | SYNCHRONIZE, FILE_SHARE_READ));
        say(
            "second user",
            &format!("a user who {what}: an opening for deleting alone"),
            &outcome(&to_delete),
        );
        if let Ok(handle) = &to_delete {
            say(
                "second user",
                &format!("a user who {what}: the removal through that handle"),
                &outcome(&dispose(handle, true)),
            );
            let _ = dispose(handle, false);
        }
    }
}

/// A program that runs from the file: what the layout does to it, in
/// its order.
fn a_program_that_runs(who: &str, on: &str, folder: &Path, user: Option<&second::LoggedOn>) {
    let who = format!("{who}, {on}");
    let who = who.as_str();
    let copy = folder.join("sleeper.exe");
    if let Err(error) = fs::copy(std::env::current_exe().unwrap(), &copy) {
        say(
            who,
            "a copy of the program on this disk",
            &format!("refused, {}", number(&error)),
        );
        return;
    }
    let started = start_sleeper(&copy, SLEEPS);
    let Some(process) = started.as_ref().ok().and_then(|_| sleeper_number(&copy)) else {
        say(
            who,
            "a program started from the file",
            &format!("did not start: {started:?}"),
        );
        return;
    };
    say(
        who,
        "a program started from the file",
        &format!("runs as number {process}"),
    );
    // Every program that this starts, to be ended on every way out.
    let mut running = vec![process];
    let end_all = |running: &[u32]| {
        for process in running {
            let _ = end(*process);
        }
    };

    // The opening of the layout's first step, while the program runs.
    let held = acting(user, || open(&copy, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
    say(
        who,
        "while it runs: the opening for reading and deleting, shared for reading",
        &outcome(&held),
    );
    let Ok(held) = held else {
        end_all(&running);
        return;
    };
    match identity(&held) {
        Ok((volume, file)) => say(
            who,
            "the file's identity",
            &format!("volume {volume:x}, file {file:x}"),
        ),
        Err(error) => say(
            who,
            "the file's identity",
            &format!("not said, {}", number(&error)),
        ),
    }
    say(
        who,
        "the file's number the older way",
        &older_identity(&held).map_or_else(
            |error| format!("not said, {}", number(&error)),
            |(volume, file)| format!("volume {volume:x}, file {file:x}"),
        ),
    );
    say(
        who,
        "how many names the file has",
        &format!("{:?}", names(&held).map_err(|error| number(&error))),
    );

    for (what, tried) in [
        ("the usual way", dispose(&held, true)),
        (
            "the newer way with the flag for read-only alone",
            dispose_with(
                &held,
                FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
            ),
        ),
        (
            "the newer way with the flags for read-only and for a look at running programs",
            dispose_with(
                &held,
                FILE_DISPOSITION_FLAG_DELETE
                    | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE
                    | FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK,
            ),
        ),
        (
            "the newer way with all three flags",
            dispose_with(&held, ALL_THREE),
        ),
        (
            "the newer way",
            dispose_with(
                &held,
                FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
            ),
        ),
    ] {
        say(
            who,
            &format!("while it runs: the removal through the handle, {what}"),
            &outcome(&tried),
        );
        if tried.is_ok() {
            let _ = dispose(&held, false);
        }
    }

    match users_of(&held) {
        Ok(users) => {
            let own = std::process::id() as usize;
            say(
                who,
                "which programs use the file, asked of its handle",
                &format!(
                    "{} named; the one that runs from it: {}; this program, which only has it open: {}",
                    users.len(),
                    if users.contains(&(process as usize)) {
                        "named"
                    } else {
                        "not named"
                    },
                    if users.contains(&own) {
                        "named"
                    } else {
                        "not named"
                    },
                ),
            );
        }
        Err(error) => say(
            who,
            "which programs use the file, asked of its handle",
            &format!("not said, {}", number(&error)),
        ),
    }

    // A program that does not run from the file and only reads it.
    let reader = folder.join("reader.exe");
    if fs::copy(std::env::current_exe().unwrap(), &reader).is_ok() {
        let word = format!("{READS}{}", copy.display());
        let read_by = start_sleeper(&reader, &word)
            .ok()
            .and_then(|_| sleeper_number(&reader));
        match (read_by, users_of(&held)) {
            (Some(read_by), Ok(users)) => {
                let _ = end(read_by);
                say(
                    who,
                    "which programs use the file, with a second program that only reads it",
                    &format!(
                        "{} named; the one that runs from it: {}; the one that only reads it: {}",
                        users.len(),
                        if users.contains(&(process as usize)) {
                            "named"
                        } else {
                            "not named"
                        },
                        if users.contains(&(read_by as usize)) {
                            "named"
                        } else {
                            "not named"
                        },
                    ),
                );
            }
            (read_by, users) => {
                if let Some(read_by) = read_by {
                    let _ = end(read_by);
                }
                say(
                    who,
                    "which programs use the file, with a second program that only reads it",
                    &format!(
                        "not learned: the reader {}, the question {}",
                        if read_by.is_some() {
                            "runs"
                        } else {
                            "did not start"
                        },
                        outcome(&users)
                    ),
                );
            }
        }
    }

    // A start from the file while it is held like that.
    let second_copy = start_sleeper(&copy, SLEEPS);
    say(
        who,
        "a second start from the file while it is held, shared for reading",
        &outcome(&second_copy),
    );
    running.extend(second_copy.ok().and_then(|_| sleeper_number(&copy)));

    // Another name through the handle, while the program runs.
    let renamed = rename(&held, None, "sleeper-renamed.exe");
    say(
        who,
        "while it runs: another name through the handle",
        &outcome(&renamed),
    );
    if renamed.is_ok() {
        match identity(&held) {
            Ok((volume, file)) => say(
                who,
                "the file's identity under the other name",
                &format!("volume {volume:x}, file {file:x}"),
            ),
            Err(error) => say(
                who,
                "the file's identity under the other name",
                &format!("not said, {}", number(&error)),
            ),
        }
        say(
            who,
            "the file's number the older way, under the other name",
            &older_identity(&held).map_or_else(
                |error| format!("not said, {}", number(&error)),
                |(volume, file)| format!("volume {volume:x}, file {file:x}"),
            ),
        );
        // What starts the program by its path finds nothing then.
        let by_the_old_path = start_sleeper(&copy, SLEEPS);
        say(
            who,
            "a start by the file's old path, while it has the other name",
            &outcome(&by_the_old_path),
        );
        if by_the_old_path.is_ok() {
            running.extend(sleeper_number(&copy));
        }
        say(
            who,
            "its old name back through the handle",
            &outcome(&rename(&held, None, "sleeper.exe")),
        );
    }
    drop(held);

    // Held with nothing shared, and a start then.
    let alone = acting(user, || open(&copy, FILE_READ_DATA | SYNCHRONIZE, 0));
    say(
        who,
        "while it runs: an opening that shares nothing",
        &outcome(&alone),
    );
    if alone.is_ok() {
        let third = start_sleeper(&copy, SLEEPS);
        say(
            who,
            "a start from the file while it is held with nothing shared",
            &outcome(&third),
        );
        if third.is_ok()
            && let Some(third) = sleeper_number(&copy)
        {
            running.push(third);
        }
    }
    drop(alone);

    // The end of the program, and the removal after it.
    let held = acting(user, || open(&copy, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
    let Ok(held) = held else {
        say(
            who,
            "the opening once more before the program is ended",
            &outcome(&held),
        );
        end_all(&running);
        return;
    };
    // The others first, so that the last end is the one that is timed.
    end_all(&running[1..]);
    let ended = match end(process) {
        Ok(ended) => ended,
        Err(error) => {
            say(
                who,
                "ending the program",
                &format!("refused, {}", number(&error)),
            );
            return;
        }
    };
    let mut tries = 0_u32;
    let removed = loop {
        tries += 1;
        match dispose(&held, true) {
            Ok(()) => break Ok(ended.elapsed()),
            Err(error) if ended.elapsed() > Duration::from_secs(20) => break Err(error),
            Err(_) => std::thread::sleep(Duration::from_millis(1)),
        }
    };
    match removed {
        Ok(after) => say(
            who,
            "after its end: the removal through the handle",
            &format!(
                "goes at try {tries}, {:.1} ms after Windows said that the program had ended",
                after.as_secs_f64() * 1000.0
            ),
        ),
        Err(error) => say(
            who,
            "after its end: the removal through the handle",
            &format!("refused for 20 s, {}", number(&error)),
        ),
    }
    drop(held);
    say(
        who,
        "the file after the handle is closed",
        if copy.exists() { "still there" } else { "gone" },
    );
    let _ = fs::remove_file(number_file(&copy));
}

/// A program that has opened its own file and shares it with nobody.
fn a_program_that_holds_its_file(who: &str, folder: &Path, user: Option<&second::LoggedOn>) {
    let copy = folder.join("holder.exe");
    fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
    let started = start_sleeper(&copy, HOLDS);
    let Some(process) = started.as_ref().ok().and_then(|_| sleeper_number(&copy)) else {
        say(
            who,
            "a program that holds its own file",
            &format!("did not start: {started:?}"),
        );
        return;
    };
    let whole = acting(user, || open(&copy, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
    say(
        who,
        "a program holds its own file and shares nothing: the opening for reading and deleting",
        &outcome(&whole),
    );
    drop(whole);
    let to_delete = acting(user, || open(&copy, DELETE | SYNCHRONIZE, SHARED_WITH_ALL));
    say(
        who,
        "the same: an opening for deleting alone",
        &outcome(&to_delete),
    );
    drop(to_delete);
    let to_ask = acting(user, || {
        open(&copy, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARED_WITH_ALL)
    });
    say(
        who,
        "the same: an opening for the file's attributes alone",
        &outcome(&to_ask),
    );
    if let Ok(to_ask) = &to_ask {
        say(
            who,
            "the same: the file's identity through that opening",
            &identity(to_ask).map_or_else(
                |error| format!("not said, {}", number(&error)),
                |_| "said".to_owned(),
            ),
        );
        match users_of(to_ask) {
            Ok(users) => say(
                who,
                "the same: which programs use the file, through that opening",
                &format!(
                    "{} named; the one that holds it: {}",
                    users.len(),
                    if users.contains(&(process as usize)) {
                        "named"
                    } else {
                        "not named"
                    }
                ),
            ),
            Err(error) => say(
                who,
                "the same: which programs use the file, through that opening",
                &format!("not said, {}", number(&error)),
            ),
        }
    }
    drop(to_ask);
    let _ = end(process);
    let after = acting(user, || open(&copy, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
    say(
        who,
        "after that program's end: the opening for reading and deleting",
        &outcome(&after),
    );
    if let Ok(after) = &after {
        let waited = Instant::now();
        let mut removed = dispose(after, true);
        while removed.is_err() && waited.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(1));
            removed = dispose(after, true);
        }
        say(
            who,
            "after that program's end: the removal through the handle",
            &outcome(&removed),
        );
    }
    drop(after);
    let _ = fs::remove_file(number_file(&copy));
}

/// A read-only file, and the mark that Windows keeps with a file from
/// the internet, both through the file's own handle.
fn read_only_and_the_mark(who: &str, folder: &Path, user: Option<&second::LoggedOn>) {
    let file = folder.join("marked.bin");
    fs::write(&file, b"a file of the trial").unwrap();
    let mark = b"[ZoneTransfer]\r\nZoneId=3\r\n";
    let stream = PathBuf::from(format!("{}:Zone.Identifier", file.display()));
    let written = fs::write(&stream, mark);
    say(
        who,
        "a mark of the internet written by the file's name",
        &outcome(&written),
    );
    let mut how = fs::metadata(&file).unwrap().permissions();
    how.set_readonly(true);
    fs::set_permissions(&file, how).unwrap();

    let held = acting(user, || open(&file, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
    say(
        who,
        "a read-only file: the opening for reading and deleting",
        &outcome(&held),
    );
    let Ok(held) = held else { return };
    // The file is open for deleting, and the mark is another stream of
    // the same file: what the second opening shares decides. The first
    // run shared reading alone, and was refused.
    for (shared, share) in [
        ("shared for reading", FILE_SHARE_READ),
        (
            "shared for reading and deleting",
            FILE_SHARE_READ | FILE_SHARE_DELETE,
        ),
    ] {
        let what = format!("the mark of the internet opened from the file's own handle, {shared}");
        let from_the_handle = below(
            held.as_raw_handle().cast(),
            ":Zone.Identifier",
            FILE_READ_DATA | SYNCHRONIZE,
            share,
            false,
        );
        match from_the_handle {
            Ok(stream) => {
                let mut read = Vec::new();
                let got = File::from(stream).read_to_end(&mut read);
                say(
                    who,
                    &what,
                    &format!(
                        "goes; read {:?}; it is what was written: {}",
                        got.map_err(|error| number(&error)),
                        read == mark
                    ),
                );
            }
            Err(error) => say(who, &what, &format!("refused, {}", number(&error))),
        }
    }
    for (what, tried) in [
        ("the usual way", dispose(&held, true)),
        (
            "the newer way without the flag for read-only",
            dispose_with(&held, FILE_DISPOSITION_FLAG_DELETE),
        ),
        (
            "the newer way with the flag for read-only",
            dispose_with(
                &held,
                FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
            ),
        ),
    ] {
        say(
            who,
            &format!("a read-only file: the removal through the handle, {what}"),
            &outcome(&tried),
        );
    }
    drop(held);
    say(
        who,
        "the read-only file after the handle is closed",
        if file.exists() { "still there" } else { "gone" },
    );
    if file.exists() {
        // A file system that does not know the newer way: the mark is
        // taken off through the handle, which the opening has to ask
        // for, and the file is removed the usual way.
        let held = acting(user, || {
            open(
                &file,
                AS_THE_LAYOUT_OPENS | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ,
            )
        });
        say(
            who,
            "the read-only file opened for changing its attributes too",
            &outcome(&held),
        );
        if let Ok(held) = held {
            say(
                who,
                "its read-only mark taken off through the handle",
                &outcome(&not_read_only(&held)),
            );
            say(
                who,
                "the removal through the handle after that, the usual way",
                &outcome(&dispose(&held, true)),
            );
            drop(held);
            say(
                who,
                "the file after that handle is closed",
                if file.exists() { "still there" } else { "gone" },
            );
        }
    }

    // The way back: a mark made on a new file through its handle.
    let new = folder.join("coming-back.bin");
    fs::write(&new, b"a file of the trial").unwrap();
    let held = acting(user, || {
        open(
            &new,
            FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ,
        )
    });
    if let Ok(held) = &held {
        let made = below(
            held.as_raw_handle().cast(),
            ":Zone.Identifier",
            FILE_WRITE_DATA | SYNCHRONIZE,
            0,
            true,
        );
        match made {
            Ok(stream) => {
                let wrote = File::from(stream).write_all(mark);
                let read = fs::read(format!("{}:Zone.Identifier", new.display()));
                say(
                    who,
                    "a mark of the internet made from a new file's own handle",
                    &format!(
                        "goes; written: {}; read back by the name: {}",
                        outcome(&wrote),
                        read.is_ok_and(|read| read == mark)
                    ),
                );
            }
            Err(error) => say(
                who,
                "a mark of the internet made from a new file's own handle",
                &format!("refused, {}", number(&error)),
            ),
        }
    } else {
        say(who, "a new file opened to be written", &outcome(&held));
    }
}

/// A second name for a file, and how the two are told.
fn a_second_name(who: &str, folder: &Path) {
    let file = folder.join("two-names.bin");
    fs::write(&file, b"a file of the trial").unwrap();
    let other = folder.join("two-names-other.bin");
    let (new, old) = (wide(&other), wide(&file));
    // SAFETY: both names end in a zero and live through the call.
    let linked = unsafe { CreateHardLinkW(new.as_ptr(), old.as_ptr(), ptr::null()) };
    let linked = if linked == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    say(who, "a second name for a file", &outcome(&linked));
    if linked.is_err() {
        return;
    }
    let Ok(held) = open(&file, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ) else {
        return;
    };
    say(
        who,
        "how many names the file has then",
        &format!("{:?}", names(&held).map_err(|error| number(&error))),
    );
    say(
        who,
        "one name removed through the handle",
        &outcome(&dispose(&held, true)),
    );
    drop(held);
    say(
        who,
        "after that",
        &format!(
            "the name that was opened is {}, the other name is {}",
            if file.exists() { "still there" } else { "gone" },
            if other.exists() {
                "still there"
            } else {
                "gone"
            }
        ),
    );
}

/// A file made and named from an open folder, on the way that the
/// service opens to a place, and a folder above that somebody tries to
/// rename meanwhile.
fn from_an_open_folder(who: &str, folder: &Path) {
    let above = folder.join("way");
    let last = above.join("down").join("to-here");
    fs::create_dir_all(&last).unwrap();
    let system = of_this_computer();
    // In the form in which every name is taken as it is written, which
    // is the one that the service starts at.
    let exact = PathBuf::from(format!(r"\\?\{}", last.display()));
    let place = match system.start(&exact) {
        Ok(Started::Folder(open)) => system.place_of(&open),
        other => {
            say(
                who,
                "the folder that a file is to come back to, opened by its path",
                &format!("not a folder: {other:?}"),
            );
            return;
        }
    };
    let place = match place {
        Ok(place) => place,
        Err(error) => {
            say(
                who,
                "where that folder is",
                &format!("not said, {}", number(&error)),
            );
            return;
        }
    };
    say(
        who,
        "where that folder is, as the service asks",
        &format!("volume {} and {} names", place.volume, place.names.len()),
    );
    let way = match system.open_the_way(&place) {
        Ok(way) => way,
        Err(error) => {
            say(
                who,
                "every folder on the way opened from the top of the volume, one from the other",
                &format!("refused: {error:?}"),
            );
            return;
        }
    };
    say(
        who,
        "every folder on the way opened from the top of the volume, one from the other",
        &format!("goes, {} folders", way.len()),
    );
    let Some(end_of_the_way) = way.last() else {
        return;
    };

    // As the service holds the way today: open to be told about, and no more.
    let made = below(
        end_of_the_way.as_raw_handle().cast(),
        "made-from-the-way.tmp",
        FILE_WRITE_DATA | DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        0,
        true,
    );
    say(
        who,
        "a file made by its name from the folder at the end of that way, which is open only to be told about",
        &outcome(&made),
    );
    drop(made);

    // And from a handle that was opened for adding a file.
    let to_add = open_folder(
        &last,
        FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
    );
    say(
        who,
        "the same folder opened for adding a file",
        &outcome(&to_add),
    );
    if let Ok(to_add) = &to_add {
        let made = below(
            to_add.as_raw_handle().cast(),
            "made-from-the-folder.tmp",
            FILE_WRITE_DATA | DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            0,
            true,
        );
        say(
            who,
            "a file made by its name from that handle",
            &outcome(&made),
        );
        if let Ok(made) = made {
            let named = rename(&made, Some(to_add.as_raw_handle().cast()), "final-name.bin");
            say(
                who,
                "its final name given through its handle, in the open folder",
                &outcome(&named),
            );
            drop(made);
            say(
                who,
                "the file under its final name",
                if last.join("final-name.bin").exists() {
                    "there"
                } else {
                    "not there"
                },
            );
            // A second one, and the final name is taken.
            let again = below(
                to_add.as_raw_handle().cast(),
                "made-again.tmp",
                FILE_WRITE_DATA | DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                0,
                true,
            );
            if let Ok(again) = again {
                say(
                    who,
                    "a final name that something has already, without replacing",
                    &outcome(&rename(
                        &again,
                        Some(to_add.as_raw_handle().cast()),
                        "final-name.bin",
                    )),
                );
                let _ = dispose(&again, true);
            }
        }
    }
    // Only the way is held from here on: the first run still held this
    // folder itself, and learned nothing from the last line below.
    drop(to_add);

    // A folder above, while the way is held open.
    let renamed = fs::rename(&above, folder.join("way-renamed"));
    say(
        who,
        "a folder above renamed while every folder on the way is held open",
        &outcome(&renamed),
    );
    if renamed.is_ok() {
        let _ = fs::rename(folder.join("way-renamed"), &above);
    }
    drop(way);
    let renamed = fs::rename(&above, folder.join("way-renamed"));
    say(
        who,
        "the same once nothing on the way is held",
        &outcome(&renamed),
    );
}

/// A file made by its name from a folder that this program holds open,
/// with the second user's rights on the thread: where the user may
/// add a file, and where not. It is the way back of a file, on which
/// every opening by a name is made with the rights of whoever asked.
fn made_with_the_users_rights(folder: &Path, user: &second::User, logged_on: &second::LoggedOn) {
    let admins = format!("{}:(OI)(CI)F", second::ADMINISTRATORS);
    let system = format!("{}:(OI)(CI)F", second::THE_SYSTEM);
    for (what, name, rights) in [
        ("may add files", "user-may-add", "(OI)(CI)M"),
        ("may only read", "user-may-read", "(OI)(CI)(GR,GE)"),
    ] {
        let dir = folder.join(name);
        let _ = fs::create_dir_all(&dir);
        let for_the_user = format!("*{}:{rights}", user.sid);
        let (set, said) = tool(
            "icacls",
            &[
                dir.to_str().unwrap(),
                "/inheritance:r",
                "/grant",
                &admins,
                "/grant",
                &system,
                "/grant",
                &for_the_user,
            ],
        );
        let what = format!(
            "a file made by its name from a folder that this program holds open, where the user {what}"
        );
        if !set {
            say(
                "second user's rights on the thread",
                &what,
                &format!("the rights could not be set: {said}"),
            );
            continue;
        }
        let Ok(held) = open_folder(&dir, FILE_READ_ATTRIBUTES | SYNCHRONIZE) else {
            continue;
        };
        let made = logged_on.act(|| {
            below(
                held.as_raw_handle().cast(),
                "made-as-the-user.tmp",
                FILE_WRITE_DATA | DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                0,
                true,
            )
        });
        say("second user's rights on the thread", &what, &outcome(&made));
    }
}

/// A scan through the service's own code, in memory, of a small tree on
/// this disk: the one thing here that is the service's and not
/// Windows'. The first run of the trial found that the service does
/// not learn what a folder is on the file systems that sticks have, so
/// the scan that a caller would get there is asked for.
fn a_scan_through_the_service(who: &str, folder: &Path) {
    let root = folder.join("scanned");
    common::tree(&root, 5, 2);
    the_scans(who, &root);
}

/// What Windows calls the file system of the volume whose top is
/// `top`, and what it says of it that the service goes by.
fn the_file_system(top: &Path) -> String {
    let top = wide(top);
    let mut name = [0u16; 64];
    let mut flags = 0u32;
    // SAFETY: `top` ends with a zero, the buffer for the name is
    // writable for the length that is given, and the other answers are
    // not asked for.
    let asked = unsafe {
        GetVolumeInformationW(
            top.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if asked == 0 {
        return format!("not said, {}", number(&io::Error::last_os_error()));
    }
    let length = name
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(name.len());
    let yes_or_no = |bit: u32| if flags & bit != 0 { "yes" } else { "no" };
    // The bits as Windows' own list of them has them: reparse points,
    // open by file id, object ids, a second name for a file, streams
    // beside a file's content, the newer way to remove and rename,
    // and a volume that is only read. An
    // earlier round of the trial printed another bit under the words
    // for the second, the one for a journal of changes, and said "no"
    // of the two file systems of a disc, which say "yes".
    format!(
        "{}; things that stand for another place: {}; files found by a number: {}; a mark \
         kept for a folder: {}; second names: {}; streams beside the content: {}; the newer \
         way to remove and rename: {}; only to be read: {}",
        String::from_utf16_lossy(&name[..length]),
        yes_or_no(0x0000_0080),
        yes_or_no(0x0100_0000),
        yes_or_no(0x0001_0000),
        yes_or_no(0x0040_0000),
        yes_or_no(0x0004_0000),
        yes_or_no(0x0000_0400),
        yes_or_no(0x0008_0000)
    )
}

/// The question that the service asks first of what it has opened:
/// what it is, and which mark it carries if it stands for another
/// place. Whether the file system answers it.
fn the_first_question(opened: io::Result<OwnedHandle>) -> String {
    let opened = match opened {
        Ok(opened) => opened,
        Err(error) => return format!("not opened, {}", number(&error)),
    };
    let mut about = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the handle is open, and `about` is writable for the
    // length that is given with it.
    let asked = unsafe {
        GetFileInformationByHandleEx(
            opened.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut about).cast::<c_void>(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if asked == 0 {
        format!("not answered, {}", number(&io::Error::last_os_error()))
    } else {
        format!(
            "answered: attributes {:#x}, mark {:#x}",
            about.FileAttributes, about.ReparseTag
        )
    }
}

/// What the list of folders that scans leave out says of a folder on
/// this medium, asked by an administrator of a service that keeps its
/// state. A folder that is taken is taken back.
fn the_list_of_what_scans_leave_out(who: &str, folder: &Path) {
    let state = tempfile::tempdir().unwrap();
    let (server, _log) = common::server_keeping(
        common::scanner(),
        warden_service::Config::installed(),
        state.path(),
    );
    let (mut admin, service) =
        common::caller_from(&server, common::administrator("S-1-5-21-7-7-7-500"));
    match admin.exclude(common::text(folder)) {
        Ok(answer) => {
            let taken = answer.folders.first();
            say(
                who,
                "a folder named to the list of what scans leave out",
                &format!(
                    "taken; what the service says of it: {:?}",
                    taken.map(|entry| &entry.notes)
                ),
            );
            if let Some(entry) = taken {
                let _ = admin.include(entry.id);
            }
        }
        Err(error) => say(
            who,
            "a folder named to the list of what scans leave out",
            &format!("refused: {error}"),
        ),
    }
    // What the test on the branch of the phase does after that: it asks
    // for the list, and for a scan of the folder above, of a service
    // that scans as its caller.
    let listed = admin.exclusions().map(|answer| answer.folders.len());
    let scanned = folder.parent().map(|above| {
        admin
            .scan(vec![common::text(above)], &mut |_| {})
            .map(|result| {
                serde_json::from_value::<warden_engine::ScanReport>(result.report)
                    .map(|report| report.stats.files_scanned)
                    .ok()
            })
    });
    say(
        who,
        "the list asked for after that, and a scan of the folder above by that service",
        &format!("{listed:?} folders in the list; files scanned: {scanned:?}"),
    );
    drop(admin);
    let _ = service.join();
}

/// The scans of a tree that is there, with 5 clean files and 2 that
/// the signatures name.
fn the_scans(who: &str, root: &Path) {
    let folder = root;
    say(
        who,
        "the service's first question, what it is, asked of an open file",
        &the_first_question(open(
            &root.join("found").join("00000.bin"),
            FILE_READ_ATTRIBUTES,
            SHARED_WITH_ALL,
        )),
    );
    say(
        who,
        "the service's first question, what it is, asked of an open folder",
        &the_first_question(open_folder(root, FILE_READ_ATTRIBUTES)),
    );
    // The walk by paths, which `warden scan` makes, as the control.
    say(
        who,
        "the walk by paths, of the same folder",
        &match common::scanner().scan(
            std::slice::from_ref(&root.to_path_buf()),
            &mut warden_engine::NoObserver,
            &warden_engine::CancelToken::new(),
        ) {
            Ok(report) => format!(
                "{} files scanned, {} detected, {} files and {} folders skipped",
                report.stats.files_scanned,
                report.stats.detections,
                report.stats.files_skipped,
                report.stats.folders_skipped
            ),
            Err(error) => format!("failed: {error}"),
        },
    );
    let server = common::server(common::scanner(), warden_service::Config::default());
    let (mut client, service) = common::caller(&server);
    let what =
        "a scan through the service of a folder with 5 clean files and 2 that the signatures name";
    match client.scan(vec![common::text(root)], &mut |_| {}) {
        Ok(result) => match serde_json::from_value::<warden_engine::ScanReport>(result.report) {
            Ok(report) => say(
                who,
                what,
                &format!(
                    "{} files scanned, {} detected, {} files and {} folders skipped{}",
                    report.stats.files_scanned,
                    report.stats.detections,
                    report.stats.files_skipped,
                    report.stats.folders_skipped,
                    report
                        .skipped
                        .first()
                        .map_or_else(String::new, |first| format!(" (the first: {first:?})"))
                ),
            ),
            Err(error) => say(
                who,
                what,
                &format!("a report that could not be read: {error}"),
            ),
        },
        Err(error) => say(who, what, &format!("refused: {error}")),
    }
    the_list_of_what_scans_leave_out(who, &root.join("found"));
    // One file as the start, and no folder.
    let one = root.join("found").join("00000.bin");
    say(
        who,
        "a scan through the service of one file that the signatures name",
        &match client.scan(vec![common::text(&one)], &mut |_| {}) {
            Ok(result) => {
                match serde_json::from_value::<warden_engine::ScanReport>(result.report) {
                    Ok(report) => format!(
                        "{} scanned, {} detected",
                        report.stats.files_scanned, report.stats.detections
                    ),
                    Err(error) => format!("a report that could not be read: {error}"),
                }
            }
            Err(error) => format!("refused: {error}"),
        },
    );
    let letter: String = folder.to_string_lossy().chars().take(2).collect();
    // The top of the disk as the start, where the disk is one that the
    // trial made: the disk of Windows is not scanned from its top.
    let of_windows = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
    if !letter.eq_ignore_ascii_case(&of_windows) {
        say(
            who,
            "a scan through the service that starts at the top of the disk",
            &match client.scan(vec![format!(r"{letter}\")], &mut |_| {}) {
                Ok(result) => {
                    match serde_json::from_value::<warden_engine::ScanReport>(result.report) {
                        Ok(report) => format!(
                            "{} files scanned, {} detected, {} files and {} folders skipped{}",
                            report.stats.files_scanned,
                            report.stats.detections,
                            report.stats.files_skipped,
                            report.stats.folders_skipped,
                            report
                                .skipped
                                .first()
                                .map_or_else(String::new, |first| format!(
                                    " (the first: {first:?})"
                                ))
                        ),
                        Err(error) => format!("a report that could not be read: {error}"),
                    }
                }
                Err(error) => format!("refused: {error}"),
            },
        );
    }
    // A link that leads to the disk as a whole, which is neither a
    // folder nor a file. Links are made where the file system has
    // them: in the folder for temporary files.
    let link = std::env::temp_dir().join(format!(
        "warden-trial-{}-to-{}",
        std::process::id(),
        letter.trim_end_matches(':')
    ));
    let _ = fs::remove_file(&link);
    match std::os::windows::fs::symlink_file(format!(r"\\.\{letter}"), &link) {
        Ok(()) => {
            say(
                who,
                "a scan through the service that starts at a link to the disk as a whole",
                &match client.scan(vec![common::text(&link)], &mut |_| {}) {
                    Ok(result) => {
                        match serde_json::from_value::<warden_engine::ScanReport>(result.report) {
                            Ok(report) => format!(
                                "A REPORT: {} scanned, {} detected, {} files skipped",
                                report.stats.files_scanned,
                                report.stats.detections,
                                report.stats.files_skipped
                            ),
                            Err(error) => format!("a report that could not be read: {error}"),
                        }
                    }
                    Err(error) => format!("refused: {error}"),
                },
            );
            let _ = fs::remove_file(&link);
        }
        Err(error) => say(
            who,
            "a link to the disk as a whole",
            &format!("could not be made: {error}"),
        ),
    }
    drop(client);
    let _ = service.join();
}

/// Runs a tool of Windows and returns whether it said that it
/// succeeded, with what it printed.
fn tool(program: &str, arguments: &[&str]) -> (bool, String) {
    match Command::new(program).args(arguments).output() {
        Ok(output) => (
            output.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ),
        Err(error) => (false, error.to_string()),
    }
}

/// A task and a service of an administrator, asked to go by the code of
/// phase 5 with the second user's rights on the thread. And the
/// control of that: a task that the second user made, and so may
/// delete, asked to go the same way. If that one stayed too, the
/// refusals would only say that nothing goes that way.
fn an_administrators_task_and_service(
    user: &second::User,
    logged_on: &second::LoggedOn,
    folder: &Path,
) {
    use warden_autostart::Entry;

    const TASK: &str = "WardenTrialTask";
    const SERVICE: &str = "WardenTrialService";
    const THEIRS: &str = "WardenTrialUsersTask";
    // Neither starts anything: the task's time is one that does not
    // come while the trial runs, and its command ends at once; the
    // service is started on demand, and nobody demands it.
    let harmless = r"C:\Windows\System32\cmd.exe /c exit";
    let (made, said) = tool(
        "schtasks",
        &[
            "/create", "/tn", TASK, "/tr", harmless, "/sc", "once", "/st", "23:59", "/ru",
            "SYSTEM", "/f",
        ],
    );
    say(
        "administrator",
        "a task that only administrators may delete, made with Windows' own tool",
        if made { "made" } else { &said },
    );
    let (made, said) = tool(
        "sc",
        &["create", SERVICE, "binPath=", harmless, "start=", "demand"],
    );
    say(
        "administrator",
        "a service, made with Windows' own tool",
        if made { "made" } else { &said },
    );

    let system = warden_autostart::this_system();
    let survey = system.survey();
    say(
        "administrator",
        "what starts programs, as the code of phase 5 sees it",
        &format!(
            "{} entries, {} things that could not be looked at",
            survey.seen.len(),
            survey.problems.len()
        ),
    );
    let seen_by_the_user = logged_on.act(|| system.survey());
    say(
        "second user's rights on the thread",
        "what starts programs, as the same code sees it then",
        &format!(
            "{} entries, {} things that could not be looked at{}",
            seen_by_the_user.seen.len(),
            seen_by_the_user.problems.len(),
            seen_by_the_user
                .problems
                .first()
                .map_or_else(String::new, |first| format!(" (the first: {first})"))
        ),
    );
    for (what, entry) in [
        (
            "the task",
            survey.seen.iter().find_map(|seen| match &seen.entry {
                Entry::Task(task) if task.path.ends_with(TASK) => Some(seen.entry.clone()),
                _ => None,
            }),
        ),
        (
            "the service",
            survey.seen.iter().find_map(|seen| match &seen.entry {
                Entry::Service(service) if service.name == SERVICE => Some(seen.entry.clone()),
                _ => None,
            }),
        ),
    ] {
        let Some(entry) = entry else {
            say(
                "administrator",
                &format!("{what} among what starts programs"),
                "not seen",
            );
            continue;
        };
        let removed = logged_on.act(|| system.remove(&entry));
        say(
            "second user's rights on the thread",
            &format!("{what} of an administrator, asked to go by the code of phase 5"),
            &match &removed {
                Ok(()) => "GOES: the user's rights on the thread did not hold it".to_owned(),
                Err(failure) => format!(
                    "refused (for want of rights: {}): {}",
                    failure.needs_rights, failure.reason
                ),
            },
        );
        let still = system.current(&entry);
        say(
            "administrator",
            &format!("{what} after that"),
            &match still {
                Ok(Some(_)) => "still there".to_owned(),
                Ok(None) => "GONE".to_owned(),
                Err(failure) => format!("not said: {}", failure.reason),
            },
        );
    }
    let _ = tool("schtasks", &["/delete", "/tn", TASK, "/f"]);
    let _ = tool("sc", &["delete", SERVICE]);

    // The control. The task is made by a program that the second user
    // runs, with Windows' own tool, so that it is the user's own as
    // Windows has it and not as this trial thinks it should be.
    let schtasks = Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
        .join("System32")
        .join("schtasks.exe");
    let made = user.run(
        &schtasks,
        &[
            "/create", "/tn", THEIRS, "/tr", harmless, "/sc", "once", "/st", "23:59", "/f",
        ],
        folder,
    );
    say(
        "second user",
        "a task of the user's own, made with Windows' own tool by a program that the user runs",
        &match &made {
            Ok(ran) if ran.code == 0 => "made".to_owned(),
            Ok(ran) => format!(
                "not made: the tool ended with {}: {} {}",
                ran.code,
                ran.stdout.trim(),
                ran.stderr.trim()
            ),
            Err(error) => format!("the tool did not run: {error}"),
        },
    );
    let theirs = system
        .survey()
        .seen
        .into_iter()
        .find_map(|seen| match &seen.entry {
            Entry::Task(task) if task.path.ends_with(THEIRS) => Some(seen.entry),
            _ => None,
        });
    match theirs {
        None => say(
            "administrator",
            "the user's task among what starts programs",
            "not seen",
        ),
        Some(entry) => {
            let removed = logged_on.act(|| system.remove(&entry));
            say(
                "second user's rights on the thread",
                "the user's own task, asked to go by the code of phase 5",
                &match &removed {
                    Ok(()) => "goes".to_owned(),
                    Err(failure) => format!(
                        "REFUSED (for want of rights: {}): {}",
                        failure.needs_rights, failure.reason
                    ),
                },
            );
            say(
                "administrator",
                "the user's task after that",
                &match system.current(&entry) {
                    Ok(Some(_)) => "STILL THERE".to_owned(),
                    Ok(None) => "gone".to_owned(),
                    Err(failure) => format!("not said: {}", failure.reason),
                },
            );
        }
    }
    let _ = tool("schtasks", &["/delete", "/tn", THEIRS, "/f"]);
}

/// A file put back by the quarantine as it is, where the folder that it
/// came from has become a link since: what the layout's first table
/// says of the way back, shown once on a folder of the trial's own.
fn a_folder_that_became_a_link(folder: &Path) {
    use warden_quarantine::{Quarantine, Reason, RestoreOptions};

    let startup = folder.join("was-a-folder");
    let elsewhere = folder.join("elsewhere");
    fs::create_dir_all(&startup).unwrap();
    fs::create_dir_all(&elsewhere).unwrap();
    let file = startup.join("entry.lnk");
    fs::write(&file, b"a file of the trial").unwrap();
    let (quarantine, _) = Quarantine::open(folder.join("quarantine")).unwrap();
    let entry = match quarantine.add(&file, Reason::note("the trial")) {
        Ok(entry) => entry,
        Err(error) => {
            say(
                "administrator",
                "a file taken by the quarantine of phase 4",
                &format!("refused: {error}"),
            );
            return;
        }
    };
    fs::remove_dir(&startup).unwrap();
    let (linked, said) = tool(
        "cmd",
        &[
            "/c",
            "mklink",
            "/J",
            startup.to_str().unwrap(),
            elsewhere.to_str().unwrap(),
        ],
    );
    if !linked {
        say("administrator", "a link put where the folder was", &said);
        return;
    }
    let restored = quarantine.restore(&entry.info.id, &RestoreOptions::default());
    say(
        "administrator",
        "the quarantine of phase 4 puts a file back where its folder has become a link",
        &match restored {
            Ok(_) if elsewhere.join("entry.lnk").exists() => {
                "goes, and the file lies where the link leads".to_owned()
            }
            Ok(_) => "goes, and the file does not lie where the link leads".to_owned(),
            Err(error) => format!("refused: {error}"),
        },
    );
    let _ = fs::remove_dir(&startup);
}

/// A small disk in a file with another file system, for as long as this
/// value lives.
struct Disk {
    file: PathBuf,
    letter: char,
}

impl Disk {
    fn make(folder: &Path, system: &str) -> Result<Self, String> {
        let file = folder.join(format!("disk-{system}.vhd"));
        let letter = second::free_letter();
        let script = folder.join(format!("make-{system}.txt"));
        // The file grows as it is written to. ReFS wants a bigger disk
        // than the other two before it lets itself be made.
        let megabytes = if system == "refs" { 6000 } else { 300 };
        fs::write(
            &script,
            format!(
                "create vdisk file=\"{}\" maximum={megabytes} type=expandable\r\nattach vdisk\r\nconvert mbr\r\ncreate partition primary\r\nformat fs={system} quick label=WTRIAL\r\nassign letter={letter}\r\n",
                file.display()
            ),
        )
        .unwrap();
        // From here on the disk is taken away when this value goes,
        // however far the making came.
        let disk = Self { file, letter };
        let (made, said) = tool("diskpart", &["/s", script.to_str().unwrap()]);
        if !made || !disk.root().exists() {
            return Err(said
                .lines()
                .rev()
                .find(|line| !line.trim().is_empty())
                .unwrap_or("diskpart said nothing")
                .trim()
                .to_owned());
        }
        Ok(disk)
    }

    fn root(&self) -> PathBuf {
        PathBuf::from(format!(r"{}:\", self.letter))
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        let script = self.file.with_extension("txt");
        let _ = fs::write(
            &script,
            format!(
                "select vdisk file=\"{}\"\r\ndetach vdisk\r\n",
                self.file.display()
            ),
        );
        let (went, said) = tool("diskpart", &["/s", script.to_str().unwrap()]);
        let removed = fs::remove_file(&self.file);
        say(
            "administrator",
            "a disk of the trial taken away",
            &format!(
                "the tool says that it went: {went}; its last line: {:?}; the top of the disk after that: {}; the file of the disk removed: {}",
                said.lines()
                    .rev()
                    .find(|line| !line.trim().is_empty())
                    .unwrap_or("")
                    .trim(),
                if self.root().exists() {
                    "still there"
                } else {
                    "gone"
                },
                outcome(&removed)
            ),
        );
    }
}

/// Which programs run from a file, told without a name. The review
/// of the trial asked for it: a program's own account of where its
/// file is can be made to lead nowhere, by a new name for the folder
/// above, and Windows has a question that takes a handle to the file.
fn told_without_a_name(who: &str, folder: &Path, user: Option<&second::LoggedOn>) {
    let below = folder.join("told");
    let _ = fs::remove_dir_all(&below);
    let _ = fs::remove_dir_all(folder.join("told-moved"));
    fs::create_dir_all(&below).unwrap();
    let copy = below.join("told.exe");
    let twin = below.join("told-twin.exe");
    let own = std::env::current_exe().unwrap();
    if fs::copy(&own, &copy).is_err() || fs::copy(&own, &twin).is_err() {
        say(who, "copies of the program for this", "not made");
        return;
    }
    let started = start_sleeper(&copy, SLEEPS);
    let Some(process) = started.as_ref().ok().and_then(|_| sleeper_number(&copy)) else {
        say(
            who,
            "a program started for this",
            &format!("did not start: {started:?}"),
        );
        return;
    };

    // The opening of the layout's first step, and what it can be
    // asked as it is.
    let held = acting(user, || open(&copy, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
    let Ok(held) = held else {
        say(
            who,
            "the first opening, while the program runs",
            &outcome(&held),
        );
        let _ = end(process);
        return;
    };
    say(
        who,
        "whether the program runs from the file, asked with the first opening as it is",
        &acting(user, || {
            runs_from(process, PROCESS_QUERY_INFORMATION, &held)
        }),
    );
    // A second opening from the first, by no name, for the right that
    // the question wants.
    let narrow = acting(user, || {
        again(&held, FILE_EXECUTE | SYNCHRONIZE, FILE_SHARE_READ)
    });
    say(
        who,
        "a second opening from the first, for the right to run the file, shared for reading",
        &outcome(&narrow),
    );
    drop(narrow);
    let to_run = acting(user, || {
        again(
            &held,
            FILE_EXECUTE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
        )
    });
    say(
        who,
        "the same, shared for reading and deleting",
        &outcome(&to_run),
    );
    if let Ok(to_run) = &to_run {
        say(
            who,
            "the second opening is of the same file, by the older number",
            &format!(
                "{}",
                older_identity(to_run).ok() == older_identity(&held).ok()
            ),
        );
        say(
            who,
            "whether the program runs from the file, asked with the second opening",
            &acting(user, || {
                runs_from(process, PROCESS_QUERY_INFORMATION, to_run)
            }),
        );
        say(
            who,
            "the same, with the program opened for the lesser right to ask",
            &acting(user, || {
                runs_from(process, PROCESS_QUERY_LIMITED_INFORMATION, to_run)
            }),
        );
        say(
            who,
            "whether this program, which runs from another file, runs from it",
            &acting(user, || {
                runs_from(std::process::id(), PROCESS_QUERY_INFORMATION, to_run)
            }),
        );
    }
    // Another file with the same content.
    let of_the_twin = acting(user, || {
        open(
            &twin,
            FILE_EXECUTE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARED_WITH_ALL,
        )
    });
    match &of_the_twin {
        Ok(of_the_twin) => say(
            who,
            "whether the program runs from another file with the same content",
            &acting(user, || {
                runs_from(process, PROCESS_QUERY_INFORMATION, of_the_twin)
            }),
        ),
        Err(error) => say(
            who,
            "another file with the same content, opened for the right to run it",
            &format!("refused, {}", number(error)),
        ),
    }
    drop(of_the_twin);
    drop(to_run);
    drop(held);

    // The folder above gets a new name while the program runs. What
    // the program's own path says then, and what the question says.
    say(
        who,
        "the path that Windows gives for the program's file",
        &image_name(process, false),
    );
    let moved = folder.join("told-moved");
    let renamed = fs::rename(&below, &moved);
    say(
        who,
        "the folder above the file given a new name while the program runs",
        &outcome(&renamed),
    );
    if renamed.is_ok() {
        say(
            who,
            "the path that Windows gives for the program's file after that",
            &image_name(process, false),
        );
        say(
            who,
            "the same, in the form of the layer below",
            &image_name(process, true),
        );
        say(
            who,
            "whether that path leads to a file",
            &format!("{}", Path::new(&image_name(process, false)).exists()),
        );
        let held = acting(user, || {
            open(
                &moved.join("told.exe"),
                AS_THE_LAYOUT_OPENS,
                FILE_SHARE_READ,
            )
        });
        match &held {
            Ok(held) => {
                let to_run = acting(user, || {
                    again(
                        held,
                        FILE_EXECUTE | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_DELETE,
                    )
                });
                match &to_run {
                    Ok(to_run) => say(
                        who,
                        "whether the program runs from the file where it is now, asked with a handle",
                        &acting(user, || {
                            runs_from(process, PROCESS_QUERY_INFORMATION, to_run)
                        }),
                    ),
                    Err(error) => say(
                        who,
                        "the second opening of the file where it is now",
                        &format!("refused, {}", number(error)),
                    ),
                }
            }
            Err(error) => say(
                who,
                "the file where it is now, opened as the layout opens",
                &format!("refused, {}", number(error)),
            ),
        }
    }
    let _ = end(process);
    let _ = fs::remove_dir_all(&below);
    let _ = fs::remove_dir_all(&moved);
}

/// A file with two names, and a program that runs from each. The
/// review found that one name can go while both run, so a removal
/// that is refused is not what tells that a program runs from a file.
fn two_names_and_a_program_from_each(who: &str, folder: &Path) {
    let first = folder.join("twice-a.exe");
    let second = folder.join("twice-b.exe");
    let _ = fs::remove_file(&first);
    let _ = fs::remove_file(&second);
    if fs::copy(std::env::current_exe().unwrap(), &first).is_err() {
        say(who, "a copy of the program for two names", "not made");
        return;
    }
    let (new, old) = (wide(&second), wide(&first));
    // SAFETY: both names end in a zero and live through the call.
    if unsafe { CreateHardLinkW(new.as_ptr(), old.as_ptr(), ptr::null()) } == 0 {
        say(
            who,
            "a second name for the program's file",
            &format!("refused, {}", number(&io::Error::last_os_error())),
        );
        let _ = fs::remove_file(&first);
        return;
    }
    let mut running = Vec::new();
    for copy in [&first, &second] {
        let started = start_sleeper(copy, SLEEPS);
        match started.as_ref().ok().and_then(|_| sleeper_number(copy)) {
            Some(process) => running.push(process),
            None => say(
                who,
                "a program started from one of two names",
                &format!("did not start: {started:?}"),
            ),
        }
    }
    if let [from_the_first, from_the_second] = running.as_slice() {
        let (from_the_first, from_the_second) = (*from_the_first, *from_the_second);
        let held = open(&first, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ);
        say(
            who,
            "a file with two names and a program running from each: the opening of the first name for reading and deleting",
            &outcome(&held),
        );
        if let Ok(held) = held {
            say(
                who,
                "which programs use that file, asked of its handle",
                &users_of(&held).map_or_else(
                    |error| format!("not said, {}", number(&error)),
                    |users| {
                        format!(
                            "{} named; the one from the first name: {}; the one from the second: {}",
                            users.len(),
                            users.contains(&(from_the_first as usize)),
                            users.contains(&(from_the_second as usize))
                        )
                    },
                ),
            );
            let usual = dispose(&held, true);
            say(
                who,
                "the first name removed through the handle while both run, the usual way",
                &outcome(&usual),
            );
            if usual.is_ok() {
                // Taken back, so that the newer way is asked of the
                // same state.
                let _ = dispose(&held, false);
            }
            // The newer way as the layout's removal would ask it: with
            // the flag that passes over a read-only mark, and without
            // the one for the way of other systems, in which a name
            // goes at once.
            let as_the_layout = dispose_with(
                &held,
                FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
            );
            say(
                who,
                "the same, the newer way with the flag for read-only alone",
                &outcome(&as_the_layout),
            );
            if as_the_layout.is_ok() {
                let _ = dispose(&held, false);
            }
            // The same with the flag that has Windows look for programs
            // which run from the file, whatever its other names.
            let looked_at = dispose_with(
                &held,
                FILE_DISPOSITION_FLAG_DELETE
                    | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE
                    | FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK,
            );
            say(
                who,
                "the same, the newer way with the flags for read-only and for a look at running programs",
                &outcome(&looked_at),
            );
            if looked_at.is_ok() {
                let _ = dispose(&held, false);
            }
            let all_three = dispose_with(&held, ALL_THREE);
            say(
                who,
                "the same, the newer way with all three flags",
                &outcome(&all_three),
            );
            if all_three.is_ok() {
                let _ = dispose(&held, false);
            }
            let newer = dispose_with(
                &held,
                FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
            );
            say(
                who,
                "the same, the newer way with the flag for the way of other systems",
                &outcome(&newer),
            );
            say(
                who,
                "the first name, while the handle is still open",
                if first.exists() {
                    "still there"
                } else {
                    "gone"
                },
            );
            // What can be asked of the program whose name went.
            if let Ok(to_run) = again(
                &held,
                FILE_EXECUTE | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_DELETE,
            ) {
                say(
                    who,
                    "whether the program from the first name runs from the file, asked with a handle",
                    &runs_from(from_the_first, PROCESS_QUERY_INFORMATION, &to_run),
                );
                say(
                    who,
                    "whether the program from the second name does",
                    &runs_from(from_the_second, PROCESS_QUERY_INFORMATION, &to_run),
                );
            }
            drop(held);
            say(
                who,
                "after the handle is closed: the first name, the second name",
                &format!(
                    "{}, {}",
                    if first.exists() {
                        "still there"
                    } else {
                        "gone"
                    },
                    if second.exists() {
                        "still there"
                    } else {
                        "gone"
                    }
                ),
            );
            say(
                who,
                "the two programs after that",
                &format!(
                    "the one from the first name runs: {}; the one from the second: {}",
                    still_runs(from_the_first),
                    still_runs(from_the_second)
                ),
            );
            say(
                who,
                "the path that Windows gives for the file of the program whose name went",
                &image_name(from_the_first, false),
            );
        }
    }
    for process in &running {
        let _ = end(*process);
    }
    let _ = fs::remove_file(&first);
    let _ = fs::remove_file(&second);
    let _ = fs::remove_file(number_file(&first));
    let _ = fs::remove_file(number_file(&second));
}

/// A read-only file where the file system has no removal that passes
/// over the mark: the mark is taken off first. The review asked that
/// no path is gone through a second time for it, so the right to
/// change the mark comes from a second opening of the open file.
fn read_only_by_a_second_opening(who: &str, folder: &Path, user: Option<&second::LoggedOn>) {
    let file = folder.join("read-only-twice.bin");
    fs::write(&file, b"a file of the trial").unwrap();
    let mut permissions = fs::metadata(&file).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&file, permissions).unwrap();

    let held = acting(user, || open(&file, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
    let Ok(held) = held else {
        say(who, "a read-only file: the first opening", &outcome(&held));
        return;
    };
    let narrow = acting(user, || {
        again(&held, FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ)
    });
    say(
        who,
        "a read-only file: a second opening from the first, to change its attributes, shared for reading",
        &outcome(&narrow),
    );
    let to_change = match narrow {
        Ok(narrow) => Ok(narrow),
        Err(_) => {
            let wider = acting(user, || {
                again(
                    &held,
                    FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_DELETE,
                )
            });
            say(
                who,
                "the same, shared for reading and deleting",
                &outcome(&wider),
            );
            wider
        }
    };
    if let Ok(to_change) = to_change {
        say(
            who,
            "its read-only mark taken off through the second opening",
            &outcome(&not_read_only(&to_change)),
        );
        drop(to_change);
        say(
            who,
            "the removal through the first opening after that, the usual way",
            &outcome(&dispose(&held, true)),
        );
    }
    drop(held);
    say(
        who,
        "that file after both are closed",
        if file.exists() { "still there" } else { "gone" },
    );
    if file.exists() {
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        let _ = fs::set_permissions(&file, permissions);
        let _ = fs::remove_file(&file);
    }
}

/// A file that another program only reads, with everything shared.
/// The review found that the usual removal goes then and leaves the
/// name where it was until the reader lets go, and that the newer way
/// with all three flags takes the name when the handle is closed.
fn a_file_that_a_program_only_reads(who: &str, folder: &Path, user: Option<&second::LoggedOn>) {
    let reader = folder.join("only-reader.exe");
    if fs::copy(std::env::current_exe().unwrap(), &reader).is_err() {
        say(who, "a copy of the program to read with", "not made");
        return;
    }
    for (what, flags) in [
        ("the usual way", None),
        (
            "the newer way with the flags for read-only and for a look at running programs",
            Some(WITH_A_LOOK),
        ),
        ("the newer way with all three flags", Some(ALL_THREE)),
    ] {
        let file = folder.join("only-read.bin");
        let _ = fs::remove_file(&file);
        if fs::write(&file, b"a file of the trial").is_err() {
            say(who, "a file to be read", "not made");
            continue;
        }
        let word = format!("{READS}{}", file.display());
        let Some(read_by) = start_sleeper(&reader, &word)
            .ok()
            .and_then(|_| sleeper_number(&reader))
        else {
            say(who, "a program that only reads the file", "did not start");
            continue;
        };
        let held = acting(user, || open(&file, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
        match held {
            Err(error) => say(
                who,
                "a file that a program only reads: the opening for reading and deleting",
                &format!("refused, {}", number(&error)),
            ),
            Ok(held) => {
                let set = match flags {
                    None => dispose(&held, true),
                    Some(flags) => dispose_with(&held, flags),
                };
                say(
                    who,
                    &format!(
                        "a file that a program only reads: the removal through the handle, {what}"
                    ),
                    &outcome(&set),
                );
                drop(held);
                if set.is_ok() {
                    let listed = fs::read_dir(folder).is_ok_and(|entries| {
                        entries
                            .flatten()
                            .any(|entry| entry.file_name() == "only-read.bin")
                    });
                    say(
                        who,
                        "after that and the handle closed, while the reader still reads: the name in a listing of the folder",
                        if listed { "still there" } else { "gone" },
                    );
                    say(
                        who,
                        "an opening of the name then",
                        &outcome(&open(
                            &file,
                            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                            SHARED_WITH_ALL,
                        )),
                    );
                    let made = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&file);
                    say(who, "a new file made under the name then", &outcome(&made));
                    if made.is_ok() {
                        drop(made);
                        let _ = fs::remove_file(&file);
                    }
                }
            }
        }
        let _ = end(read_by);
        say(
            who,
            "after the reader's end: the name",
            if file.exists() { "still there" } else { "gone" },
        );
        let _ = fs::remove_file(&file);
        let _ = fs::remove_file(number_file(&reader));
    }
    let _ = fs::remove_file(&reader);
}

/// The removal for a file system without the newer way, in the order
/// that the review of the trial gave: the read-only mark off through
/// a second opening, the usual removal set, and only then the question
/// which programs use the file, because nobody new can open it while
/// the removal is set. If somebody is named, the removal is taken back
/// and the mark put back. With a program that reads the file, and
/// without one.
fn the_removal_with_the_mark_off_first(who: &str, folder: &Path, user: Option<&second::LoggedOn>) {
    let reader = folder.join("mark-reader.exe");
    if fs::copy(std::env::current_exe().unwrap(), &reader).is_err() {
        say(who, "a copy of the program to read with", "not made");
        return;
    }
    for with_a_reader in [true, false] {
        let which = if with_a_reader {
            "a read-only file that a program reads"
        } else {
            "a read-only file that nobody else has open"
        };
        let file = folder.join("mark-off-first.bin");
        if fs::write(&file, b"a file of the trial").is_err() {
            say(who, which, "not made");
            continue;
        }
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).unwrap();
        let read_by = if with_a_reader {
            let word = format!("{READS}{}", file.display());
            start_sleeper(&reader, &word)
                .ok()
                .and_then(|_| sleeper_number(&reader))
        } else {
            None
        };
        if with_a_reader && read_by.is_none() {
            say(who, which, "the program that reads did not start");
        }
        let held = acting(user, || open(&file, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ));
        match held {
            Err(error) => say(
                who,
                &format!("{which}: the first opening"),
                &format!("refused, {}", number(&error)),
            ),
            Ok(held) => {
                let off = acting(user, || {
                    again(&held, FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ)
                })
                .and_then(|second| not_read_only(&second));
                say(
                    who,
                    &format!(
                        "{which}: the mark taken off through a second opening, which is closed again"
                    ),
                    &outcome(&off),
                );
                let set = dispose(&held, true);
                say(
                    who,
                    &format!("{which}: the removal set through the first opening, the usual way"),
                    &outcome(&set),
                );
                let users = users_of(&held);
                say(
                    who,
                    &format!("{which}: which programs use it, asked while the removal is set"),
                    &match &users {
                        Ok(users) => format!(
                            "{} named{}",
                            users.len(),
                            read_by.map_or_else(String::new, |read_by| format!(
                                "; the one that reads it: {}",
                                users.contains(&(read_by as usize))
                            ))
                        ),
                        Err(error) => format!("not said, {}", number(error)),
                    },
                );
                say(
                    who,
                    &format!("{which}: an opening by its name while the removal is set"),
                    &outcome(&open(&file, FILE_READ_DATA | SYNCHRONIZE, SHARED_WITH_ALL)),
                );
                if users.as_ref().is_ok_and(|users| !users.is_empty()) {
                    say(
                        who,
                        &format!("{which}: the removal taken back"),
                        &outcome(&dispose(&held, false)),
                    );
                    let back = acting(user, || {
                        again(&held, FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ)
                    })
                    .and_then(|second| read_only_again(&second));
                    say(
                        who,
                        &format!("{which}: the mark put back through a second opening"),
                        &outcome(&back),
                    );
                    drop(held);
                    say(
                        who,
                        &format!("{which}: the file after that"),
                        &format!(
                            "{}; read-only: {:?}; an opening to read it: {}",
                            if file.exists() { "there" } else { "gone" },
                            fs::metadata(&file)
                                .map(|about| about.permissions().readonly())
                                .ok(),
                            outcome(&open(&file, FILE_READ_DATA | SYNCHRONIZE, SHARED_WITH_ALL,))
                        ),
                    );
                } else {
                    drop(held);
                    say(
                        who,
                        &format!("{which}: the file after the handle is closed"),
                        if file.exists() { "still there" } else { "gone" },
                    );
                }
            }
        }
        if let Some(read_by) = read_by {
            let _ = end(read_by);
        }
        if file.exists() {
            if let Ok(about) = fs::metadata(&file) {
                let mut permissions = about.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                permissions.set_readonly(false);
                let _ = fs::set_permissions(&file, permissions);
            }
            let _ = fs::remove_file(&file);
        }
        let _ = fs::remove_file(number_file(&reader));
    }
    let _ = fs::remove_file(&reader);
}

/// A medium that can only be read: what the opening of the layout's
/// first step is told there, so that the refusal can say what is the
/// matter and not that somebody's rights did not reach.
fn a_medium_that_can_only_be_read(who: &str, root: &Path) {
    let file = root.join("found").join("00000.bin");
    say(
        who,
        "a file on it, opened to be read",
        &outcome(&open(
            &file,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ,
        )),
    );
    say(
        who,
        "the same file, opened for reading and deleting as the layout opens",
        &outcome(&open(&file, AS_THE_LAYOUT_OPENS, FILE_SHARE_READ)),
    );
    say(
        who,
        "the same file, opened for deleting alone",
        &outcome(&open(&file, DELETE | SYNCHRONIZE, SHARED_WITH_ALL)),
    );
    say(
        who,
        "the same file, opened to change its attributes",
        &outcome(&open(
            &file,
            FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
            SHARED_WITH_ALL,
        )),
    );
}

/// A schedule for a folder on a disk that the trial makes, its scan,
/// and its scan the night after the disk was taken away. Asked for by
/// the review of the mend for scans on such a disk, for the branch of
/// the schedules; the trial asks first because its run is short.
fn a_schedule_on_a_disk(folder: &Path, system: &str) {
    let who = format!("administrator, {system}");
    let who = who.as_str();
    let disk = match Disk::make(folder, system) {
        Ok(disk) => disk,
        Err(why) => {
            say(
                who,
                "a second disk, for a schedule",
                &format!("not made: {why}"),
            );
            return;
        }
    };
    let place = disk.root().join("scanned");
    common::tree(&place, 5, 2);
    let state = tempfile::tempdir().unwrap();
    let clock = common::Turned::at("2026-12-24 02:50");
    let (server, log) = common::server_by_the_clock(
        common::scanner(),
        warden_service::Config::installed(),
        state.path(),
        of_this_computer(),
        clock.clone(),
    );
    let (mut admin, service) =
        common::caller_from(&server, common::administrator("S-1-5-21-7-7-7-500"));
    let minutes_pass_until = |local: &str| -> bool {
        let format = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]");
        let mut shown = clock.shown();
        while shown.as_str() < local {
            let Ok(moment) = time::PrimitiveDateTime::parse(&shown, format) else {
                return false;
            };
            let Ok(next) = (moment + time::Duration::minutes(1)).format(format) else {
                return false;
            };
            shown = next;
            clock.turn_to(&shown);
            server.look_at_the_clock();
        }
        server.wait_for_the_schedules(Duration::from_secs(60))
    };
    let set = admin.schedule(
        warden_ipc::Days::Daily,
        "03:00".parse().unwrap(),
        warden_ipc::ToScan::Folders(vec![common::text(&place)]),
    );
    say(
        who,
        "a schedule for a folder on the disk",
        &match &set {
            Ok(_) => "taken".to_owned(),
            Err(refused) => format!("refused: {refused}"),
        },
    );
    if set.is_ok() {
        server.look_at_the_clock();
        let ended = minutes_pass_until("2026-12-24 03:00");
        let told = admin.history(0);
        say(
            who,
            "its scan that night",
            &match told.as_ref().map(|told| told.scans.as_slice()) {
                Ok([.., last]) => format!(
                    "{:?}; ended in time: {ended}; {:?}",
                    last.ending,
                    last.end
                        .as_ref()
                        .map(|end| (end.files, end.detected, end.places_not_scanned))
                ),
                other => format!("no scan in the history: {other:?}"),
            },
        );
        // The disk is taken away, as a stick is pulled out.
        drop(disk);
        let ended = minutes_pass_until("2026-12-25 03:00");
        let told = admin.history(0);
        say(
            who,
            "its scan the night after the disk was taken away",
            &match told.as_ref().map(|told| told.scans.as_slice()) {
                Ok([_, last]) => format!(
                    "{:?}; ended in time: {ended}; {:?}",
                    last.ending,
                    last.end
                        .as_ref()
                        .map(|end| (end.files, end.detected, end.places_not_scanned))
                ),
                Ok(scans) => format!("{} scans in the history, and not two", scans.len()),
                Err(error) => format!("the history was not told: {error}"),
            },
        );
        let lines: Vec<String> = log
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains("was not scanned"))
            .cloned()
            .collect();
        say(who, "what the log says of it", &format!("{lines:?}"));
    }
    drop(admin);
    let _ = service.join();
}

/// What makes an image of a disc from a folder and has Windows show it
/// in a drive. Windows has the parts for it: one that lays out the file
/// system of a disc, and one that shows an image as a disc. The first
/// hands its result over in a form that a script cannot read by
/// itself, so a few lines are compiled for that.
const MAKE_A_DISC: &str = r#"param([string]$From, [string]$Image, [int]$Systems)
$ErrorActionPreference = 'Stop'
$parameters = New-Object System.CodeDom.Compiler.CompilerParameters
$parameters.CompilerOptions = '/unsafe'
Add-Type -CompilerParameters $parameters -TypeDefinition @'
public class TrialImage {
    public unsafe static void Write(string path, object stream, int blockSize, int totalBlocks) {
        int read = 0;
        byte[] buffer = new byte[blockSize];
        System.IntPtr count = (System.IntPtr)(&read);
        System.IO.FileStream file = System.IO.File.OpenWrite(path);
        System.Runtime.InteropServices.ComTypes.IStream from =
            stream as System.Runtime.InteropServices.ComTypes.IStream;
        while (totalBlocks-- > 0) {
            from.Read(buffer, blockSize, count);
            file.Write(buffer, 0, read);
        }
        file.Flush();
        file.Close();
    }
}
'@
$layout = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$layout.FileSystemsToCreate = $Systems
$layout.VolumeName = 'WTRIAL'
$layout.Root.AddTree($From, $false)
$result = $layout.CreateResultImage()
[TrialImage]::Write($Image, $result.ImageStream, $result.BlockSize, $result.TotalBlocks)
$shown = Mount-DiskImage -ImagePath $Image -PassThru
$letter = ($shown | Get-Volume).DriveLetter
Write-Output "LETTER=$letter"
$drive = New-Object System.IO.DriveInfo ("$letter" + ':\')
Write-Output "CALLED=$($drive.DriveFormat)"
"#;

/// An image of a disc that Windows shows in a drive, for as long as
/// this value lives.
struct Disc {
    image: PathBuf,
    letter: char,
}

impl Disc {
    /// `systems` is the number that Windows' own part has for the file
    /// systems to lay out: 4 is UDF, 3 is ISO 9660 with Joliet beside
    /// it.
    fn make(folder: &Path, from: &Path, name: &str, systems: u32) -> Result<Self, String> {
        let script = folder.join("make-a-disc.ps1");
        fs::write(&script, MAKE_A_DISC.replace('\n', "\r\n")).unwrap();
        let image = folder.join(format!("disc-{name}.iso"));
        let (made, said) = tool(
            "powershell",
            &[
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                script.to_str().unwrap(),
                "-From",
                from.to_str().unwrap(),
                "-Image",
                image.to_str().unwrap(),
                "-Systems",
                &systems.to_string(),
            ],
        );
        let letter = said
            .lines()
            .find_map(|line| line.trim().strip_prefix("LETTER="))
            .and_then(|letter| letter.chars().next());
        // What the script itself was told the file system is called,
        // by the part of Windows that a program asks.
        if let Some(called) = said
            .lines()
            .find_map(|line| line.trim().strip_prefix("CALLED="))
        {
            say(
                "administrator",
                &format!("the image of a disc with {name}, asked from the script"),
                &format!("Windows calls its file system {called}"),
            );
        }
        match (made, letter) {
            (true, Some(letter)) => Ok(Self { image, letter }),
            _ => {
                // Whatever came of it is taken away again.
                drop(Self { image, letter: '?' });
                Err(said
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" / "))
            }
        }
    }

    fn root(&self) -> PathBuf {
        PathBuf::from(format!(r"{}:\", self.letter))
    }
}

impl Drop for Disc {
    fn drop(&mut self) {
        let _ = tool(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                &format!(
                    "Dismount-DiskImage -ImagePath '{}' | Out-Null",
                    self.image.display()
                ),
            ],
        );
        let _ = fs::remove_file(&self.image);
    }
}

// ---------------------------------------------------------------------
// The stand-in for the installed service.
// ---------------------------------------------------------------------

/// The service that stands in for the installed one, as the service
/// manager knows it.
const STAND_IN: &str = "WardenTrialStandIn";

/// What the copy of this program is told so that it is the stand-in:
/// the word, and behind it the folder that it reads from and writes to.
const STANDS_IN: &str = "trial-stands-in=";

/// What the copy of this program is told so that it is a caller: the
/// word, and behind it the name of the endpoint.
const CALLS: &str = "trial-calls=";

/// The same caller, opening the pipe so that the other end may see who
/// it is and not act for it.
const ONLY_TO_BE_LOOKED_AT: &str = "trial-caller-lets-itself-be-looked-at-only";

/// What the stand-in is asked about: an administrator's task and
/// service, a task that the second user made, and a task and a service
/// whose access rights let the second user remove them and deny that to
/// the system.
const ASKED_OF_THE_STAND_IN: [(&str, &str, bool); 5] = [
    (
        "an administrator's task",
        "WardenTrialStandInAdminsTask",
        true,
    ),
    (
        "an administrator's service",
        "WardenTrialStandInAdminsService",
        false,
    ),
    (
        "the second user's own task",
        "WardenTrialStandInUsersTask",
        true,
    ),
    (
        "a task that the user may remove and the system may not",
        "WardenTrialStandInTaskDeniesSystem",
        true,
    ),
    (
        "a service that the user may remove and the system may not",
        "WardenTrialStandInServiceDeniesSystem",
        false,
    ),
];

/// A text as Windows' functions take one.
fn wide_text(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// One piece of what describes a program or a thread to Windows, in
/// memory that is aligned for any structure.
fn of_the_token(token: &OwnedHandle, class: i32) -> io::Result<Vec<u64>> {
    let mut needed = 0_u32;
    // SAFETY: the handle is open. No room is given, so nothing is
    // written but how much room it takes.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            ptr::null_mut(),
            0,
            &raw mut needed,
        );
    }
    let mut room = vec![0_u64; (needed as usize).div_ceil(8) + 1];
    // SAFETY: the handle is open, `room` is writable for the length
    // that is given, and `needed` is a place for one number.
    let told = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            room.as_mut_ptr().cast::<c_void>(),
            (room.len() * 8) as u32,
            &raw mut needed,
        )
    };
    if told == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(room)
}

/// A user or a group as Windows writes one: `S-1-...`.
///
/// # Safety
///
/// `name` has to point at a name that Windows made, in memory that
/// lives through the call.
unsafe fn written(name: *mut c_void) -> String {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: by this function's own condition `name` is a valid name,
    // and `text` is a place for one pointer.
    if unsafe { ConvertSidToStringSidW(name, &raw mut text) } == 0 {
        return format!("not told: {}", number(&io::Error::last_os_error()));
    }
    let mut length = 0;
    // SAFETY: Windows wrote a text that ends in a zero, and it is read
    // up to that zero and no further.
    let said = unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    };
    // SAFETY: the text is Windows' own, to be given back this way, and
    // nothing uses it after this.
    unsafe {
        LocalFree(text.cast::<c_void>());
    }
    said
}

/// What describes a program or a thread to Windows, as far as it counts
/// here: the user, the level, whether it is a program's own or one that
/// a thread took on and how far that goes, and the privileges.
fn described(token: &OwnedHandle) -> String {
    let user = of_the_token(token, TokenUser).map_or_else(
        |error| format!("not told: {}", number(&error)),
        // SAFETY: Windows wrote a structure of this kind at the start
        // of the room, with a name behind it in the same room.
        |room| unsafe { written((*room.as_ptr().cast::<TOKEN_USER>()).User.Sid) },
    );
    let level = of_the_token(token, TokenIntegrityLevel).map_or_else(
        |error| format!("not told: {}", number(&error)),
        |room| {
            // SAFETY: as above, for the structure that holds the level.
            let name =
                unsafe { written((*room.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid) };
            match name.as_str() {
                "S-1-16-4096" => "low".to_owned(),
                "S-1-16-8192" => "medium".to_owned(),
                "S-1-16-12288" => "high".to_owned(),
                "S-1-16-16384" => "system".to_owned(),
                other => other.to_owned(),
            }
        },
    );
    let number_of = |class: i32| {
        of_the_token(token, class)
            .ok()
            .map(|room| (room[0] & 0xffff_ffff) as u32)
    };
    let kind = match number_of(TokenType) {
        Some(1) => "a program's own".to_owned(),
        Some(2) => format!(
            "taken on by a thread, {}",
            match number_of(TokenImpersonationLevel) {
                Some(0) => "for nobody in particular",
                Some(1) => "to be looked at only",
                Some(2) => "to act with on this computer",
                Some(3) => "to act with on other computers too",
                _ => "how far is not told",
            }
        ),
        _ => "of a kind that is not told".to_owned(),
    };
    let privileges = of_the_token(token, TokenPrivileges).map_or_else(
        |error| format!("not told: {}", number(&error)),
        |room| {
            let list = room.as_ptr().cast::<TOKEN_PRIVILEGES>();
            // SAFETY: Windows wrote the count and that many entries
            // behind it into the room.
            let (count, first) = unsafe {
                (
                    (*list).PrivilegeCount as usize,
                    (&raw const (*list).Privileges).cast::<LUID_AND_ATTRIBUTES>(),
                )
            };
            let mut names = Vec::new();
            for index in 0..count {
                // SAFETY: the entry is one of those that Windows wrote.
                let entry = unsafe { *first.add(index) };
                let mut name = [0_u16; 128];
                let mut length = name.len() as u32;
                // SAFETY: the number is one that Windows gave, `name`
                // is writable for `length` characters, and `length` is
                // a place for one number.
                let named = unsafe {
                    LookupPrivilegeNameW(
                        ptr::null(),
                        &raw const entry.Luid,
                        name.as_mut_ptr(),
                        &raw mut length,
                    )
                };
                let text = if named == 0 {
                    "one without a name".to_owned()
                } else {
                    String::from_utf16_lossy(&name[..length as usize])
                };
                names.push(format!(
                    "{text} ({})",
                    if entry.Attributes & SE_PRIVILEGE_ENABLED != 0 {
                        "on"
                    } else {
                        "off"
                    }
                ));
            }
            names.sort();
            format!("{}: {}", names.len(), names.join(", "))
        },
    );
    format!("user {user}; level {level}; {kind}; privileges {privileges}")
}

/// What describes this program to Windows.
fn this_program_described() -> String {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the handle of this process is always valid, and `token`
    // is a place for one handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return format!("not told: {}", number(&io::Error::last_os_error()));
    }
    // SAFETY: the function succeeded, so this is an open handle that
    // nothing else owns.
    described(&unsafe { OwnedHandle::from_raw_handle(token) })
}

/// What describes this thread to Windows at this moment, if it has
/// taken somebody's rights on.
fn this_thread_described() -> String {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the handle of this thread is always valid, and `token` is
    // a place for one handle. It is opened with the program's own
    // rights, which is what the third argument says.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) } == 0 {
        return format!(
            "nothing taken on, or not told: {}",
            number(&io::Error::last_os_error())
        );
    }
    // SAFETY: the function succeeded, so this is an open handle that
    // nothing else owns.
    described(&unsafe { OwnedHandle::from_raw_handle(token) })
}

/// The folder that a stand-in was started for.
static STAND_INS_FOLDER: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Not a test of anything: what a copy of this program does when the
/// service manager starts it as the stand-in for the installed service.
/// Run with the other tests it returns at once.
#[test]
fn the_stand_in_for_the_service() {
    let Some(folder) = std::env::args().find_map(|argument| {
        argument
            .strip_prefix(STANDS_IN)
            .map(|folder| PathBuf::from(folder.to_owned()))
    }) else {
        return;
    };
    let _ = STAND_INS_FOLDER.set(folder.clone());
    let mut name = wide_text(STAND_IN);
    let services = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(stand_in_main),
        },
        // The list ends with an entry of nothing.
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: `services` is a list that ends as the function wants it
    // to, and it and the name in it live through the call, which comes
    // back when the service has stopped.
    if unsafe { StartServiceCtrlDispatcherW(services.as_ptr()) } == 0 {
        // Started by something that is not the service manager.
        let _ = fs::write(
            folder.join("not-a-service.txt"),
            io::Error::last_os_error().to_string(),
        );
    }
}

/// What the manager calls to run the stand-in, on a thread that it made
/// for that.
extern "system" fn stand_in_main(_count: u32, _arguments: *mut *mut u16) {
    let name = wide_text(STAND_IN);
    // SAFETY: the name ends in a zero and lives through the call, and
    // the handler is a function that lives as long as the program.
    let status = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(stand_in_handler), ptr::null())
    };
    if status.is_null() {
        return;
    }
    let report = |state: u32| {
        let report = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: 0,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        // SAFETY: `status` is what the manager gave this service, and
        // `report` is a whole structure that lives through the call.
        unsafe {
            SetServiceStatus(status, &raw const report);
        }
    };
    report(SERVICE_RUNNING);
    if let Some(folder) = STAND_INS_FOLDER.get() {
        let said = Said::into(folder);
        // A caller that never comes must not leave a program of the
        // system waiting for it after the trial.
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(240));
            let _ = fs::write(folder.join("done"), b"");
            std::process::exit(3);
        });
        if let Err(panic) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            as_the_stand_in(folder, &said)
        })) {
            said.say(
                "the stand-in",
                &format!(
                    "FAILED: {}",
                    panic
                        .downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| panic.downcast_ref::<&str>().copied())
                        .unwrap_or("with no words")
                ),
            );
        }
        let _ = fs::write(folder.join("done"), b"");
    }
    report(SERVICE_STOPPED);
}

/// The manager's words to the stand-in. It takes none.
extern "system" fn stand_in_handler(
    _control: u32,
    _kind: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    0
}

/// Where the stand-in writes what it learned: one line each, the thing
/// and what came of it with a tab between them. The trial prints them.
struct Said(PathBuf);

impl Said {
    fn into(folder: &Path) -> Self {
        Self(folder.join("said.txt"))
    }

    fn say(&self, what: &str, how: &str) {
        let line = format!("{what}\t{}\n", how.replace(['\r', '\n', '\t'], " "));
        let _ = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.0)
            .and_then(|mut file| file.write_all(line.as_bytes()));
    }
}

/// What the stand-in does: it listens as the installed service does,
/// takes a caller, and asks the code of phase 5 to remove things with
/// that caller's rights on the thread, as the pipe hands them over.
fn as_the_stand_in(folder: &Path, said: &Said) {
    use warden_autostart::Entry;
    use warden_service::{Callers, Known, Listener, Withheld};

    said.say(
        "what describes the stand-in to Windows",
        &this_program_described(),
    );
    let system = warden_autostart::this_system();
    // What starts programs, as the code of phase 5 sees it as the
    // system, looked at once.
    let survey = system.survey();
    said.say(
        "what starts programs, as the code of phase 5 sees it from here",
        &format!(
            "{} entries, {} things that could not be looked at",
            survey.seen.len(),
            survey.problems.len()
        ),
    );
    let find = |name: &str, task: bool| {
        survey.seen.iter().find_map(|seen| match &seen.entry {
            Entry::Task(found) if task && found.path.ends_with(name) => Some(seen.entry.clone()),
            Entry::Service(found) if !task && found.name == name => Some(seen.entry.clone()),
            _ => None,
        })
    };
    let there = |entry: &Entry| match system.current(entry) {
        Ok(Some(_)) => "still there".to_owned(),
        Ok(None) => "gone".to_owned(),
        Err(failure) => format!("not said: {}", failure.reason),
    };
    let asked_to_go = |entry: &Entry| match system.remove(entry) {
        Ok(()) => "goes".to_owned(),
        Err(failure) => format!(
            "refused (for want of rights: {}): {}",
            failure.needs_rights, failure.reason
        ),
    };

    let name = fs::read_to_string(folder.join("endpoint.txt")).unwrap_or_default();
    let endpoint = warden_ipc::Endpoint::protected(name.trim()).unwrap();
    let listener = match Listener::bind_for(&endpoint, Callers::Users) {
        Ok(listener) => listener,
        Err(error) => {
            said.say(
                "listening as the installed service does, for the users of the computer",
                &format!("refused: {error}"),
            );
            return;
        }
    };
    said.say(
        "listening as the installed service does, for the users of the computer",
        "goes",
    );
    let _ = fs::write(folder.join("listening"), b"");

    // The first caller: one that lets the service act for it. A caller
    // of the service looks at the pipe before it speaks: it opens the
    // pipe once so that it can only be looked at itself, sees whose
    // pipe it is, lets go, and opens it again to be acted for. So what
    // arrives first is that look, and it is taken as the service takes
    // it: a caller that hands over nothing and is gone.
    let named = |caller: &mut warden_service::Caller| match caller.who() {
        Ok(who) => format!("user {}, an administrator: {}", who.user, who.administrator),
        Err(error) => format!("not told: {error}"),
    };
    let mut looks = 0;
    let (caller, rights) = loop {
        let mut caller = listener.accept().unwrap();
        let who = named(&mut caller);
        match caller.rights() {
            Ok(rights) => {
                said.say(
                    "the first caller, as the pipe says who it is",
                    &format!(
                        "{who}; its rights are handed over. Before it, {looks} came that only \
                         let itself be looked at and was gone: the look that every caller of \
                         the service takes at the pipe before it speaks"
                    ),
                );
                break (caller, rights);
            }
            Err(withheld) if looks < 4 => {
                looks += 1;
                said.say(
                    "a caller before the first that speaks",
                    &format!("{who}; its rights are not handed over: {withheld:?}"),
                );
            }
            Err(withheld) => {
                said.say(
                    "the first caller's rights",
                    &format!("NOT handed over, five times over: {withheld:?}"),
                );
                return;
            }
        }
    };
    said.say(
        "what describes the thread to Windows with that caller's rights on",
        &warden_engine::rights::with(Some(&*rights), this_thread_described)
            .unwrap_or_else(|error| format!("they could not be taken on: {error}")),
    );
    for (what, name, task) in ASKED_OF_THE_STAND_IN {
        let Some(entry) = find(name, task) else {
            said.say(what, "not seen among what starts programs");
            continue;
        };
        // What only the access rights of the thing can hold back from
        // the system: asked of the system by itself first. If it goes
        // then, the rest says nothing.
        if name.ends_with("DeniesSystem") {
            said.say(
                &format!("{what}, asked to go by the system itself, with nobody's rights on"),
                &asked_to_go(&entry),
            );
            let after = there(&entry);
            said.say(&format!("{what} after that"), &after);
            if after != "still there" {
                said.say(
                    &format!("{what}, with the caller's rights on"),
                    "not asked: the system removed it by itself, so this says nothing",
                );
                continue;
            }
        }
        said.say(
            &format!("{what}, asked to go with the caller's rights on the thread"),
            &warden_engine::rights::with(Some(&*rights), || asked_to_go(&entry))
                .unwrap_or_else(|error| format!("they could not be taken on: {error}")),
        );
        said.say(&format!("{what} after that"), &there(&entry));
    }
    drop(rights);
    drop(caller);

    // The second caller: one that only lets itself be looked at.
    let mut caller = listener.accept().unwrap();
    said.say(
        "the second caller, as the pipe says who it is",
        &named(&mut caller),
    );
    said.say(
        "the second caller's rights, which it did not let the service use",
        &match caller.rights() {
            Ok(_) => "HANDED OVER".to_owned(),
            Err(Withheld::ByTheCaller) => {
                "not handed over: the caller only let itself be looked at. Nothing is asked \
                 to go for it"
                    .to_owned()
            }
            Err(Withheld::BySystem(error)) => format!("not handed over by Windows: {error}"),
        },
    );
    for (what, name, task) in ASKED_OF_THE_STAND_IN.iter().take(2) {
        if let Some(entry) = find(name, *task) {
            said.say(&format!("{what} after that caller"), &there(&entry));
        }
    }
    drop(caller);

    // At the very end, with nobody's rights on: whether the system
    // could by itself remove what it was refused with the caller's
    // rights on. If it can, those rights held back a program that
    // could otherwise have done it.
    for (what, name, task) in ASKED_OF_THE_STAND_IN.iter().take(2) {
        if let Some(entry) = find(name, *task) {
            said.say(
                &format!(
                    "{what}, asked to go by the system itself at the end, with nobody's rights on"
                ),
                &asked_to_go(&entry),
            );
            said.say(&format!("{what} after that"), &there(&entry));
        }
    }
}

/// Not a test of anything: what a copy of this program does when the
/// second user runs it as a caller of the stand-in. It connects, and
/// stays until the other end lets go. Run with the other tests it
/// returns at once.
#[test]
fn the_caller_of_the_stand_in() {
    use std::os::windows::fs::OpenOptionsExt;

    // What the other end may do with the caller: see who it is.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    let arguments: Vec<String> = std::env::args().collect();
    let Some(name) = arguments
        .iter()
        .find_map(|argument| argument.strip_prefix(CALLS))
    else {
        return;
    };
    let endpoint = warden_ipc::Endpoint::protected(name).unwrap();
    let mut one = [0_u8; 1];
    if arguments
        .iter()
        .any(|argument| argument == ONLY_TO_BE_LOOKED_AT)
    {
        // Between two callers there is a moment in which a pipe has
        // no end free, and Windows says "busy" or "not there" then.
        let started = Instant::now();
        let opened = loop {
            let opened = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(endpoint.pipe());
            match opened {
                Err(error)
                    if matches!(error.raw_os_error(), Some(2 | 231))
                        && started.elapsed() < Duration::from_secs(20) =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                other => break other,
            }
        };
        match opened {
            Ok(mut pipe) => {
                let _ = pipe.read(&mut one);
                println!("CALLER connected, to be looked at only");
            }
            Err(error) => println!("CALLER did not connect: {error}"),
        }
    } else {
        // As every caller of the service connects: the pipe has to be
        // the system's, and then the other end may act for the caller.
        match endpoint.connect() {
            Ok(mut stream) => {
                let _ = stream.read(&mut one);
                println!("CALLER connected");
            }
            Err(error) => println!("CALLER did not connect: {error}"),
        }
    }
}

/// The second control: the same questions from a program that is the
/// system as the installed service is. The service manager starts a
/// copy of this program with the two privileges that the installed
/// service keeps; it listens with the service's own listener, and the
/// second user's program calls it.
fn from_a_program_that_is_the_system(user: &second::User, folder: &Path) {
    let who = "the stand-in for the service";
    let own = folder.join("stand-in");
    fs::create_dir_all(&own).unwrap();
    let copy = own.join("trial.exe");
    if let Err(error) = fs::copy(std::env::current_exe().unwrap(), &copy) {
        say(
            who,
            "a copy of the program for it",
            &format!("not made: {error}"),
        );
        return;
    }
    let harmless = r"C:\Windows\System32\cmd.exe /c exit";
    let system32 = Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
        .join("System32");
    let made = |made: bool, said: &str| {
        if made {
            "made".to_owned()
        } else {
            format!("NOT made: {said}")
        }
    };

    // What it is asked about.
    let [
        admins_task,
        admins_service,
        users_task,
        denies_task,
        denies_service,
    ] = ASKED_OF_THE_STAND_IN.map(|(_, name, _)| name);
    let (went, said) = tool(
        "schtasks",
        &[
            "/create",
            "/tn",
            admins_task,
            "/tr",
            harmless,
            "/sc",
            "once",
            "/st",
            "23:59",
            "/ru",
            "SYSTEM",
            "/f",
        ],
    );
    say(
        "administrator",
        "an administrator's task for the stand-in",
        &made(went, &said),
    );
    let (went, said) = tool(
        "sc",
        &[
            "create",
            admins_service,
            "binPath=",
            harmless,
            "start=",
            "demand",
        ],
    );
    say(
        "administrator",
        "an administrator's service for the stand-in",
        &made(went, &said),
    );
    let ran = user.run(
        &system32.join("schtasks.exe"),
        &[
            "/create", "/tn", users_task, "/tr", harmless, "/sc", "once", "/st", "23:59", "/f",
        ],
        &own,
    );
    say(
        "second user",
        "a task of the user's own for the stand-in",
        &match &ran {
            Ok(ran) => made(
                ran.code == 0,
                &format!("{} {}", ran.stdout.trim(), ran.stderr.trim()),
            ),
            Err(error) => format!("the tool did not run: {error}"),
        },
    );
    // A task and a service that the user may remove and the system may
    // not: made by the administrator, and then given access rights that
    // deny the system the removal and allow the user everything.
    let (went, said) = tool(
        "schtasks",
        &[
            "/create",
            "/tn",
            denies_task,
            "/tr",
            harmless,
            "/sc",
            "once",
            "/st",
            "23:59",
            "/ru",
            "SYSTEM",
            "/f",
        ],
    );
    let rights = format!(
        "D:(D;;SD;;;SY)(A;;FA;;;BA)(A;;FA;;;{})(A;;FRFX;;;SY)",
        user.sid
    );
    let (set, set_said) = tool(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "$s = New-Object -ComObject Schedule.Service; $s.Connect(); \
                 $t = $s.GetFolder('\\').GetTask('{denies_task}'); \
                 $t.SetSecurityDescriptor('{rights}', 0); $t.GetSecurityDescriptor(4)"
            ),
        ],
    );
    say(
        "administrator",
        "a task whose access rights deny the system its removal and allow the second user everything",
        &format!(
            "{}; the rights set: {}, and the task says of them: {}",
            made(went, &said),
            set,
            set_said.replace(&user.sid, "<the second user>")
        ),
    );
    let (went, said) = tool(
        "sc",
        &[
            "create",
            denies_service,
            "binPath=",
            harmless,
            "start=",
            "demand",
        ],
    );
    let all = "CCDCLCSWRPWPDTLOCRSDRCWDWO";
    let rights = format!(
        "D:(D;;SD;;;SY)(A;;{all};;;BA)(A;;{all};;;{})(A;;CCLCSWLOCRRC;;;SY)",
        user.sid
    );
    let (set, set_said) = tool("sc", &["sdset", denies_service, &rights]);
    say(
        "administrator",
        "a service whose access rights deny the system its removal and allow the second user everything",
        &format!(
            "{}; the rights set: {set} ({})",
            made(went, &said),
            set_said.trim()
        ),
    );

    // The stand-in, as the service manager starts it: with the two
    // privileges of the installed service and no others.
    let endpoint = format!("warden-trial-stand-in-{}", std::process::id());
    fs::write(own.join("endpoint.txt"), &endpoint).unwrap();
    let command = format!(
        "{} the_stand_in_for_the_service --exact --nocapture {STANDS_IN}{}",
        copy.display(),
        own.display()
    );
    let (went, said) = tool(
        "sc",
        &["create", STAND_IN, "binPath=", &command, "start=", "demand"],
    );
    let (kept, kept_said) = tool(
        "sc",
        &[
            "privs",
            STAND_IN,
            &warden_service::installed::PRIVILEGES.join("/"),
        ],
    );
    say(
        "administrator",
        "the stand-in registered as a service that runs as the system, with the privileges that the installed service keeps",
        &format!(
            "{}; the privileges set: {kept} ({})",
            made(went, &said),
            kept_said.trim()
        ),
    );
    let (started, said) = tool("sc", &["start", STAND_IN]);
    say(
        "administrator",
        "the stand-in started by the service manager",
        &if started {
            "started".to_owned()
        } else {
            format!("NOT started: {}", said.trim())
        },
    );
    let wait_for = |file: &str, seconds: u64| {
        let waited = Instant::now();
        while waited.elapsed() < Duration::from_secs(seconds) {
            if own.join(file).exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    };
    if started && wait_for("listening", 60) {
        for (how, more) in [
            ("as every caller of the service connects", None),
            (
                "so that the service may see who it is and not act for it",
                Some(ONLY_TO_BE_LOOKED_AT),
            ),
        ] {
            let calls = format!("{CALLS}{endpoint}");
            let mut arguments = vec![
                "the_caller_of_the_stand_in",
                "--exact",
                "--nocapture",
                calls.as_str(),
            ];
            arguments.extend(more);
            let ran = user.run(&copy, &arguments, &own);
            say(
                "second user",
                &format!("a program of the user's that calls the stand-in, {how}"),
                &match &ran {
                    Ok(ran) => ran
                        .stdout
                        .lines()
                        .find_map(|line| line.strip_prefix("CALLER "))
                        .map_or_else(
                            || format!("ended with {} and said nothing of it", ran.code),
                            str::to_owned,
                        ),
                    Err(error) => format!("did not run to its end: {error}"),
                },
            );
        }
        if !wait_for("done", 60) {
            say(who, "its end", "NOT reached in a minute");
        }
    } else if started {
        say(who, "listening", "NOT reached in a minute");
    }
    if let Ok(not_a_service) = fs::read_to_string(own.join("not-a-service.txt")) {
        say(who, "started as a service", &format!("NO: {not_a_service}"));
    }
    for line in fs::read_to_string(own.join("said.txt"))
        .unwrap_or_default()
        .lines()
    {
        let (what, how) = line.split_once('\t').unwrap_or((line, ""));
        say(who, what, &how.replace(&user.sid, "<the second user>"));
    }

    // Everything that was made for it, away again.
    let _ = tool("sc", &["stop", STAND_IN]);
    let _ = tool("sc", &["delete", STAND_IN]);
    for (_, name, task) in ASKED_OF_THE_STAND_IN {
        let _ = if task {
            tool("schtasks", &["/delete", "/tn", name, "/f"])
        } else {
            tool("sc", &["delete", name])
        };
    }
}

// ---------------------------------------------------------------------
// A Startup folder that is a link.
// ---------------------------------------------------------------------

/// A folder that was moved aside, with a junction where it was. When
/// this goes, the junction is removed and the folder moved back,
/// whatever happened in between, and the trial says how that went.
struct Swapped {
    at: PathBuf,
    aside: PathBuf,
    linked: bool,
}

impl Swapped {
    /// Moves the folder `at` aside and puts a junction to `to` where it
    /// was.
    ///
    /// # Errors
    ///
    /// If the folder could not be moved, which is a result of its own:
    /// a program can hold it. Or if no junction could be put there; the
    /// folder is back then.
    fn make(at: &Path, to: &Path) -> Result<Self, String> {
        let mut name = at.file_name().unwrap().to_os_string();
        name.push("-warden-trial-aside");
        let aside = at.with_file_name(name);
        fs::rename(at, &aside)
            .map_err(|error| format!("the folder could not be moved aside ({error})"))?;
        let mut swapped = Self {
            at: at.to_owned(),
            aside,
            linked: false,
        };
        let (linked, said) = tool(
            "cmd",
            &[
                "/c",
                "mklink",
                "/J",
                at.to_str().unwrap(),
                to.to_str().unwrap(),
            ],
        );
        if !linked {
            return Err(format!("no link could be put where the folder was: {said}"));
        }
        swapped.linked = true;
        Ok(swapped)
    }
}

impl Drop for Swapped {
    fn drop(&mut self) {
        use std::os::windows::fs::MetadataExt;

        // A junction is removed as an empty folder is, and nothing
        // behind it is touched by that.
        let unlinked = if self.linked {
            fs::remove_dir(&self.at)
        } else {
            Ok(())
        };
        let back = fs::rename(&self.aside, &self.at);
        say(
            "administrator",
            &format!(
                "the folder \"{}\" put back where it was",
                self.at.file_name().unwrap().to_string_lossy()
            ),
            &format!(
                "the link removed: {}; the folder moved back: {}; it is a folder again: {}",
                outcome(&unlinked),
                outcome(&back),
                fs::symlink_metadata(&self.at)
                    .is_ok_and(|what| what.is_dir() && what.file_attributes() & 0x400 == 0)
            ),
        );
    }
}

/// The names in a folder, sorted, or why they could not be read.
fn names_in(folder: &Path) -> String {
    match fs::read_dir(folder) {
        Ok(listing) => {
            let mut names: Vec<String> = listing
                .flatten()
                .map(|item| item.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            if names.is_empty() {
                "nothing".to_owned()
            } else {
                names.join(", ")
            }
        }
        Err(error) => format!("not read: {error}"),
    }
}

/// The third control: the Startup folder of the user that the trial
/// runs as is moved aside, and a junction is put where it was. Then
/// what the code of phase 5 sees there, what the two ways back do with
/// a shortcut that was taken from the folder before, and what the
/// taking does with one that lies behind the link. And once more with
/// the link one folder further up.
///
/// It moves a real folder of a real profile, so it is done on CI's
/// runner and nowhere else: the runner is made for one run and thrown
/// away.
fn a_startup_folder_that_is_a_link(folder: &Path) {
    use common::taking::{Scene, asked, config, service};
    use common::{administrator, caller_from};
    use warden_autostart::Entry;
    use warden_ipc::{ClientError, Past};
    use warden_quarantine::{Quarantine, Reason, RestoreOptions};

    let who = "administrator, the Startup folder of the runner's own user";
    let on_the_runner =
        |variable: &str, value: &str| std::env::var(variable).is_ok_and(|said| said == value);
    if !on_the_runner("GITHUB_ACTIONS", "true")
        || !on_the_runner("RUNNER_ENVIRONMENT", "github-hosted")
    {
        say(
            who,
            "a Startup folder that is a link",
            "not asked: it moves the Startup folder of a real user aside, and that is done on \
             CI's runner and nowhere else",
        );
        return;
    }
    let Ok(roaming) = std::env::var("APPDATA") else {
        say(
            who,
            "a Startup folder that is a link",
            "not asked: no APPDATA",
        );
        return;
    };
    let programs = Path::new(&roaming).join(r"Microsoft\Windows\Start Menu\Programs");
    let startup = programs.join("Startup");
    let made_here = !startup.exists();
    if made_here && fs::create_dir_all(&startup).is_err() {
        say(who, "the folder", "is not there and could not be made");
        return;
    }
    let shown = |text: &str| {
        text.replace(folder.to_str().unwrap(), "<trial>")
            .replace(programs.to_str().unwrap(), "<Programs>")
    };
    let shortcut = |at: &Path| {
        tool(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{}'); \
                     $s.TargetPath = 'C:\\Windows\\System32\\cmd.exe'; \
                     $s.Arguments = '/c exit'; $s.Save()",
                    at.display()
                ),
            ],
        )
    };
    let system = warden_autostart::this_system();
    // The shortcuts that the code of phase 5 sees whose path ends in
    // `name`, by their paths.
    let seen = |name: &str| -> Vec<String> {
        system
            .survey()
            .seen
            .iter()
            .filter_map(|seen| match &seen.entry {
                Entry::Shortcut(found) if found.path.ends_with(name) => Some(found.path.clone()),
                _ => None,
            })
            .collect()
    };
    let refusal = |answer: Result<warden_ipc::Returned, ClientError>| match answer {
        Ok(back) => format!("PUT BACK, at {}", shown(&back.path)),
        Err(ClientError::Service { code, message }) => {
            format!("refused: {code:?}: {}", shown(&message))
        }
        Err(other) => format!("{other:?}"),
    };

    // Two shortcuts in the folder as it is: one for each way back.
    let (for_the_service, for_phase_5) = (
        startup.join("WardenTrialA.lnk"),
        startup.join("WardenTrialB.lnk"),
    );
    let (made_a, said_a) = shortcut(&for_the_service);
    let (made_b, said_b) = shortcut(&for_phase_5);
    say(
        who,
        "two shortcuts made in it, which start nothing but a command that ends at once",
        &format!(
            "made: {made_a} and {made_b}{}; the folder was there before: {}; as the code of \
             phase 5 sees them: {:?}",
            if made_a && made_b {
                String::new()
            } else {
                format!(" ({said_a} {said_b})")
            },
            !made_here,
            seen("WardenTrialA.lnk")
                .into_iter()
                .chain(seen("WardenTrialB.lnk"))
                .map(|path| shown(&path))
                .collect::<Vec<_>>()
        ),
    );

    // The service, in this program, takes the first; the quarantine of
    // phase 4 and 5 takes the second by its path.
    let scene = Scene::new();
    let (server, log) = service(&scene, config(), |server| server);
    let mut root = caller_from(&server, administrator("root")).0;
    let taken = asked(&mut root, &for_the_service, Past::default(), None);
    say(
        who,
        "the first shortcut taken by the service's quarantine, for an administrator",
        &match &taken {
            Ok(taken) => format!(
                "taken; where it really was: {}",
                shown(taken.entry.place.as_deref().unwrap_or("not said"))
            ),
            Err(error) => format!("NOT taken: {error:?}"),
        },
    );
    let (quarantine, _) = Quarantine::open(folder.join("quarantine-for-the-startup")).unwrap();
    let by_its_path = quarantine.add(&for_phase_5, Reason::note("the trial"));
    say(
        who,
        "the second shortcut taken by the quarantine of phase 4, by its path",
        &match &by_its_path {
            Ok(_) => "taken".to_owned(),
            Err(error) => format!("NOT taken: {error}"),
        },
    );

    // The link where the folder was.
    let behind = folder.join("behind-the-startup-link");
    fs::create_dir_all(&behind).unwrap();
    match Swapped::make(&startup, &behind) {
        Err(why) => say(
            who,
            "the folder moved aside and a link put where it was",
            &format!("NOT ASKED: {}", shown(&why)),
        ),
        Ok(swapped) => {
            say(
                who,
                "the folder moved aside and a link put where it was",
                "done: the link leads into a folder of the trial's own, which is empty",
            );
            if let Ok(taken) = &taken {
                say(
                    who,
                    "the service's way back of the first shortcut, to where it really was",
                    &refusal(root.quarantine_restore(taken.entry.entry.clone(), None, false)),
                );
                say(
                    who,
                    "what lies behind the link after that",
                    &names_in(&behind),
                );
                say(
                    who,
                    "the same with the word to replace what is there",
                    &refusal(root.quarantine_restore(taken.entry.entry.clone(), None, true)),
                );
                say(
                    who,
                    "what lies behind the link after that",
                    &names_in(&behind),
                );
            }
            if let Ok(entry) = &by_its_path {
                let back = quarantine.restore(&entry.info.id, &RestoreOptions::default());
                say(
                    who,
                    "the way back of the second shortcut by the quarantine of phase 4, by its path",
                    &match back {
                        Ok(_) => format!(
                            "goes; what lies behind the link after that: {}",
                            names_in(&behind)
                        ),
                        Err(error) => format!("refused: {}", shown(&error.to_string())),
                    },
                );
            }
            // A shortcut that lies behind the link, made there by its
            // real place and not through the link.
            let (made, said) = shortcut(&behind.join("WardenTrialC.lnk"));
            let through = startup.join("WardenTrialC.lnk");
            let found = seen("WardenTrialC.lnk");
            say(
                who,
                "a shortcut made behind the link, by its real place: whether the code of phase 5 \
                 sees it among what starts programs",
                &format!(
                    "made: {made}{}; seen: {:?}",
                    if made {
                        String::new()
                    } else {
                        format!(" ({said})")
                    },
                    found.iter().map(|path| shown(path)).collect::<Vec<_>>()
                ),
            );
            let taken_through = asked(&mut root, &through, Past::default(), None);
            say(
                who,
                "that shortcut taken by the service's quarantine, by the path through the link",
                &match &taken_through {
                    Ok(taken) => format!(
                        "taken; what it was called: {}; where it really was, as the entry says \
                         to an administrator: {}; what lies behind the link after that: {}",
                        shown(&taken.entry.path),
                        shown(taken.entry.place.as_deref().unwrap_or("NOT SAID")),
                        names_in(&behind)
                    ),
                    Err(ClientError::Service { code, message }) => {
                        format!("refused: {code:?}: {}", shown(message))
                    }
                    Err(other) => format!("{other:?}"),
                },
            );
            drop(swapped);
        }
    }

    // The link one folder further up: the folder that the Startup
    // folder lies in. Behind it is a folder with the Startup folder's
    // name, so that the rest of the way is there.
    let further = folder.join("behind-the-link-further-up");
    fs::create_dir_all(further.join("Startup")).unwrap();
    match Swapped::make(&programs, &further) {
        Err(why) => say(
            who,
            "the folder above it moved aside and a link put where it was",
            &format!("NOT ASKED: {}", shown(&why)),
        ),
        Ok(swapped) => {
            say(
                who,
                "the folder above it moved aside and a link put where it was",
                "done: behind the link is a folder with the Startup folder's name, empty",
            );
            if let Ok(taken) = &taken {
                say(
                    who,
                    "the service's way back of the first shortcut, to where it really was",
                    &refusal(root.quarantine_restore(taken.entry.entry.clone(), None, false)),
                );
                say(
                    who,
                    "what lies behind that link, in the folder with the Startup folder's name",
                    &names_in(&further.join("Startup")),
                );
            }
            drop(swapped);
        }
    }
    say(
        who,
        "what the service's log has about a link",
        &format!(
            "{} lines",
            log.lock()
                .unwrap()
                .iter()
                .filter(|line| line.contains("a link has the name"))
                .count()
        ),
    );

    // With the folder back: the first shortcut comes back to it, and
    // everything of the trial's goes again.
    if let Ok(taken) = &taken {
        say(
            who,
            "the service's way back of the first shortcut once the folder is a folder again",
            &match root.quarantine_restore(taken.entry.entry.clone(), None, false) {
                Ok(back) => format!("put back at {}", shown(&back.path)),
                Err(error) => format!("NOT put back: {error:?}"),
            },
        );
    }
    for name in ["WardenTrialA.lnk", "WardenTrialB.lnk", "WardenTrialC.lnk"] {
        let _ = fs::remove_file(startup.join(name));
    }
    say(
        who,
        "the Startup folder at the end",
        &format!(
            "holds what it held before the trial: {}",
            !["WardenTrialA.lnk", "WardenTrialB.lnk", "WardenTrialC.lnk"]
                .iter()
                .any(|name| startup.join(name).exists())
        ),
    );
    if made_here {
        let _ = fs::remove_dir(&startup);
    }
}

#[test]
fn what_windows_does_where_the_layout_of_the_quarantine_says_windows_lets() {
    if !switched_on() {
        println!("TRIAL not run here: {SWITCH} does not say that this machine may be changed");
        return;
    }
    let user = second::may_be_made().then(second::User::make);
    let logged_on = user.as_ref().map(second::User::log_on);
    let scratch = Scratch::make(user.as_ref());
    let folder = scratch.0.as_path();
    say("trial", "its folder", &folder.display().to_string());

    // As this program's own user, who has an administrator's rights
    // where the trial runs.
    let own = folder.join("administrator");
    fs::create_dir_all(&own).unwrap();
    a_program_that_runs("administrator", "the disk of Windows", &own, None);
    a_program_that_holds_its_file("administrator", &own, None);
    read_only_and_the_mark("administrator", &own, None);
    a_second_name("administrator", &own);
    from_an_open_folder("administrator", &own);
    a_folder_that_became_a_link(&own);
    told_without_a_name("administrator, the disk of Windows", &own, None);
    two_names_and_a_program_from_each("administrator, the disk of Windows", &own);
    read_only_by_a_second_opening("administrator, the disk of Windows", &own, None);
    a_file_that_a_program_only_reads("administrator, the disk of Windows", &own, None);
    the_removal_with_the_mark_off_first("administrator, the disk of Windows", &own, None);
    a_scan_through_the_service("administrator, the disk of Windows", &own);
    a_startup_folder_that_is_a_link(folder);

    // The same openings with the second user's rights on the thread, on
    // files that the user may change. The programs are started by this
    // program: who started a program does not change what Windows does
    // with its file.
    match (&user, &logged_on) {
        (Some(user), Some(logged_on)) => {
            let theirs = folder.join("second-user");
            fs::create_dir_all(&theirs).unwrap();
            a_program_that_runs(
                "second user's rights on the thread",
                "the disk of Windows",
                &theirs,
                Some(logged_on),
            );
            a_program_that_holds_its_file(
                "second user's rights on the thread",
                &theirs,
                Some(logged_on),
            );
            read_only_and_the_mark(
                "second user's rights on the thread",
                &theirs,
                Some(logged_on),
            );
            told_without_a_name(
                "second user's rights on the thread, the disk of Windows",
                &theirs,
                Some(logged_on),
            );
            read_only_by_a_second_opening(
                "second user's rights on the thread, the disk of Windows",
                &theirs,
                Some(logged_on),
            );
            a_file_that_a_program_only_reads(
                "second user's rights on the thread, the disk of Windows",
                &theirs,
                Some(logged_on),
            );
            the_removal_with_the_mark_off_first(
                "second user's rights on the thread, the disk of Windows",
                &theirs,
                Some(logged_on),
            );
            who_could_delete(folder, user, logged_on);
            made_with_the_users_rights(folder, user, logged_on);
            an_administrators_task_and_service(user, logged_on, folder);
            from_a_program_that_is_the_system(user, folder);
        }
        _ => say(
            "trial",
            "a second user",
            "not made here: the variable for it does not say that one may be",
        ),
    }

    say(
        "administrator",
        "what Windows calls the file system of its own disk",
        &the_file_system(Path::new(&format!(
            r"{}\",
            std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned())
        ))),
    );
    // The two file systems that sticks have, and the one that Windows
    // has for a developer's drive, each on a disk in a file.
    for system in ["fat32", "exfat", "refs"] {
        match Disk::make(folder, system) {
            Ok(disk) => {
                let on_it = disk.root().join("trial");
                fs::create_dir_all(&on_it).unwrap();
                say(
                    "administrator",
                    &format!("a disk with {system}"),
                    &format!(
                        "made, as {}, and Windows calls its file system {}",
                        disk.root().display(),
                        the_file_system(&disk.root())
                    ),
                );
                a_program_that_runs("administrator", system, &on_it, None);
                read_only_and_the_mark(&format!("administrator, {system}"), &on_it, None);
                a_second_name(&format!("administrator, {system}"), &on_it);
                from_an_open_folder(&format!("administrator, {system}"), &on_it);
                told_without_a_name(&format!("administrator, {system}"), &on_it, None);
                two_names_and_a_program_from_each(&format!("administrator, {system}"), &on_it);
                read_only_by_a_second_opening(&format!("administrator, {system}"), &on_it, None);
                a_file_that_a_program_only_reads(&format!("administrator, {system}"), &on_it, None);
                the_removal_with_the_mark_off_first(
                    &format!("administrator, {system}"),
                    &on_it,
                    None,
                );
                a_scan_through_the_service(&format!("administrator, {system}"), &on_it);
            }
            Err(why) => say(
                "administrator",
                &format!("a disk with {system}"),
                &format!("not made: {why}"),
            ),
        }
    }
    for system in ["fat32", "exfat"] {
        a_schedule_on_a_disk(folder, system);
    }
    // A disc, as an image that Windows shows in a drive. Nothing can be
    // written there, so the tree is made before, and only the scans
    // are asked for.
    let for_a_disc = folder.join("for-a-disc");
    common::tree(&for_a_disc.join("scanned"), 5, 2);
    for (name, systems) in [("udf", 4), ("iso9660-and-joliet", 3)] {
        match Disc::make(folder, &for_a_disc, name, systems) {
            Ok(disc) => {
                say(
                    "administrator",
                    &format!("the image of a disc with {name}"),
                    &format!(
                        "shown as {}, and Windows calls its file system {}",
                        disc.root().display(),
                        the_file_system(&disc.root())
                    ),
                );
                the_scans(
                    &format!("administrator, a disc with {name}"),
                    &disc.root().join("scanned"),
                );
                a_medium_that_can_only_be_read(
                    &format!("administrator, a disc with {name}"),
                    &disc.root().join("scanned"),
                );
            }
            Err(why) => say(
                "administrator",
                &format!("the image of a disc with {name}"),
                &format!("not made: {why}"),
            ),
        }
    }
    drop(logged_on);
    drop(user);
}
