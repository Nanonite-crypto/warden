//! The two folders of an installed service: one for its programs, one
//! for what it keeps.
//!
//! Both are the service's own only if nobody but the system and the
//! administrators can change what is in them. What the service reads
//! from the first it reads with the system's rights, and what it writes
//! into the second it writes with them: a user who could put a file
//! there, or a link in place of one, would have the service read or
//! write for him.
//!
//! The folder for programs is in a place where only administrators can
//! make folders. The one for the state is not: the folder that Windows
//! has for the data of programs lets every user make a folder in it,
//! and whoever makes one owns it. So a folder is made here with its
//! access rights in the same step, which fails if a folder of the name
//! is there. And a folder that is there is looked at before it is used:
//! who owns it, and who its access rights let do what. One that
//! somebody else made first is not used.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, LocalFree, S_OK};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, READ_CONTROL,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath,
};
use windows_sys::core::GUID;

use super::{COMMAND_LINE_PROGRAM, LOG_FILE, RULES_FILE, SERVICE_PROGRAM, SIGDB_FILE};
use crate::win::{Descriptor, text_at, wide_path};

/// The name of Warden's folder in the folder for programs and in the
/// folder for their data.
const FOLDER: &str = "Warden";

/// Access rights for the folder of the state, in the notation Windows
/// has for them: it belongs to the administrators (`O:BA`), nothing is
/// added to its list from the folder above (`D:P`), and the list gives
/// everything (`FA`) to the system (`SY`) and to the administrators
/// (`BA`), for the folder and for what is made in it (`OICI`).
const STATE_ACCESS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The same for the folder of the programs, with one entry more: the
/// users of the computer (`BU`) may read and run what is in it, which
/// is the number below.
const PROGRAMS_ACCESS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// To read and to run, and nothing that changes anything: the number in
/// [`PROGRAMS_ACCESS`].
const READ_AND_RUN: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

/// The kind of an entry in an access list that allows something. The
/// only kind that this program writes.
const ALLOWS: u8 = 0;

/// Which of the two folders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// For the programs: users may read and run.
    Programs,
    /// For the state: closed to users.
    State,
}

impl Kind {
    fn access(self) -> &'static str {
        match self {
            Self::Programs => PROGRAMS_ACCESS,
            Self::State => STATE_ACCESS,
        }
    }
}

/// Where the files of an installed service are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The folder of the programs, and of a rule bundle and a signature
    /// database if there are any.
    pub programs: PathBuf,
    /// The folder of what the service keeps: its log, its settings, the
    /// record of who changed them and the history of its scans.
    pub state: PathBuf,
}

impl Layout {
    /// Where an installation on this computer has its files: under the
    /// folder that Windows has for programs, and under the one it has
    /// for their data.
    ///
    /// # Errors
    ///
    /// If Windows does not say where those are.
    pub fn of_this_computer() -> io::Result<Self> {
        Ok(Self {
            programs: known(&FOLDERID_ProgramFiles)?.join(FOLDER),
            state: known(&FOLDERID_ProgramData)?.join(FOLDER),
        })
    }

    /// The same for the program that is running: its programs are where
    /// it is itself.
    ///
    /// # Errors
    ///
    /// If Windows does not say where the program or the folder for data
    /// is.
    pub fn of_this_program() -> io::Result<Self> {
        let program = std::env::current_exe()?;
        let programs = program
            .parent()
            .ok_or_else(|| io::Error::other("the program is in no folder"))?
            .to_path_buf();
        Ok(Self {
            programs,
            state: known(&FOLDERID_ProgramData)?.join(FOLDER),
        })
    }

    /// The service's program.
    #[must_use]
    pub fn service_program(&self) -> PathBuf {
        self.programs.join(SERVICE_PROGRAM)
    }

    /// The command line.
    #[must_use]
    pub fn command_line(&self) -> PathBuf {
        self.programs.join(COMMAND_LINE_PROGRAM)
    }

    /// Where a rule bundle is, if there is one.
    #[must_use]
    pub fn rules(&self) -> PathBuf {
        self.programs.join(RULES_FILE)
    }

    /// Where a signature database is, if there is one.
    #[must_use]
    pub fn sigdb(&self) -> PathBuf {
        self.programs.join(SIGDB_FILE)
    }

    /// The service's log.
    #[must_use]
    pub fn log(&self) -> PathBuf {
        self.state.join(LOG_FILE)
    }

    /// The log before the current one.
    #[must_use]
    pub fn log_before(&self) -> PathBuf {
        self.state.join(format!("{LOG_FILE}.1"))
    }
}

/// One of the folders that Windows has a fixed place for.
fn known(folder: &GUID) -> io::Result<PathBuf> {
    let mut path: *mut u16 = ptr::null_mut();
    // SAFETY: `folder` names a folder that every Windows has. No flags,
    // and no token: the folder is the computer's and not a user's.
    // `path` is a place for one pointer, which the function fills in
    // with memory that is given back below, also if it fails.
    let status = unsafe { SHGetKnownFolderPath(folder, 0, ptr::null_mut(), &raw mut path) };
    let found = if status == S_OK && !path.is_null() {
        let mut length = 0;
        // SAFETY: the function succeeded, so `path` points to 16-bit
        // units that end in a zero, and the loop reads no further.
        while unsafe { *path.add(length) } != 0 {
            length += 1;
        }
        // SAFETY: the `length` units before the zero were just read one
        // by one.
        let units = unsafe { std::slice::from_raw_parts(path, length) };
        Ok(PathBuf::from(std::ffi::OsString::from_wide(units)))
    } else {
        Err(io::Error::other(format!(
            "Windows does not say where one of its folders is (result {status:#010x})"
        )))
    };
    // SAFETY: the pointer is null or came from the function above, whose
    // memory is given back with this function, once.
    unsafe { CoTaskMemFree(path.cast::<c_void>()) };
    found
}

/// Makes the folder at `path` with the access rights of its kind, or,
/// if a folder is there, makes sure that it has them.
///
/// The folder is made with its access rights in one step. Made first
/// and closed afterwards, it would be open for a moment.
///
/// # Errors
///
/// If the folder cannot be made, or one is there that others than the
/// system and the administrators own or can change: the error says
/// which and why.
pub(super) fn make_closed(path: &Path, kind: Kind) -> io::Result<()> {
    let access = Descriptor::from_text(kind.access())?;
    let attributes = SECURITY_ATTRIBUTES {
        // The size of the structure, which is a few bytes.
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: access.as_ptr(),
        bInheritHandle: 0,
    };
    let name = wide_path(path);
    // SAFETY: `name` ends in a zero and `attributes` points to a
    // descriptor that lives to the end of this function; both live
    // through the call, and the function keeps neither pointer.
    let made = unsafe { CreateDirectoryW(name.as_ptr(), &raw const attributes) };
    if made != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error().map(i32::cast_unsigned) != Some(ERROR_ALREADY_EXISTS) {
        return Err(error);
    }
    match examine(path, kind)? {
        Ok(()) => Ok(()),
        Err(why) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is there already and is not Warden's to use: {why}. An administrator has to \
                 look at it and remove it",
                path.display()
            ),
        )),
    }
}

/// Looks at the folder at `path`: whether it is a folder of the kind
/// that [`make_closed`] makes. The inner error says why not.
///
/// The folder is opened once and everything is asked of what was
/// opened, so that the answers are about one and the same thing.
///
/// # Errors
///
/// If the folder cannot be opened or asked.
pub(super) fn examine(path: &Path, kind: Kind) -> io::Result<Result<(), String>> {
    look_at(path, kind, true)
}

/// The same look at a file in such a folder.
///
/// The access rights of a folder say who may put a file into it, and
/// not who may write to a file that is in it: a file has rights of its
/// own. One that was moved into the folder brought them along from
/// where it was, and one that was written over kept what it had. So a
/// file that the service is to read with the system's rights is looked
/// at as well, by the same rule: the system or the administrators own
/// it, and nobody else can change it.
///
/// # Errors
///
/// If the file cannot be opened or asked.
pub(super) fn examine_file(path: &Path, kind: Kind) -> io::Result<Result<(), String>> {
    look_at(path, kind, false)
}

fn look_at(path: &Path, kind: Kind, a_folder: bool) -> io::Result<Result<(), String>> {
    // Opened as what it is: a link is not followed, and a folder can be
    // opened at all only when that is asked for.
    let folder = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let attributes = folder.metadata()?.file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(Err("it is a link to somewhere else".to_owned()));
    }
    let is_a_folder = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    if a_folder && !is_a_folder {
        return Ok(Err("it is not a folder".to_owned()));
    }
    if !a_folder && is_a_folder {
        return Ok(Err("it is a folder and not a file".to_owned()));
    }

    let mut owner: PSID = ptr::null_mut();
    let mut list: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is open for as long as `folder` lives. The
    // owner and the access list are asked for, so the pointers for the
    // group and the other list may be null. `owner`, `list` and
    // `descriptor` are each a place for one pointer, which the function
    // fills in on success.
    let status = unsafe {
        GetSecurityInfo(
            folder.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            &raw mut list,
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    // The owner and the list are pointers into this memory, which lives
    // to the end of the function.
    let _descriptor = Local(descriptor);

    if owner.is_null() {
        return Ok(Err("Windows names no owner for it".to_owned()));
    }
    if !is(owner, WinLocalSystemSid) && !is(owner, WinBuiltinAdministratorsSid) {
        return Ok(Err(format!(
            "it belongs to {}, and not to the system or the administrators",
            written(owner)
        )));
    }
    if list.is_null() {
        return Ok(Err(
            "it has no list of access rights, which lets everybody do everything".to_owned(),
        ));
    }

    let mut size = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `list` points to the access list inside the descriptor
    // above. `size` is writable for the length that is given with it,
    // which is what this question is answered with.
    let asked = unsafe {
        GetAclInformation(
            list,
            (&raw mut size).cast::<c_void>(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    for index in 0..size.AceCount {
        let mut entry: *mut c_void = ptr::null_mut();
        // SAFETY: `list` is the access list above and `index` is below
        // the number of its entries. `entry` is a place for one
        // pointer, which the function fills in on success.
        if unsafe { GetAce(list, index, &raw mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the function succeeded, so `entry` points to an entry
        // of the list, and every entry begins with this header.
        let header = unsafe { entry.cast::<ACE_HEADER>().read_unaligned() };
        if header.AceType != ALLOWS || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
        {
            return Ok(Err(format!(
                "its access rights have an entry of a kind that Warden does not write (kind {})",
                header.AceType
            )));
        }
        let allowed = entry.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: the entry is of the kind that has this layout, and is
        // at least as long as it: both were checked above.
        let rights = unsafe { (&raw const (*allowed).Mask).read_unaligned() };
        // SAFETY: as above. In an entry of this kind, the user or group
        // that it is for begins where this field is.
        let whom: PSID = unsafe { (&raw mut (*allowed).SidStart).cast::<c_void>() };
        let in_full = is(whom, WinLocalSystemSid) || is(whom, WinBuiltinAdministratorsSid);
        let to_read_and_run =
            kind == Kind::Programs && is(whom, WinBuiltinUsersSid) && rights & !READ_AND_RUN == 0;
        if !in_full && !to_read_and_run {
            return Ok(Err(format!(
                "its access rights give {} the rights {rights:#x}",
                written(whom)
            )));
        }
    }
    Ok(Ok(()))
}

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

/// Whether `whom` is the user or group that every Windows has under
/// this name.
fn is(whom: PSID, known: WELL_KNOWN_SID_TYPE) -> bool {
    // SAFETY: `whom` points to a user or group in memory that the
    // caller keeps for the length of the call.
    unsafe { IsWellKnownSid(whom, known) != 0 }
}

/// A user or group in the form that Windows writes one in.
fn written(whom: PSID) -> String {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `whom` points to a user or group in memory that the caller
    // keeps for the length of the call. `text` is a place for one
    // pointer, which the function fills in on success.
    if unsafe { ConvertSidToStringSidW(whom, &raw mut text) } == 0 {
        return "somebody whom Windows cannot write down".to_owned();
    }
    let _text = Local(text.cast::<c_void>());
    // SAFETY: the function succeeded, so `text` points to 16-bit units
    // that end in a zero, in memory that is given back only when
    // `_text` is dropped.
    unsafe { text_at(text) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_access_rights_are_ones_that_windows_can_read() {
        for kind in [Kind::Programs, Kind::State] {
            Descriptor::from_text(kind.access()).expect("access rights that Windows can read");
        }
        // The number in the text is the two rights and nothing else.
        assert!(PROGRAMS_ACCESS.contains(&format!("(A;OICI;{READ_AND_RUN:#x};;;BU)")));
        // What would let a user change something, and must not be in
        // it: to write, to add, to delete, to change the access rights
        // or the owner.
        const CHANGES: u32 =
            0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x0100 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000;
        assert_eq!(READ_AND_RUN & CHANGES, 0);
    }

    #[test]
    fn windows_says_where_its_two_folders_are() {
        let layout = Layout::of_this_computer().expect("the folders of this computer");
        assert!(layout.programs.is_absolute() && layout.programs.ends_with(FOLDER));
        assert!(layout.state.is_absolute() && layout.state.ends_with(FOLDER));
        assert_ne!(layout.programs, layout.state);
        assert!(layout.log().starts_with(&layout.state));
        assert!(layout.service_program().starts_with(&layout.programs));
    }

    #[test]
    fn a_folder_that_is_made_here_is_one_that_is_taken_and_any_other_is_not() {
        // In a temporary folder, which is the user's own: nothing of the
        // computer's is touched. Making a folder that belongs to the
        // administrators takes an administrator's rights, so without
        // them this test has only its second half.
        let dir = tempfile::tempdir().expect("a temporary folder");
        if crate::listen::asks_as_an_administrator().expect("this program's own rights") {
            for (kind, name) in [(Kind::State, "state"), (Kind::Programs, "programs")] {
                let made = dir.path().join(name);
                make_closed(&made, kind).expect("a folder with its access rights");
                assert_eq!(examine(&made, kind).expect("a look at it"), Ok(()));
                // A second time it is there, and it is taken.
                make_closed(&made, kind).expect("the folder that is there");
            }
            // A folder for programs is not closed enough for the state:
            // users may read it.
            let why = examine(&dir.path().join("programs"), Kind::State)
                .expect("a look at it")
                .expect_err("users may read it");
            assert!(why.contains("S-1-5-32-545"), "{why}");
        }

        // A folder that was made the ordinary way has the rights that
        // its place gives it: in a user's temporary folder, that user's.
        // It is nobody's to use as the service's.
        let ordinary = dir.path().join("ordinary");
        std::fs::create_dir(&ordinary).expect("a folder");
        for kind in [Kind::State, Kind::Programs] {
            let why = examine(&ordinary, kind)
                .expect("a look at it")
                .expect_err("an ordinary folder");
            println!("an ordinary folder is not taken: {why}");
            let refused = make_closed(&ordinary, kind).expect_err("an ordinary folder");
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
            assert!(refused.to_string().contains("is not Warden's to use"));
        }

        // A file of the name is not a folder.
        let file = dir.path().join("file");
        std::fs::write(&file, b"").expect("a file");
        let why = examine(&file, Kind::State).expect("a look at it");
        assert!(why.is_err());
    }
}
