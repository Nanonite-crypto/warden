//! Taking a file, on Windows.
//!
//! What the calls here do was not taken from a description. A trial
//! asked Windows, on four file systems and with two kinds of rights,
//! and the service's documents have every line of what it said. What
//! follows from the answers about the removal is decided in
//! [`removal`], in plain code, and this module is the calls.
//!
//! # The opening
//!
//! The folder of the caller's path is opened by that path, links on
//! the way gone through: it is the caller's path. Then the file by its
//! one name from the open folder, in one call, told to go through no
//! link and to open nothing that is a folder, for reading and for
//! deleting, shared for reading alone. That is the way a scan opens a
//! file that it reads, and for the same reason: a link under the name
//! is refused before anything behind it is spoken to, and a file that
//! Windows keeps in another form, compressed for one, is read as its
//! content. An opening "as what it is" tells the parts of Windows that
//! put a file's content together to stay out of the way, and the
//! quarantine must hold the file's content and nothing else.
//!
//! Between the two openings the folder is asked what the file could
//! not be asked before it is open: whether it is on this computer, and
//! whether its volume can be written to at all. A medium that can only
//! be read refuses the opening for deleting with the answer that it
//! has for missing rights, so the volume is asked first.
//!
//! Both openings are made with the caller's rights on, and so is every
//! later one: the stream beside the content, the second opening for
//! the read-only mark, a folder that another name of the file lies in.
//! Everything else is a question to a handle, and is asked with the
//! service's own.
//!
//! # A program that holds the file
//!
//! No opening here waits for a program that holds what is opened, and
//! each is told so in the call. The removal cannot be told: a program
//! can hold the file in a way that has Windows ask it before the file
//! goes, and the opening above does not end such a hold, because that
//! program may go on reading. Windows then waits in the removal for
//! the program's answer, with no limit of its own. So the removal is
//! made with a watch beside it that has it given up after the time
//! that the service waits: see the module beside this one. The file
//! is where it was then, and it is a file in use.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr;
use std::sync::Arc;

use warden_engine::Rights;
use warden_engine::rights;
use warden_engine::tree::content_is_elsewhere;
use warden_quarantine::KeptWith;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE,
    FILE_SYNCHRONOUS_IO_NONALERT, FileHardLinkInformation, FileProcessIdsUsingFileInformation,
    NtQueryInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, HANDLE, INVALID_HANDLE_VALUE,
    OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_ACCESS_DENIED, STATUS_DELETE_PENDING,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_MEDIA_WRITE_PROTECTED, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_OPLOCK_BREAK_IN_PROGRESS,
    STATUS_REPARSE_POINT_ENCOUNTERED, STATUS_SHARING_VIOLATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES,
    FileBasicInfo, FileDispositionInfo, FileDispositionInfoEx, FileIdType, GetDiskFreeSpaceExW,
    GetFileInformationByHandle, GetFileType, OpenFileById, READ_CONTROL, ReOpenFile, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::waiting::{not_waiting, was_given_up};
use super::{
    ON_THE_WAY, as_a_place, for_a_start, in_the_layer_below, in_the_layer_below_sharing, in_words,
    is_one_name, name_of, on_a_device_of_another_computer, reached_over_a_network, volume_of,
    what_it_is, written_of,
};
use crate::quarantine::removal::{self, Handle, Said, Why};
use crate::quarantine::{Held, NotGone, NotHeld, Removed, Room, Takes};
use crate::win::wide_path;

/// What the file is opened for, in its one opening: to be read, to be
/// removed, and to be asked what it is and who may do what with it.
const TO_TAKE: u32 = DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

/// What a volume says of itself with these bits: that it can only be
/// read, that it keeps an owner and access rights for a file, that a
/// file can have streams beside its content, and that it has the newer
/// way to remove a file.
pub(super) const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;
const FILE_NAMED_STREAMS: u32 = 0x0004_0000;
const FILE_SUPPORTS_POSIX_UNLINK_RENAME: u32 = 0x0000_0400;

/// The stream beside a file's content in which Windows keeps the mark
/// of a file from the internet, as it is named from the file itself.
const ZONE: &str = ":Zone.Identifier";

/// More than any such mark that Windows writes has. A stream of that
/// name that is larger was not written by Windows.
const ZONE_BYTES: u64 = 64 * 1024;

/// The newer way to remove, with its three flags together: see
/// [`removal`].
const ALL_THREE: u32 = FILE_DISPOSITION_FLAG_DELETE
    | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
    | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE
    | FILE_DISPOSITION_FLAG_FORCE_IMAGE_SECTION_CHECK;

/// Windows' own side of taking a file.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::places) struct Taking;

/// A file that is held to be taken.
struct HeldFile {
    file: File,
    /// What the volume says of itself, and what its file system is
    /// called: asked of the folder that the file was opened from,
    /// before the file was.
    flags: u32,
    file_system: String,
    rights: Option<Arc<dyn Rights>>,
}

/// An error that says that another program has what was to be read:
/// the kind by which whoever asked tells "in use" from "failed".
fn busy(error: &io::Error) -> io::Error {
    io::Error::new(io::ErrorKind::ResourceBusy, error.to_string())
}

/// What is said of something that another program holds back.
pub(super) fn held_back() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "another program holds it back, and the service does not wait for that",
    )
}

impl Takes for Taking {
    fn open(&self, path: &Path, rights: Option<Arc<dyn Rights>>) -> Result<Box<dyn Held>, NotHeld> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(NotHeld::Other("no file: the path ends in no name"));
        };
        let name: Vec<u16> = name.encode_wide().collect();
        if is_one_name(&name).is_err() {
            return Err(NotHeld::Failed(io::Error::new(
                io::ErrorKind::InvalidInput,
                "what is to be taken is not one name in a folder",
            )));
        }
        let way = for_a_start(parent).map_err(NotHeld::Failed)?;

        // The folder, by the caller's path and as the caller. Not with
        // the word for a program that may back files up, and the
        // caller's own names for drives are the ones that count.
        let folder = rights::with(rights.as_deref(), || {
            in_the_layer_below(
                ptr::null_mut(),
                &way,
                ON_THE_WAY,
                FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
                OBJ_CASE_INSENSITIVE,
            )
        })
        .map_err(NotHeld::Rights)?;
        let folder = match folder {
            Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => return Err(NotHeld::InUse(held_back())),
            Ok((folder, _)) => folder,
            Err(
                STATUS_OBJECT_NAME_NOT_FOUND
                | STATUS_OBJECT_PATH_NOT_FOUND
                | STATUS_NOT_A_DIRECTORY,
            ) => return Err(NotHeld::NotThere),
            Err(STATUS_ACCESS_DENIED) => {
                return Err(NotHeld::NotAllowed(in_words(STATUS_ACCESS_DENIED)));
            }
            Err(status) => return Err(NotHeld::Failed(in_words(status))),
        };
        let asked = folder.as_raw_handle();
        // What a link on the way led to is asked what it is before
        // anything is opened from it.
        // SAFETY: the handle is open for as long as `folder` lives.
        if unsafe { GetFileType(asked) } != FILE_TYPE_DISK {
            return Err(NotHeld::Other("a pipe or a device"));
        }
        if on_a_device_of_another_computer(asked).map_err(NotHeld::Failed)?
            || reached_over_a_network(asked).map_err(NotHeld::Failed)?
        {
            return Err(NotHeld::OnAnotherComputer);
        }
        let (flags, file_system) = volume_of(asked).map_err(NotHeld::Failed)?;
        if flags & FILE_READ_ONLY_VOLUME != 0 {
            return Err(NotHeld::ReadOnlyMedium);
        }

        // The file, by its one name from the folder that is open, as
        // the caller: once, for reading and for deleting, and so that
        // nobody else can write to it meanwhile. No link is gone
        // through, and it is not opened as what it is.
        let opened = rights::with(rights.as_deref(), || {
            in_the_layer_below_sharing(
                asked,
                &name,
                TO_TAKE,
                FILE_SHARE_READ,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
                OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            )
        })
        .map_err(NotHeld::Rights)?;
        let file = match opened {
            Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => return Err(NotHeld::InUse(held_back())),
            Ok((file, _)) => file,
            Err(
                STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_DELETE_PENDING,
            ) => return Err(NotHeld::NotThere),
            Err(STATUS_REPARSE_POINT_ENCOUNTERED) => return Err(NotHeld::Link),
            Err(STATUS_FILE_IS_A_DIRECTORY) => return Err(NotHeld::Other("a folder")),
            Err(STATUS_ACCESS_DENIED) => {
                return Err(NotHeld::NotAllowed(in_words(STATUS_ACCESS_DENIED)));
            }
            Err(STATUS_SHARING_VIOLATION) => {
                return Err(NotHeld::InUse(in_words(STATUS_SHARING_VIOLATION)));
            }
            Err(STATUS_MEDIA_WRITE_PROTECTED) => return Err(NotHeld::ReadOnlyMedium),
            Err(status) => return Err(NotHeld::Failed(in_words(status))),
        };
        // And what was opened is asked what it is before anything is
        // read through it.
        // SAFETY: the handle is open for as long as `file` lives.
        if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
            return Err(NotHeld::Other("a pipe or a device"));
        }
        let (attributes, _) = what_it_is(file.as_raw_handle()).map_err(NotHeld::Failed)?;
        if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(NotHeld::Other("a folder"));
        }
        if content_is_elsewhere(attributes) {
            return Err(NotHeld::Elsewhere);
        }
        Ok(Box::new(HeldFile {
            file,
            flags,
            file_system,
            rights,
        }))
    }
}

/// The attributes of an open file, asked the way that every file
/// system answers.
pub(super) fn attributes_of(file: &File) -> io::Result<u32> {
    let mut about = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open for as long as `file` lives, and
    // `about` is a place for what the function writes.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut about) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(about.dwFileAttributes)
}

/// Sets something of an open file through its handle: `what` is the
/// structure of the class that `class` names.
pub(super) fn set<T>(file: &File, class: i32, what: &T) -> io::Result<()> {
    // SAFETY: the handle is open for as long as `file` lives. `what`
    // is a structure of the class that is named, readable for its own
    // size, which is the length that is given.
    let done = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            class,
            ptr::from_ref(what).cast::<c_void>(),
            size_of::<T>() as u32,
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets on an open file what Windows first asks a program about that
/// holds the file in the way for that: its removal, or its length.
/// Like [`set`], and given up when such a program has not let go after
/// the time that the service waits. The error is then the one that
/// [`was_given_up`] knows, and nothing was set.
pub(super) fn set_and_do_not_wait<T>(file: &File, class: i32, what: &T) -> io::Result<()> {
    not_waiting(file, || set(file, class, what))?
}

/// What Windows said to a removal that it did not set.
fn said(error: io::Error) -> Said {
    if was_given_up(&error) {
        return Said::NotLetGo;
    }
    match error.raw_os_error().map(i32::cast_unsigned) {
        Some(ERROR_ACCESS_DENIED) => Said::Refused,
        Some(ERROR_INVALID_PARAMETER) => Said::NotKnown,
        _ => Said::Other(error),
    }
}

/// The names of an open file, as Windows gives them of the handle: for
/// each the number of the folder that it lies in, and the name there.
fn links_of(handle: HANDLE) -> io::Result<Vec<(i64, Vec<u16>)>> {
    // In words of eight bytes, so that the numbers in the answer lie
    // where such numbers may.
    let mut room = vec![0_u64; 8 * 1024];
    let mut how_it_went = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open for as long as the caller's file
    // lives. `room` is writable for the length that is given, and
    // `how_it_went` is a place for what the function writes.
    let status = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut how_it_went,
            room.as_mut_ptr().cast::<c_void>(),
            (room.len() * size_of::<u64>()) as u32,
            FileHardLinkInformation,
        )
    };
    if status < 0 {
        return Err(in_words(status));
    }
    let bytes: Vec<u8> = room.iter().flat_map(|word| word.to_ne_bytes()).collect();
    let not_whole = || io::Error::other("Windows' list of the file's names is not whole");
    let number = |at: usize| -> io::Result<u32> {
        let four: [u8; 4] = bytes
            .get(at..at + 4)
            .and_then(|four| four.try_into().ok())
            .ok_or_else(not_whole)?;
        Ok(u32::from_ne_bytes(four))
    };
    // How many bytes the whole list needs, then how many names came,
    // then the first of them.
    let names = number(4)?;
    let mut links = Vec::new();
    let mut at = 8_usize;
    for _ in 0..names {
        // Each: where the next begins, the folder's number, how many
        // units the name has, and the name.
        let next = number(at)? as usize;
        let folder: [u8; 8] = bytes
            .get(at + 8..at + 16)
            .and_then(|eight| eight.try_into().ok())
            .ok_or_else(not_whole)?;
        let units = number(at + 16)? as usize;
        let name: Vec<u16> = bytes
            .get(at + 20..at + 20 + units * 2)
            .ok_or_else(not_whole)?
            .chunks_exact(2)
            .map(|two| u16::from_ne_bytes([two[0], two[1]]))
            .collect();
        links.push((i64::from_ne_bytes(folder), name));
        if next == 0 {
            break;
        }
        at += next;
    }
    Ok(links)
}

/// Opens the folder with the number `number` on the volume that `beside`
/// is on, to be asked where it is and for nothing else.
fn folder_by_number(beside: HANDLE, number: i64) -> io::Result<File> {
    let which = FILE_ID_DESCRIPTOR {
        dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: number },
    };
    // SAFETY: `beside` is open for as long as the caller's file lives,
    // and `which` lives through the call. No security attributes are
    // given. The word for a program that may back files up is what
    // lets a folder be opened at all; it opens nothing more for a
    // caller that has not switched that right on.
    let handle = unsafe {
        OpenFileById(
            beside,
            &raw const which,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is an open handle that
    // nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

impl HeldFile {
    /// The mark that Windows keeps with a file from the internet, read
    /// from the file's own handle. None if the file has none.
    fn zone(&self) -> io::Result<Option<Vec<u8>>> {
        let name: Vec<u16> = ZONE.encode_utf16().collect();
        // A second opening, from the first and by no path. It has to
        // share deleting, because the first holds the right to delete;
        // the first goes on sharing reading alone.
        //
        // And it does not wait, like the two before it. A program can
        // hold this stream alone in a way that has Windows ask it
        // before anybody else gets the stream, and the file's own
        // opening does not touch that: a review tried it, and without
        // the word for not waiting this opening stood still for as
        // long as the program liked, with the file held against
        // everybody and a thread of the service with it.
        let opened = rights::with(self.rights.as_deref(), || {
            in_the_layer_below_sharing(
                self.file.as_raw_handle(),
                &name,
                FILE_READ_DATA | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_DELETE,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
                OBJ_CASE_INSENSITIVE,
            )
        })?;
        let stream = match opened {
            // Windows opened it and is still asking whoever holds it:
            // nothing is read through that, and it is closed again.
            Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => return Err(busy(&held_back())),
            Ok((stream, _)) => stream,
            Err(STATUS_OBJECT_NAME_NOT_FOUND) => return Ok(None),
            Err(STATUS_SHARING_VIOLATION) => {
                return Err(busy(&in_words(STATUS_SHARING_VIOLATION)));
            }
            Err(status) => return Err(in_words(status)),
        };
        let mut content = Vec::new();
        stream.take(ZONE_BYTES + 1).read_to_end(&mut content)?;
        if content.len() as u64 > ZONE_BYTES {
            return Err(io::Error::other(
                "the stream in which Windows marks a file from the internet is larger than \
                 any that Windows writes",
            ));
        }
        Ok(Some(content))
    }
}

impl Held for HeldFile {
    fn file(&self) -> &File {
        &self.file
    }

    fn kept_with(&self) -> io::Result<(KeptWith, Vec<String>)> {
        let mut notes = Vec::new();
        // A mark that is there and cannot be read is no file without a
        // mark: one that came back without it would be a file that
        // Windows trusts more than before.
        let zone = if self.flags & FILE_NAMED_STREAMS == 0 {
            notes.push(format!(
                "its file system ({}) keeps no mark of where a file came from, so none was \
                 there to keep",
                self.file_system
            ));
            None
        } else {
            self.zone().map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "the mark that Windows keeps with a file from the internet could not \
                         be read: {error}"
                    ),
                )
            })?
        };
        let mut kept = KeptWith::of_open(&self.file, zone.as_deref())?;
        if self.flags & FILE_PERSISTENT_ACLS == 0 {
            notes.push(format!(
                "its file system ({}) keeps no owner and no access rights for a file, so none \
                 were there to keep",
                self.file_system
            ));
            // What Windows makes up for such a file is not the file's.
            if let Some(windows) = &mut kept.windows {
                windows.security_descriptor = None;
            }
        }
        Ok((kept, notes))
    }

    fn other_names(&self) -> io::Result<Vec<String>> {
        let handle = self.file.as_raw_handle();
        // The name that was given, as Windows writes where the open
        // file is: it is the one that is not another.
        let own = written_of(&as_a_place(&name_of(handle)?)?);
        let mut own_passed = false;
        let mut others = Vec::new();
        for (folder, name) in links_of(handle)? {
            let name = String::from_utf16_lossy(&name);
            // The folder that the name lies in, opened by its number
            // and as the caller: an administrator, or this is not
            // asked.
            let lies_in =
                rights::with(self.rights.as_deref(), || folder_by_number(handle, folder))?
                    .and_then(|folder| name_of(folder.as_raw_handle()))
                    .and_then(|folder| as_a_place(&folder));
            let written = match lies_in {
                Ok(folder) => written_of(&folder.of(&name)),
                Err(error) => {
                    others.push(format!(
                        "\"{name}\" in a folder that could not be asked where it is ({error})"
                    ));
                    continue;
                }
            };
            if !own_passed && written == own {
                own_passed = true;
                continue;
            }
            others.push(written);
        }
        Ok(others)
    }

    fn remove(&self) -> Result<Removed, NotGone> {
        removal::remove(&mut OnHandle(self)).map_err(|left| NotGone {
            in_use: matches!(left.why, Why::InUse(_) | Why::NotLetGo(_)),
            why: left.to_string(),
        })
    }
}

/// The held file as the removal asks it: each answer is one call on
/// the file's handle.
struct OnHandle<'a>(&'a HeldFile);

impl Handle for OnHandle<'_> {
    fn has_the_newer_way(&self) -> io::Result<bool> {
        // As the volume said when the file was opened: the file was
        // opened by one name from a folder of that volume, through no
        // link.
        Ok(self.0.flags & FILE_SUPPORTS_POSIX_UNLINK_RENAME != 0)
    }

    fn remove_the_newer_way(&mut self) -> Result<(), Said> {
        let how = FILE_DISPOSITION_INFO_EX { Flags: ALL_THREE };
        set_and_do_not_wait(&self.0.file, FileDispositionInfoEx, &how).map_err(said)
    }

    fn is_read_only(&self) -> io::Result<bool> {
        Ok(attributes_of(&self.0.file)? & FILE_ATTRIBUTE_READONLY != 0)
    }

    fn set_read_only(&mut self, on: bool) -> io::Result<()> {
        let now = attributes_of(&self.0.file)?;
        let mut wanted = if on {
            now | FILE_ATTRIBUTE_READONLY
        } else {
            now & !FILE_ATTRIBUTE_READONLY
        };
        // No attribute at all is said with a word of its own: a nought
        // would mean "as it is".
        if wanted == 0 {
            wanted = FILE_ATTRIBUTE_NORMAL;
        }
        // A second opening from the first, for the right to change
        // attributes, as the caller, and closed again when this ends.
        let again = rights::with(self.0.rights.as_deref(), || {
            // SAFETY: the handle is open for as long as the held file
            // lives. A handle comes back, or the value for none.
            let handle = unsafe {
                ReOpenFile(
                    self.0.file.as_raw_handle(),
                    FILE_WRITE_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_DELETE,
                    0,
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the call succeeded, so this is an open handle
            // that nothing else owns.
            Ok(unsafe { File::from_raw_handle(handle) })
        })??;
        // Times of nought are left as they are.
        let how = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: wanted,
        };
        set(&again, FileBasicInfo, &how)
    }

    fn set_the_usual_removal(&mut self, remove: bool) -> Result<(), Said> {
        let how = FILE_DISPOSITION_INFO { DeleteFile: remove };
        set_and_do_not_wait(&self.0.file, FileDispositionInfo, &how).map_err(said)
    }

    fn programs_that_have_it(&self) -> io::Result<Vec<u32>> {
        programs_that_have(&self.0.file)
    }
}

/// The programs that Windows names as having `file`, by the numbers
/// that it gives them. The opening through which it is asked does not
/// count: a program that has the file open in that one way is not
/// among them, and one that has it open a second time is. Nothing is
/// changed by the question, and nobody is kept from the file by it.
///
/// Microsoft does not write this question down. What it answered was
/// asked of Windows by the trial, on four file systems.
///
/// # Errors
///
/// If Windows does not answer. That is no answer, and never "nobody".
pub(super) fn programs_that_have(file: &File) -> io::Result<Vec<u32>> {
    // A number of how many, and then so many numbers, each a word.
    let mut room = vec![0_usize; 512];
    let mut how_it_went = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open for as long as `file` is borrowed.
    // `room` is writable for the length that is given, and
    // `how_it_went` is a place for what the function writes.
    let status = unsafe {
        NtQueryInformationFile(
            file.as_raw_handle(),
            &raw mut how_it_went,
            room.as_mut_ptr().cast::<c_void>(),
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
    Ok(room[1..=count]
        .iter()
        .map(|&program| u32::try_from(program).unwrap_or(u32::MAX))
        .collect())
}

/// How much room the disk of `folder` has.
pub(in crate::places) fn room_of(folder: &Path) -> io::Result<Room> {
    let name = wide_path(folder);
    let (mut free, mut total) = (0_u64, 0_u64);
    // SAFETY: `name` ends in a zero and lives through the call. `free`
    // and `total` are places for what the function writes, and the
    // third number is not asked for.
    let asked = unsafe {
        GetDiskFreeSpaceExW(
            name.as_ptr(),
            &raw mut free,
            &raw mut total,
            ptr::null_mut(),
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Room { free, total })
}
