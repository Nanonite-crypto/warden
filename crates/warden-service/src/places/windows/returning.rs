//! Putting a file back, on Windows.
//!
//! What the calls here rest on was asked of Windows by a trial, on four
//! file systems and with two kinds of rights, before anything was
//! built on it: a file can be made by its one name from a folder that
//! is held open, with the rights of whoever is on the thread at that
//! moment deciding whether it may be; such a file takes its final name
//! through its own handle, in the folder that is held, and without the
//! word to replace it never takes a name that something has; and a
//! folder above a folder that is held cannot be given another name.
//! The service's documents have every line of it.
//!
//! # The way
//!
//! The top of the volume is opened by the volume's own name, which no
//! user can move, and every folder below it by its one name from the
//! folder above: as what it is, so that a link is opened as the link
//! and nothing behind it is spoken to, and then asked what it is. A
//! link where a folder should be ends the way, and is named.
//!
//! Every folder of the way stays open until the file has its name.
//! Windows gives no other name to a folder while something below it is
//! open, so the folders above the last are held by the one below each.
//! The last has nothing open below it until the file is made, so it is
//! opened in a way that keeps everybody from removing or renaming it
//! meanwhile: without the word that shares deleting. The top of a
//! volume is never opened so. It cannot be removed or renamed, and
//! what else has it open is not this module's to guess.
//!
//! No opening here is made with the word for a program that may back
//! files up. With it, a caller that holds that privilege switched on
//! would pass every access right on the way. What an administrator
//! may open decides, and no privilege.
//!
//! # With whose rights
//!
//! Every opening by a name is made with the caller's rights on: the
//! folders of the way, the making of the file, the stream beside its
//! content, the look at what has a name, and the naming, which is an
//! opening of the folder by Windows' own hand. So is the putting back
//! of the access rights, both times, because Windows asks there
//! whether whoever is on the thread may make somebody the owner: with
//! the service's own rights on, the answer would be the service's. What is written
//! through a handle, and what a handle is asked, needs no rights and
//! is done with the service's own.
//!
//! # A program that holds something
//!
//! No opening here waits for a program that holds what is opened: each
//! is told so in the call, the stream beside the content among them. A
//! file that is made has a name that nobody could know beforehand and
//! is shared with nobody, but it can be found in its folder, and
//! Windows lets a program open it without a right to its content.
//!
//! Naming the file, and removing one, cannot be told not to wait. A
//! program can hold the file that is to be replaced, or the one that
//! was made, in a way that has Windows ask it first, and Windows waits
//! for its answer with no limit of its own. Each of those calls is
//! made with a watch beside it that has it given up after the time
//! that the service waits: see the module beside this one. Nothing was
//! done by a call that was given up.
//!
//! # A file that is open at the name
//!
//! The naming that is made here puts nothing in the place of a file
//! that a program has open, whatever that program shares, and Windows
//! refuses it with the word that it has for missing rights. The two
//! call for different things of whoever asked, so after such a
//! refusal two things are asked about the file that has the name.
//!
//! Who has it: asked of Windows through the opening that looks at the
//! file as what it is. That changes nothing and keeps nobody out, and
//! the programs that Windows names are in the answer. Microsoft does
//! not write this question down; the trial asked it on four file
//! systems before the taking was built on it.
//!
//! And the file itself: by one opening for deleting that shares the
//! file with nobody, with the caller's rights on, which waits for
//! nobody and is closed again at once. For that moment nobody else
//! can open the file. Windows refuses that opening with its word for
//! missing rights if the caller may not remove the file, and looks at
//! that before it looks at who else has the file open. It refuses
//! with its word for a file in use if anybody has the file open for
//! its content or for deleting. It does not find an opening for
//! nothing of the content, which takes no part in sharing; the first
//! question names a program that has the file open so. A test here
//! asks each by itself.
//!
//! Both are asked every time. Where the caller may not remove the
//! file, that is the answer, whoever has the file open: ending a
//! program would change nothing. Otherwise a program that either
//! finds makes the refusal one of a file in use. Where neither finds
//! anything, the refusal is passed on as both things that it can
//! mean.
//!
//! # Who can read what is being written
//!
//! A file is made with the access rights that its folder hands down,
//! and those can let more people read it than the original's did.
//! While it is written nobody else can open it for its content. Two
//! things are for the moments at which the service no longer holds it:
//!
//! - It gets the access rights that the entry holds for it right after
//!   it is made, before any content: what a power cut leaves under the
//!   name of the moment has the original's rights, as far as the caller
//!   may give them. Everything after that is done through the one
//!   handle, which keeps what it was opened with. The mark of the
//!   internet is made first, because it takes a second opening.
//! - A file that is thrown away is emptied before it is removed, so
//!   that what is left of one that does not go has none of the content.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;
use std::sync::Arc;

use warden_engine::Rights;
use warden_engine::rights;
use warden_quarantine::EntryInfo;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE,
    FILE_OPEN_REPARSE_POINT, FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT,
    FileRenameInformation, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    GENERIC_WRITE, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_ACCESS_DENIED,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_MEDIA_WRITE_PROTECTED, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OPLOCK_BREAK_IN_PROGRESS, STATUS_SHARING_VIOLATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_END_OF_FILE_INFO, FILE_READ_ATTRIBUTES,
    FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FileBasicInfo, FileDispositionInfo,
    FileDispositionInfoEx, FileEndOfFileInfo, GetFileType, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::taking::{
    FILE_READ_ONLY_VOLUME, attributes_of, held_back, programs_that_have, set, set_and_do_not_wait,
};
use super::waiting::{GIVEN_UP, not_waiting, was_given_up};
use super::{
    ON_THE_WAY, Place, as_a_place, for_a_start, for_the_layer_below, in_the_layer_below,
    in_the_layer_below_as, in_the_layer_below_sharing, in_words, is_a_link, is_one_name, is_there,
    name_of, on_a_device_of_another_computer, reached_over_a_network, volume_of, what_it_is,
};
use crate::quarantine::{At, HeldFolder, Made, NoWay, NotMade, Returns, not_discarded, not_let_go};

/// How a folder of the way is opened: as what it is, a folder and
/// nothing else, and without waiting for a program that holds it. Not
/// with the word for a program that may back files up: see the
/// [module](self).
const A_FOLDER: u32 = FILE_OPEN_REPARSE_POINT
    | FILE_SYNCHRONOUS_IO_NONALERT
    | FILE_COMPLETE_IF_OPLOCKED
    | FILE_DIRECTORY_FILE;

/// How something is opened to be looked at: as what it is, whatever
/// it is.
const AS_IT_IS: u32 =
    FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED;

/// What the folder that a file goes into is opened for: to be told
/// about, and to have a file added. A caller that may not add a file
/// there is told so before anything is made.
const TO_ADD: u32 = ON_THE_WAY | FILE_ADD_FILE;

/// Everybody may go on doing everything with what is opened.
const EVERYBODY: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Nobody may open it to remove it or to give it another name.
const NOBODY_REMOVES_IT: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;

/// What the file is made for: to be written, to be given its times
/// and attributes, to be named and, if it comes to that, removed
/// again. Naming and removing through a handle take the right to
/// delete.
const TO_WRITE: u32 = GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE;

/// The stream beside a file's content in which Windows keeps the mark
/// of a file from the internet, as it is named from the file itself.
const ZONE: &str = ":Zone.Identifier";

/// Windows' own side of putting a file back.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::places) struct Returning;

/// How one opening of a folder went, when it did not open one.
enum Stopped {
    /// Nothing has the name.
    NotThere,
    /// What has it is no folder.
    NoFolder,
    /// The way ends here, for this reason.
    Way(NoWay),
}

/// Opens the folder `name` in the folder that `from` is open on, or
/// with a null `from` the top of a volume by its whole name, with
/// `rights` on: for the access and with the sharing of `how`.
fn folder(
    from: HANDLE,
    name: &[u16],
    rights: Option<&dyn Rights>,
    how: (u32, u32),
) -> Result<File, Stopped> {
    let opened = rights::with(rights, || {
        in_the_layer_below_sharing(from, name, how.0, how.1, A_FOLDER, OBJ_CASE_INSENSITIVE)
    })
    .map_err(|error| Stopped::Way(NoWay::Rights(error)))?;
    match opened {
        // Opened, and another program is still being asked to let go:
        // it is closed again, and the service does not wait.
        Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) | Err(STATUS_SHARING_VIOLATION) => {
            Err(Stopped::Way(NoWay::Held))
        }
        Ok((open, _)) => Ok(open),
        Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => Err(Stopped::NotThere),
        Err(STATUS_NOT_A_DIRECTORY) => Err(Stopped::NoFolder),
        Err(STATUS_ACCESS_DENIED) => Err(Stopped::Way(NoWay::NotAllowed(in_words(
            STATUS_ACCESS_DENIED,
        )))),
        Err(STATUS_MEDIA_WRITE_PROTECTED) => Err(Stopped::Way(NoWay::ReadOnlyMedium)),
        Err(status) => Err(Stopped::Way(NoWay::Failed(in_words(status)))),
    }
}

/// What has `name` in the folder that `from` is open on, opened as
/// what it is and to be told about only, with `rights` on: its
/// attributes, the mark that it carries if it stands for something
/// else, and the opening. `None` if nothing has the name.
fn seen(
    from: HANDLE,
    name: &[u16],
    rights: Option<&dyn Rights>,
) -> io::Result<Option<(u32, u32, File)>> {
    let opened = rights::with(rights, || {
        in_the_layer_below(
            from,
            name,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            AS_IT_IS,
            OBJ_CASE_INSENSITIVE,
        )
    })?;
    let it = match opened {
        Ok((it, _)) => it,
        Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => return Ok(None),
        Err(status) => return Err(in_words(status)),
    };
    let (attributes, mark) = what_it_is(it.as_raw_handle())?;
    Ok(Some((attributes, mark, it)))
}

/// One name in a folder, as Windows' layer below takes one: nothing
/// that leads out of the folder or further down in it, and no stream
/// of a file.
fn one(name: &str) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = name.encode_utf16().collect();
    if is_one_name(&wide).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "what is to be named in a folder is not one name",
        ));
    }
    Ok(wide)
}

/// The way down to `place`, every folder with `rights` on: the folders
/// that were passed, the top of the volume first and each still held,
/// and the folder at the place itself.
///
/// With `to_add`, the folder at the place is opened to have a file
/// added and so that nobody can remove or rename it meanwhile, and the
/// volume is asked first whether it can be written to at all: a medium
/// that can only be read answers an opening for more than reading with
/// the word that it has for missing rights. Without `to_add` it is
/// opened to be told about, like the folders above it.
fn down(
    place: &Place,
    rights: Option<&dyn Rights>,
    to_add: bool,
) -> Result<(Vec<File>, File), NoWay> {
    let (top, names) = for_the_layer_below(place).map_err(NoWay::Failed)?;
    let on_the_way = (ON_THE_WAY, EVERYBODY);
    let at_the_place = |the_top: bool| match (to_add, the_top) {
        (false, _) => on_the_way,
        (true, true) => (TO_ADD, EVERYBODY),
        (true, false) => (TO_ADD, NOBODY_REMOVES_IT),
    };
    // A drive that was taken out is another thing than a folder that
    // is gone, and a volume that Windows does not know of answers the
    // opening of its top with whatever its driver last said.
    let no_top = |stopped: Stopped| {
        if !is_there(&place.volume) {
            return NoWay::NoVolume;
        }
        match stopped {
            // The volume's own name leads nowhere: it is not there.
            Stopped::NotThere | Stopped::NoFolder => NoWay::NoVolume,
            Stopped::Way(no_way) => no_way,
        }
    };
    // The top first, to be told about, whatever comes after: it is
    // what is asked about the volume.
    let mut at = folder(ptr::null_mut(), &top, rights, on_the_way).map_err(no_top)?;
    if to_add {
        let (flags, _) = volume_of(at.as_raw_handle()).map_err(NoWay::Failed)?;
        if flags & FILE_READ_ONLY_VOLUME != 0 {
            return Err(NoWay::ReadOnlyMedium);
        }
        if names.is_empty() {
            // The file goes to the top of the volume: opened once
            // more, for that.
            at = folder(ptr::null_mut(), &top, rights, at_the_place(true)).map_err(no_top)?;
        }
    }
    let mut way = Vec::with_capacity(names.len());
    for (index, name) in names.iter().enumerate() {
        let last = index + 1 == names.len();
        let said = || String::from_utf16_lossy(name);
        let how = if last {
            at_the_place(false)
        } else {
            on_the_way
        };
        let next = match folder(at.as_raw_handle(), name, rights, how) {
            Ok(next) => next,
            Err(Stopped::NotThere) => return Err(NoWay::NotThere(said())),
            // No folder. A link to a file is a link all the same: it
            // is looked at once more, as whatever it is, to say which.
            Err(Stopped::NoFolder) => {
                return Err(match seen(at.as_raw_handle(), name, rights) {
                    Ok(Some((attributes, mark, _))) if is_a_link(attributes, mark) => {
                        NoWay::Link(said())
                    }
                    _ => NoWay::NoFolder(said()),
                });
            }
            Err(Stopped::Way(no_way)) => return Err(no_way),
        };
        // Asked of what is open, and not of a look at its name before
        // or after: a junction and a symbolic link are opened as
        // themselves, and say here what they are.
        let (attributes, mark) = what_it_is(next.as_raw_handle()).map_err(NoWay::Failed)?;
        if is_a_link(attributes, mark) {
            return Err(NoWay::Link(said()));
        }
        if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(NoWay::NoFolder(said()));
        }
        way.push(std::mem::replace(&mut at, next));
    }
    Ok((way, at))
}

/// What has `name` in the open `folder`, with `rights` on.
fn at(folder: &File, name: &str, rights: Option<&dyn Rights>) -> io::Result<At> {
    let wide = one(name)?;
    let Some((attributes, mark, it)) = seen(folder.as_raw_handle(), &wide, rights)? else {
        return Ok(At::Nothing);
    };
    if is_a_link(attributes, mark) {
        return Ok(At::Other("a link"));
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Ok(At::Other("a folder"));
    }
    Ok(At::File(it.metadata()?.len()))
}

impl Returns for Returning {
    fn folder_of(&self, path: &Path, rights: Option<Arc<dyn Rights>>) -> Result<Place, NoWay> {
        let way = for_a_start(path).map_err(NoWay::Failed)?;
        // By the caller's path and as the caller, links on the way
        // gone through: it is the caller's path, and the caller's own
        // names for drives are the ones that count. To be told about,
        // and for nothing else.
        let opened = rights::with(rights.as_deref(), || {
            in_the_layer_below(
                ptr::null_mut(),
                &way,
                ON_THE_WAY,
                FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
                OBJ_CASE_INSENSITIVE,
            )
        })
        .map_err(NoWay::Rights)?;
        let folder = match opened {
            Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => return Err(NoWay::Held),
            Ok((folder, _)) => folder,
            Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => {
                return Err(NoWay::NotThere(String::new()));
            }
            Err(STATUS_NOT_A_DIRECTORY) => return Err(NoWay::NoFolder(String::new())),
            Err(STATUS_ACCESS_DENIED) => {
                return Err(NoWay::NotAllowed(in_words(STATUS_ACCESS_DENIED)));
            }
            Err(status) => return Err(NoWay::Failed(in_words(status))),
        };
        let asked = folder.as_raw_handle();
        // What a link on the way led to is asked what it is before
        // anything is made of the answer.
        // SAFETY: the handle is open for as long as `folder` lives.
        if unsafe { GetFileType(asked) } != FILE_TYPE_DISK {
            return Err(NoWay::Failed(io::Error::other(
                "what the path leads to is a pipe or a device, and no folder on a disk",
            )));
        }
        if on_a_device_of_another_computer(asked).map_err(NoWay::Failed)?
            || reached_over_a_network(asked).map_err(NoWay::Failed)?
        {
            return Err(NoWay::OnAnotherComputer);
        }
        as_a_place(&name_of(asked).map_err(NoWay::Failed)?).map_err(NoWay::Failed)
    }

    fn open(
        &self,
        place: &Place,
        rights: Option<Arc<dyn Rights>>,
    ) -> Result<Box<dyn HeldFolder>, NoWay> {
        let (way, folder) = down(place, rights.as_deref(), true)?;
        Ok(Box::new(Folder {
            _way: way,
            folder,
            rights,
        }))
    }

    fn look(
        &self,
        place: &Place,
        name: &str,
        rights: Option<Arc<dyn Rights>>,
    ) -> Result<At, NoWay> {
        // The same way, with the folder at its end asked for no more
        // than the ones above it.
        let (_way, folder) = down(place, rights.as_deref(), false)?;
        at(&folder, name, rights.as_deref()).map_err(NoWay::Failed)
    }
}

/// The folder that a file comes back into, held with every folder
/// above it.
struct Folder {
    /// The folders of the way, from the top of the volume down. Held,
    /// and not used again.
    _way: Vec<File>,
    folder: File,
    rights: Option<Arc<dyn Rights>>,
}

/// A status of Windows' layer below as a reason for which a file was
/// not made, or not named.
fn not_made(status: NTSTATUS) -> NotMade {
    match status {
        STATUS_OBJECT_NAME_COLLISION => NotMade::Taken,
        STATUS_ACCESS_DENIED => NotMade::NotAllowed(in_words(status)),
        _ => NotMade::Failed(in_words(status)),
    }
}

impl HeldFolder for Folder {
    fn place(&self) -> io::Result<Place> {
        as_a_place(&name_of(self.folder.as_raw_handle())?)
    }

    fn at(&self, name: &str) -> io::Result<At> {
        at(&self.folder, name, self.rights.as_deref())
    }

    fn make(&self, name: &str, info: &EntryInfo) -> Result<Box<dyn Made>, NotMade> {
        let wide = one(name).map_err(NotMade::Failed)?;
        // With the attribute bits of the original that a file can be
        // made with. No attribute at all is said with a word of its
        // own.
        let attributes = match warden_quarantine::attributes_to_make_with(info) {
            0 => FILE_ATTRIBUTE_NORMAL,
            some => some,
        };
        // By its one name from the folder that is held, as the caller,
        // and only if nothing has the name: not through a link, and so
        // that nobody else can open it while it is written. And with
        // as many of the rights over its access rights as Windows
        // hands out, for the end: the access rights of the original
        // can forbid what the steps before them need, and a handle
        // keeps what it was opened with.
        let mut made = Err(STATUS_ACCESS_DENIED);
        for more in [WRITE_DAC | WRITE_OWNER, WRITE_DAC, 0] {
            made = rights::with(self.rights.as_deref(), || {
                in_the_layer_below_as(
                    self.folder.as_raw_handle(),
                    &wide,
                    (TO_WRITE | more, 0),
                    (FILE_CREATE, attributes),
                    FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                    OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
                )
            })
            .map_err(NotMade::Rights)?;
            if !matches!(made, Err(STATUS_ACCESS_DENIED)) {
                break;
            }
        }
        let (file, _) = made.map_err(not_made)?;
        let folder = self.folder.try_clone().map_err(NotMade::Failed)?;
        let mut made = MadeFile {
            folder,
            file: BufWriter::with_capacity(256 * 1024, Content { file, shut: false }),
            rights: self.rights.clone(),
            said: Vec::new(),
        };
        made.before_the_content(info);
        Ok(Box::new(made))
    }

    fn remove_file(&self, name: &str) -> io::Result<bool> {
        let wide = one(name)?;
        // As what it is, and no folder: a link is opened as the link,
        // and is not what is removed here.
        let opened = rights::with(self.rights.as_deref(), || {
            in_the_layer_below(
                self.folder.as_raw_handle(),
                &wide,
                DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                AS_IT_IS | FILE_NON_DIRECTORY_FILE,
                OBJ_CASE_INSENSITIVE,
            )
        })?;
        let it = match opened {
            // Opened, and another program is still being asked to let
            // go: it is closed again, and the service does not wait.
            Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => return Err(held_back()),
            Ok((it, _)) => it,
            Err(
                STATUS_OBJECT_NAME_NOT_FOUND
                | STATUS_OBJECT_PATH_NOT_FOUND
                | STATUS_FILE_IS_A_DIRECTORY,
            ) => return Ok(false),
            Err(status) => return Err(in_words(status)),
        };
        let (attributes, mark) = what_it_is(it.as_raw_handle())?;
        if is_a_link(attributes, mark) || attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Ok(false);
        }
        gone(&it)?;
        Ok(true)
    }
}

/// A call that was given up, as an error that says so in the
/// service's words; any other error as it is.
fn or_not_let_go(error: io::Error) -> io::Error {
    if was_given_up(&error) {
        io::Error::new(io::ErrorKind::ResourceBusy, not_let_go())
    } else {
        error
    }
}

/// Removes an open file through its handle, which has the right to
/// delete and to change attributes. The newer way first, which goes
/// past a read-only mark and takes the name away at once. Where a file
/// system does not have it, the mark is taken off and the file is
/// removed the usual way, when the handle is closed.
///
/// A program that holds the file so that Windows asks it first is not
/// waited for longer than the service waits. The file is where it was
/// then.
fn gone(file: &File) -> io::Result<()> {
    let newer = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    match set_and_do_not_wait(file, FileDispositionInfoEx, &newer) {
        Ok(()) => return Ok(()),
        // The usual way would wait for the same program.
        Err(error) if was_given_up(&error) => return Err(or_not_let_go(error)),
        Err(_) => {}
    }
    let now = attributes_of(file)?;
    if now & FILE_ATTRIBUTE_READONLY != 0 {
        read_only(file, now, false)?;
    }
    set_and_do_not_wait(
        file,
        FileDispositionInfo,
        &FILE_DISPOSITION_INFO { DeleteFile: true },
    )
    .map_err(or_not_let_go)
}

/// Puts the read-only mark on an open file or takes it off, through a
/// handle that has the right to change attributes. `now` are the
/// attributes that the file has.
fn read_only(file: &File, now: u32, on: bool) -> io::Result<()> {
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
    // Times of nought are left as they are.
    let how = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: wanted,
    };
    set(file, FileBasicInfo, &how)
}

/// Puts the read-only mark on the file `name` in the folder that
/// `from` is open on, or takes it off, with `rights` on: opened as
/// what it is and for that alone. Nothing is done to a link or to a
/// folder.
fn mark_read_only(
    from: HANDLE,
    name: &[u16],
    rights: Option<&dyn Rights>,
    on: bool,
) -> io::Result<()> {
    let opened = rights::with(rights, || {
        in_the_layer_below(
            from,
            name,
            FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
            AS_IT_IS | FILE_NON_DIRECTORY_FILE,
            OBJ_CASE_INSENSITIVE,
        )
    })?;
    let (it, _) = opened.map_err(in_words)?;
    let (attributes, mark) = what_it_is(it.as_raw_handle())?;
    if is_a_link(attributes, mark) || attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(io::Error::other("what has the name is no file"));
    }
    read_only(&it, attributes, on)
}

/// What an opening for deleting that shares nothing said of a file:
/// see [`asked_to_remove`].
#[derive(Debug, PartialEq, Eq)]
enum ToRemove {
    /// The caller may not remove the file: Windows' word for missing
    /// rights. It checks the rights before it looks at who else has
    /// the file open, so this says nothing of other programs.
    NotAllowed,
    /// Somebody has the file open to read it, to write it or to
    /// delete it, or holds it and is still being asked.
    InUse,
    /// The opening was made. That is no proof that nothing uses the
    /// file: an opening for nothing of the content does not stand in
    /// the way of this one, and neither does a program that has the
    /// file loaded.
    Free,
    /// Windows said something else, or the caller's rights could not
    /// be taken on for the question.
    NotSaid,
}

/// Asks the file `name`, in the folder that `from` is open on, whether
/// the caller may remove it and whether somebody has it open: by one
/// opening of that file for deleting which shares it with nobody, with
/// `rights` on, and which is closed again at once. It waits for
/// nobody, and nothing is changed by it; for its moment nobody else
/// can open the file.
fn asked_to_remove(from: HANDLE, name: &[u16], rights: Option<&dyn Rights>) -> ToRemove {
    let opened = rights::with(rights, || {
        in_the_layer_below_sharing(
            from,
            name,
            DELETE | SYNCHRONIZE,
            0,
            AS_IT_IS | FILE_NON_DIRECTORY_FILE,
            OBJ_CASE_INSENSITIVE,
        )
    });
    match opened {
        Ok(Err(STATUS_ACCESS_DENIED)) => ToRemove::NotAllowed,
        Ok(Err(STATUS_SHARING_VIOLATION) | Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS))) => {
            ToRemove::InUse
        }
        Ok(Ok(_)) => ToRemove::Free,
        Ok(Err(_)) | Err(_) => ToRemove::NotSaid,
    }
}

/// Gives the open `file` the name `name` in the folder that `folder`
/// is open on: in the place of a file that has the name with
/// `replace`, and otherwise only if nothing has it.
///
/// Through Windows' layer below the usual one. The usual one reads a
/// bare name against the folder that the program was started in, and
/// a name with an open folder before it not at all: the trial's first
/// run showed both.
fn rename(file: &File, folder: HANDLE, name: &[u16], replace: bool) -> Result<(), NTSTATUS> {
    // The structure of the layer below is laid out as the usual
    // layer's, field for field.
    let bytes = size_of::<FILE_RENAME_INFO>() + name.len() * 2;
    let Ok(length) = u32::try_from(bytes) else {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    };
    // Words of eight bytes, so that the structure at their start is
    // aligned as it has to be.
    let mut room = vec![0_u64; bytes.div_ceil(8) + 1];
    let info = room.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `room` is zeroed, aligned for the structure and long
    // enough for it and the name behind it. The name is written where
    // the structure's last field begins, within the room.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = replace;
        (*info).RootDirectory = folder;
        (*info).FileNameLength = (name.len() * 2) as u32;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            name.len(),
        );
    }
    let mut how_it_went = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open for as long as `file` lives, and
    // `folder` for as long as the caller's folder does. `info` points
    // to the structure and the name behind it, readable for the length
    // that is given, and `how_it_went` is a place for what the
    // function writes.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &raw mut how_it_went,
            info.cast_const().cast::<c_void>(),
            length,
            FileRenameInformation,
        )
    };
    if status < 0 { Err(status) } else { Ok(()) }
}

/// The made file as its content is written to it. Once the file is to
/// be thrown away, nothing more goes into it: what a buffer still has
/// then is taken and dropped.
struct Content {
    file: File,
    shut: bool,
}

impl Write for Content {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.shut {
            return Ok(bytes.len());
        }
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.shut {
            return Ok(());
        }
        self.file.flush()
    }
}

/// A file that was made in a held folder: open, with whatever name it
/// has there now.
struct MadeFile {
    /// The folder that it was made in, held once more for the naming.
    folder: File,
    file: BufWriter<Content>,
    rights: Option<Arc<dyn Rights>>,
    /// What could not be put back when the file was made, a sentence
    /// each, to be said when the content is there.
    said: Vec<String>,
}

impl MadeFile {
    /// The file, open.
    fn open(&self) -> &File {
        &self.file.get_ref().file
    }

    /// What the file gets before any content is written into it: the
    /// mark of a file from the internet, and the access rights that
    /// the entry holds for it.
    ///
    /// The file is made with the access rights that its folder hands
    /// down, and those can let more people read it than the original's
    /// did. While it is written nobody else can open it for its
    /// content, but what a power cut leaves of it lies there under
    /// whatever rights it had at that moment. So it gets the
    /// original's before its first byte. A handle keeps what it was
    /// opened with, whatever the rights say afterwards, and everything
    /// that follows is done through this one: the content, the times,
    /// the naming, the removal if it comes to that.
    ///
    /// The mark first: it is made by a second opening, as the caller,
    /// and the access rights of the original can forbid that.
    fn before_the_content(&mut self, info: &EntryInfo) {
        let marked = warden_quarantine::zone_of(info).and_then(|mark| match mark {
            Some(mark) => self.mark_from_the_internet(&mark),
            None => Ok(()),
        });
        if let Err(error) = marked {
            self.said.push(format!(
                "The mark that the file came from the internet could not be put back: {error}"
            ));
        }
        // As the caller, because of the owner: see the module. What
        // cannot be put on now is not said now: they are put on once
        // more when the file is sealed, and what is said then is what
        // the file has.
        let file = self.open();
        let _ = rights::with(self.rights.as_deref(), || {
            warden_quarantine::give_back_access_rights(file, info)
        });
    }

    /// Writes the mark of a file from the internet into its stream, as
    /// the caller: a second opening, from the file itself and by no
    /// path, which makes the stream.
    fn mark_from_the_internet(&self, mark: &[u8]) -> io::Result<()> {
        let name: Vec<u16> = ZONE.encode_utf16().collect();
        // It has to share deleting, because the file's own opening
        // holds the right to delete.
        //
        // And it does not wait. The file is shared with nobody, but a
        // stream beside its content is another thing to open: a
        // program that finds the file in its folder can make this
        // stream and hold it in the way that has Windows ask it before
        // anybody else gets it. The stream is made right after the
        // file, so that program would have to be quick; an opening
        // that waits for it is not made all the same.
        let opened = rights::with(self.rights.as_deref(), || {
            in_the_layer_below_as(
                self.open().as_raw_handle(),
                &name,
                (FILE_WRITE_DATA | SYNCHRONIZE, FILE_SHARE_DELETE),
                (FILE_OVERWRITE_IF, FILE_ATTRIBUTE_NORMAL),
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
                OBJ_CASE_INSENSITIVE,
            )
        })?;
        let mut stream = match opened {
            // Windows opened it and is still asking whoever holds it:
            // nothing is written through that, and it is closed again.
            Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => return Err(held_back()),
            Ok((stream, _)) => stream,
            Err(status) => return Err(in_words(status)),
        };
        stream.write_all(mark)
    }
}

impl Made for MadeFile {
    fn content(&mut self) -> &mut dyn Write {
        &mut self.file
    }

    fn dress(&mut self, info: &EntryInfo) -> io::Result<Vec<String>> {
        self.file.flush()?;
        // What was said when the file was made, and then its times:
        // last, because writing touches them.
        let mut notes = std::mem::take(&mut self.said);
        notes.extend(warden_quarantine::give_back_before_name(self.open(), info));
        Ok(notes)
    }

    fn name(&mut self, name: &str, replace: bool) -> Result<(), NotMade> {
        let wide = one(name).map_err(NotMade::Failed)?;
        let rights = self.rights.as_deref();
        let folder = self.folder.as_raw_handle();
        // In the place of a file, and of nothing else: what has the
        // name is looked at as what it is. A file with the read-only
        // mark does not let itself be replaced, so the mark is taken
        // off first, through an opening of that file, and put back if
        // the file stays after all.
        let mut was_read_only = false;
        if replace {
            match seen(folder, &wide, rights).map_err(NotMade::Failed)? {
                None => {}
                Some((attributes, mark, _))
                    if is_a_link(attributes, mark)
                        || attributes & FILE_ATTRIBUTE_DIRECTORY != 0 =>
                {
                    return Err(NotMade::Taken);
                }
                Some((attributes, ..)) => was_read_only = attributes & FILE_ATTRIBUTE_READONLY != 0,
            }
            if was_read_only {
                mark_read_only(folder, &wide, rights, false).map_err(NotMade::NotAllowed)?;
            }
        }
        // As the caller: Windows opens the folder for the name by its
        // own hand, and asks whether whoever is on the thread may add
        // a file there, and remove the one that is replaced.
        //
        // And with a watch beside it, which is started before the
        // caller's rights are taken on: a program that holds the file
        // which is replaced, or this one, so that Windows asks it
        // first, is waited for no longer than the service waits.
        let file = self.open();
        let said = not_waiting(file, || {
            rights::with(rights, || rename(file, folder, &wide, replace))
        })
        .map_err(NotMade::Failed)
        .and_then(|as_the_caller| as_the_caller.map_err(NotMade::Rights));
        let status = match said {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(status)) => Ok(status),
            Err(not_asked) => Err(not_asked),
        };
        // The file that was there stays: its mark goes back on.
        if was_read_only {
            let _ = mark_read_only(folder, &wide, rights, true);
        }
        let status = status?;
        Err(match status {
            // Given up, and nothing was changed.
            GIVEN_UP => NotMade::Held,
            // A folder does not let itself be replaced, and Windows
            // says so with the word that it has for missing rights. A
            // link that was put there since the look is replaced as
            // the link and goes through nothing; a folder, or a link
            // to one, is what is found here.
            //
            // And Windows has the same word for a file that a program
            // has open, whatever that program shares: the tests have
            // it. So Windows is asked who has the file that is there,
            // and the file is asked by an opening that nobody could
            // share. Missing rights are said as that, whoever has the
            // file open; a program that either finds is a file in
            // use; and where neither finds anything, both things are
            // said.
            STATUS_ACCESS_DENIED if replace => match seen(folder, &wide, rights) {
                Ok(Some((attributes, mark, _)))
                    if is_a_link(attributes, mark)
                        || attributes & FILE_ATTRIBUTE_DIRECTORY != 0 =>
                {
                    NotMade::Taken
                }
                Ok(Some((_, _, there))) => {
                    // Who has it, through the opening of the look,
                    // which changes nothing and keeps nobody out. No
                    // answer is not "nobody", and is taken as nobody
                    // named.
                    let programs = programs_that_have(&there).unwrap_or_default();
                    drop(there);
                    // And the file itself, with the look closed:
                    // every time, because a file that the caller may
                    // not remove can have a program on it as well,
                    // and ending that program would change nothing.
                    match asked_to_remove(folder, &wide, rights) {
                        ToRemove::NotAllowed => NotMade::MayNotReplace(in_words(status), programs),
                        ToRemove::InUse => NotMade::InUse(programs),
                        ToRemove::Free | ToRemove::NotSaid if !programs.is_empty() => {
                            NotMade::InUse(programs)
                        }
                        ToRemove::Free | ToRemove::NotSaid => {
                            NotMade::NotAllowedOrInUse(in_words(status))
                        }
                    }
                }
                _ => NotMade::NotAllowed(in_words(status)),
            },
            status => not_made(status),
        })
    }

    fn seal(&mut self, info: &EntryInfo) -> (Vec<String>, io::Result<()>) {
        let file = self.open();
        // As the caller, because of the owner: see the module.
        let notes = match rights::with(self.rights.as_deref(), || {
            warden_quarantine::give_back_after_name(file, info)
        }) {
            Ok(notes) => notes,
            Err(error) => vec![format!(
                "Its read-only mark and its access rights were not put back: the caller's \
                 rights could not be taken on ({error})"
            )],
        };
        // The file and its name, written through: a flush of the file
        // itself, which has Windows write its log, and the name is in
        // the log.
        (notes, file.sync_all())
    }

    fn discard(&mut self) -> io::Result<()> {
        // Nothing more goes into the file, whatever is still on its
        // way there.
        self.file.get_mut().shut = true;
        let file = self.open();
        // Emptied first: see the module. A length is something that
        // Windows asks a holder about too, so this does not wait
        // either.
        let emptied = set_and_do_not_wait(
            file,
            FileEndOfFileInfo,
            &FILE_END_OF_FILE_INFO { EndOfFile: 0 },
        )
        .map_err(or_not_let_go);
        match gone(file) {
            Ok(()) => Ok(()),
            Err(not_removed) => Err(not_discarded(emptied, &not_removed)),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::windows::fs::OpenOptionsExt;
    use std::thread;
    use std::time::Duration;

    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    use super::*;

    /// Runs Windows' tool for access rights on `path`.
    fn icacls(path: &Path, arguments: &[&str]) {
        let ran = std::process::Command::new("icacls")
            .arg(path)
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            ran.status.success(),
            "icacls {arguments:?}: {}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
    }

    #[test]
    fn the_two_questions_about_a_file_that_is_open_each_by_itself() {
        // The two questions that are asked about a file whose place
        // Windows did not let another file take, each by itself.
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("x.bin");
        std::fs::write(&path, b"content").unwrap();
        let folder = File::options()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(scratch.path())
            .unwrap();
        let from = folder.as_raw_handle();
        let name = one("x.bin").unwrap();
        let this_program = std::process::id();
        // Who has the file, by Windows, asked as the naming asks it:
        // through an opening that looks at the file.
        let named = || {
            let (_, _, there) = seen(from, &name, None).unwrap().unwrap();
            programs_that_have(&there).unwrap()
        };
        // What the opening that shares nothing says, once it does not
        // say that the file is in use: a program that looks at new
        // files can have this one open for a moment.
        let once_let_go = || {
            let mut said = asked_to_remove(from, &name, None);
            for _ in 0..80 {
                if said != ToRemove::InUse {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
                said = asked_to_remove(from, &name, None);
            }
            said
        };

        // Open to read, and shared with everybody for everything: both
        // questions find this program.
        let reads = File::options()
            .read(true)
            .share_mode(7)
            .open(&path)
            .unwrap();
        assert!(named().contains(&this_program), "{:?}", named());
        assert_eq!(asked_to_remove(from, &name, None), ToRemove::InUse);
        drop(reads);

        // Open for nothing of its content. Such an opening takes no
        // part in sharing: Windows names the program all the same, and
        // the opening that shares nothing is made.
        let looks = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(7)
            .open(&path)
            .unwrap();
        assert!(named().contains(&this_program), "{:?}", named());
        assert_eq!(once_let_go(), ToRemove::Free);
        drop(looks);

        // Let go: this program is not named, and neither question
        // changed anything.
        assert!(!named().contains(&this_program), "{:?}", named());
        assert_eq!(once_let_go(), ToRemove::Free);
        assert_eq!(std::fs::read(&path).unwrap(), b"content");

        // Nobody may remove the file: not by a right to the file, and
        // not by one to what its folder holds. The opening says so,
        // alone and with a reader on the file, whom Windows names: it
        // looks at the rights first.
        icacls(&path, &["/deny", "*S-1-1-0:(DE)"]);
        icacls(scratch.path(), &["/deny", "*S-1-1-0:(DC)"]);
        assert_eq!(once_let_go(), ToRemove::NotAllowed);
        let reads = File::options()
            .read(true)
            .share_mode(7)
            .open(&path)
            .unwrap();
        assert!(named().contains(&this_program), "{:?}", named());
        assert_eq!(asked_to_remove(from, &name, None), ToRemove::NotAllowed);
        drop(reads);
        // So that what the test made can go again.
        icacls(scratch.path(), &["/remove:d", "*S-1-1-0"]);
        icacls(&path, &["/remove:d", "*S-1-1-0"]);
        assert_eq!(once_let_go(), ToRemove::Free);
    }
}
