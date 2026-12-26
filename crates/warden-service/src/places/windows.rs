//! The questions about folders, as Windows answers them.
//!
//! # Where an open file is
//!
//! Windows says of a handle by which names the file is reached from the
//! top of its volume, each as it is written on the disk, and names the
//! volume by a name that no drive letter is part of
//! (`\\?\Volume{...}\`). A drive letter is each user's own to define,
//! and that name is not. The answer is the same whatever the file was
//! opened by: a letter that somebody made up, a link, a short name, or
//! another spelling of upper and lower case.
//!
//! A file on another computer is not asked. For a file system that
//! does not keep the names as they are written, Windows is documented
//! to open the folders above the file one by one to find them, and the
//! service would do that with the rights it runs with, on a computer
//! that a caller chose. So the first question about a handle is whether
//! it is on this computer, and a file that is not has no place. That is
//! asked in two ways, and either one saying "not here" is enough: what
//! kind of device the file is on, which every file system answers, and
//! by which protocol it is reached, which only one that goes over a
//! network answers.
//!
//! # How a place is opened
//!
//! With the service's own rights, so never in one go. Windows resolves
//! a whole path through any link in the middle of it, and the option
//! that opens a link as what it is holds for the last name only: by
//! the time anybody can ask where the opened file is, what the link
//! leads to has been spoken to, and that can be another computer or a
//! pipe that a user holds. Somebody who may write above a folder of
//! the list can put such a link there.
//!
//! So a place is opened from the top of its volume, by the volume's
//! own name among the names that hold for everybody, and every name
//! below it from the folder before it, as what it is. What was opened
//! is asked what it is, and a link ends the way there: on the way it
//! is no answer about the folder, and at the last name it is something
//! else at the place. The call is of Windows' layer below the usual
//! one, which is the layer that takes one name and a folder to look it
//! up in. It does not wait for a program that holds a file back, and
//! it tells whatever answers at a name that it may learn who asks and
//! no more. The folders in a folder are listed through the open
//! folder, and not by its path.
//!
//! # Which folder it is
//!
//! A file system says of itself whether a file on it can be opened by
//! its number, and that takes a number that stays with the file for as
//! long as it exists. NTFS says so, and Microsoft documents that a file
//! there keeps its number until it is deleted. With the number of the
//! volume, it is the folder's own. A file system that does not say so
//! is taken to have no such number, and a folder on it cannot be told
//! from one that is put in its place: of FAT, Microsoft documents that
//! the number is made up from where a file's entry lies, and can
//! change. Only NTFS has been met in a test.
//!
//! The number does not settle it alone. On NTFS it is the place of the
//! folder's record and a count of how often that place was used, in 16
//! bits: after 65,535 uses of one record the same number comes again,
//! and that can be brought about. So the service also keeps the
//! folder's owner, and a mark: what NTFS calls the object identifier
//! of a file, 16 bytes that the file system keeps with the file and
//! makes up itself for a file that asks for one. Microsoft's
//! description of the file systems says that a chosen one is set only
//! by a caller that holds the right to restore files, which
//! administrators have, and that no two files of a volume have the
//! same. A folder that is named is given one if it has none: that is
//! the one thing the service writes to a folder that scans leave out.
//!
//! A mark cannot be made up, and it can be carried. Whoever may write
//! to the folder can take the mark off again, and then the folder is
//! scanned. And Windows moves a mark from one file to another when a
//! program tells it that the first was moved to the second: Microsoft
//! describes that for a move between two volumes of one computer, and
//! it is how a shortcut still finds a file after such a move. Asked on
//! CI's Windows, by a program that could write to both and had not
//! switched on the right to restore files, the mark went from a file
//! or a folder to another within a volume in every run. Between two
//! volumes it went over on most machines and was refused on one. A
//! review saw the same within a volume for a user without an
//! administrator's token on a Windows 11, which CI did not try. So a
//! mark tells the folder that was named from one that somebody made
//! who never could write into it, and from no other.
//!
//! A file system that keeps no such mark has no folder that can be
//! left out: Microsoft describes ReFS as one, and no test has met it.
//!
//! # Who can write into a folder
//!
//! Read from the folder's owner and its list of access rights. What
//! counts is who is allowed to put something into the folder, or to
//! change who may, other than the system, the administrators and the
//! installer of Windows itself. An entry of the list that refuses
//! something is not worked out against the ones that allow: the answer
//! then names somebody who is allowed by one entry and refused by
//! another, and errs on the side of saying so.

#![allow(unsafe_code)]

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SEQUENTIAL_ONLY,
    FILE_SYNCHRONOUS_IO_NONALERT, FileFsDeviceInformation, NtCreateFile,
    NtQueryVolumeInformationFile,
};
use windows_sys::Wdk::System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, ERROR_SUCCESS, GENERIC_ALL,
    GENERIC_WRITE, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError,
    STATUS_DELETE_PENDING, STATUS_FILE_IS_A_DIRECTORY, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_OPLOCK_BREAK_IN_PROGRESS,
    STATUS_REPARSE_POINT_ENCOUNTERED, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, INHERIT_ONLY_ACE,
    LookupAccountSidW, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_QUALITY_OF_SERVICE, SecurityIdentification, WinAuthenticatedUserSid,
    WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinCreatorOwnerRightsSid, WinCreatorOwnerSid,
    WinInteractiveSid, WinLocalSystemSid, WinWorldSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, BusType1394, BusTypeMmc, BusTypeSd, BusTypeUsb, FILE_ADD_FILE,
    FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_ID_BOTH_DIR_INFO, FILE_ID_INFO, FILE_LIST_DIRECTORY,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_REMOTE_PROTOCOL_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FileAttributeTagInfo,
    FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, FileIdInfo, FileRemoteProtocolInfo,
    GetDriveTypeW, GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, GetVolumePathNamesForVolumeNameW,
    READ_CONTROL, SYNCHRONIZE, VOLUME_NAME_GUID, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::{
    FILE_DEVICE_NETWORK_FILE_SYSTEM, FILE_OBJECTID_BUFFER, FSCTL_CREATE_OR_GET_OBJECT_ID,
    FSCTL_GET_OBJECT_ID, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
    STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_UserProfiles, FOLDERID_Windows};

use super::{
    Entry, Kind, Listed, Listing, Named, NotOpened, NotStarted, Place, Places, Started, System,
    Tree, Unopened,
};
use crate::win::{Local, is_well_known, known_folder, sid_text, wide};
use warden_engine::tree::content_is_elsewhere;

/// What the name of a volume begins with, in the form that has no drive
/// letter in it.
const VOLUME: &str = r"\\?\Volume{";

/// The longest answer about where a file is that is taken, in 16-bit
/// units: a path of Windows has at most 32,767.
const LONGEST_PATH: usize = 40_000;

/// What a file system says of itself when a file on it can be opened by
/// its number, which is to say that the number stays with the file.
/// Among the flags that `GetVolumeInformationByHandleW` gives.
const FILE_SUPPORTS_OPEN_BY_FILE_ID: u32 = 0x0100_0000;

/// What a file system says of itself when it keeps a mark for a file
/// that asks for one: what Windows calls object identifiers. Among the
/// same flags.
const FILE_SUPPORTS_OBJECT_IDS: u32 = 0x0001_0000;

/// What a file system says of itself when something on it can stand
/// for another place: what Windows calls reparse points. Among the
/// same flags.
const FILE_SUPPORTS_REPARSE_POINTS: u32 = 0x0000_0080;

/// What `GetDriveTypeW` answers for a volume that is not there, for a
/// drive that can be taken out, for a disc, and for a disk that is made
/// of memory.
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

/// The ways of connecting a disk that are for plugging one in from
/// outside: USB, FireWire, and the two kinds of card.
const PLUGGED_IN: [i32; 4] = [BusTypeUsb, BusType1394, BusTypeSd, BusTypeMmc];

/// The kinds of an entry in an access list that allow something: the
/// plain one, and the one that allows it on a condition. Whether the
/// condition holds for somebody is not worked out, so such an entry
/// counts as one that allows. Both begin with the same fields.
const ALLOWS: u8 = 0;
const ALLOWS_ON_A_CONDITION: u8 = 9;

/// The installer of Windows itself, which owns what belongs to Windows.
/// Every Windows writes it like this.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// The rights that let somebody put something into a folder, by itself
/// or as part of a right that takes in others.
const PUTS_IN: u32 = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | GENERIC_WRITE | GENERIC_ALL;

/// The rights that let somebody change who may do what with a folder.
const SAYS_WHO_MAY: u32 = WRITE_DAC | WRITE_OWNER;

/// How many users or groups one answer names. More are counted.
const NAMED_WRITERS: usize = 4;

/// Windows' own answers.
#[derive(Debug)]
pub(super) struct Windows {
    /// Where the folders are that have a name here: asked once.
    named: Vec<(Named, Place)>,
}

impl Windows {
    pub(super) fn new() -> Self {
        let mut windows = Self { named: Vec::new() };
        for (which, folder) in [
            (Named::System, &FOLDERID_Windows),
            (Named::Users, &FOLDERID_UserProfiles),
        ] {
            // A folder that Windows does not name, or whose place it
            // does not tell, is not warned about by name: the warning
            // is an extra, and the service starts without it.
            let place = known_folder(folder)
                .and_then(|path| warden_engine::places::open_to_ask(&path))
                .and_then(|open| windows.place_of(&open));
            if let Ok(place) = place {
                windows.named.push((which, place));
            }
        }
        windows
    }
}

/// The answer to the question whether a file is on another computer,
/// in memory that begins where a 64-bit number may begin. The
/// structure by itself may begin at any fourth byte. In a build that
/// had it somewhere like that, Windows on CI answered "invalid access
/// to memory location" (998) for every file. With this it answers.
#[repr(C, align(8))]
struct RemoteAnswer(FILE_REMOTE_PROTOCOL_INFO);

/// What kind of device an open file is on, and what the device says of
/// itself: every file system answers this.
fn device_of(handle: HANDLE) -> io::Result<FILE_FS_DEVICE_INFORMATION> {
    let mut device = FILE_FS_DEVICE_INFORMATION::default();
    let mut how_it_went = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open for as long as the caller's file
    // lives. `how_it_went` is a place for one structure of the kind
    // that the function fills in, and `device` is writable for the
    // length that is given with it, which is that of the answer to
    // this question.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            handle,
            &raw mut how_it_went,
            (&raw mut device).cast::<c_void>(),
            size_of::<FILE_FS_DEVICE_INFORMATION>() as u32,
            FileFsDeviceInformation,
        )
    };
    if status < 0 {
        // SAFETY: the function takes a number and gives one back.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    Ok(device)
}

/// Whether an open file is on a device for the files of another
/// computer: one that says so of itself, or one of the kind that a
/// network file system is.
fn on_a_device_of_another_computer(handle: HANDLE) -> io::Result<bool> {
    let device = device_of(handle)?;
    Ok(device.Characteristics & FILE_REMOTE_DEVICE != 0
        || device.DeviceType == FILE_DEVICE_NETWORK_FILE_SYSTEM)
}

/// Whether an open file is reached by a protocol for the files of
/// another computer. Only a file that is has an answer to the question
/// by which one.
fn reached_over_a_network(handle: HANDLE) -> io::Result<bool> {
    let mut answer = RemoteAnswer(FILE_REMOTE_PROTOCOL_INFO::default());
    // SAFETY: the handle is open for as long as the caller's file
    // lives. `answer` begins with the structure that the function
    // fills in and is writable for the length that is given with it,
    // which is that structure's, and the function writes no further.
    let remote = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileRemoteProtocolInfo,
            (&raw mut answer).cast::<c_void>(),
            size_of::<FILE_REMOTE_PROTOCOL_INFO>() as u32,
        )
    };
    if remote != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_INVALID_PARAMETER) {
        // What Windows says for a file on a disk of this computer.
        return Ok(false);
    }
    Err(error)
}

/// Fails for a file that is not on this computer, and for one of which
/// Windows does not say. Asked in two ways, and either one saying "not
/// here" is enough.
fn on_this_computer(handle: HANDLE) -> io::Result<()> {
    let not_said = |error: io::Error| {
        io::Error::new(
            error.kind(),
            format!("Windows did not say whether it is on this computer: {error}"),
        )
    };
    if on_a_device_of_another_computer(handle).map_err(not_said)?
        || reached_over_a_network(handle).map_err(not_said)?
    {
        return Err(io::Error::other(
            "it is on another computer, and only this computer is asked where its files are",
        ));
    }
    Ok(())
}

/// What Windows calls the open file: the name of its volume without a
/// drive letter, and the names from there as they are on the disk.
fn name_of(handle: HANDLE) -> io::Result<Vec<u16>> {
    let mut name = vec![0_u16; 512];
    loop {
        // SAFETY: the handle is open for as long as the caller's file
        // lives. `name` is writable for the length that is given with
        // it, in units, and the function writes no further.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                name.as_mut_ptr(),
                name.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_GUID,
            )
        } as usize;
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length < name.len() {
            // It fitted: `length` is how many units were written, not
            // counting the zero after them.
            name.truncate(length);
            return Ok(name);
        }
        if length > LONGEST_PATH {
            return Err(io::Error::other(
                "Windows names the file by more than a path can hold",
            ));
        }
        // It did not fit: `length` is what it takes, with the zero.
        name.resize(length + 1, 0);
    }
}

/// The place that a name of Windows for an open file says.
fn as_a_place(name: &[u16]) -> io::Result<Place> {
    // Never text made of what is none: two names that differ only in
    // what is no text would become the same name.
    let name = String::from_utf16(name)
        .map_err(|_| io::Error::other("a name on the way to the open file is not text"))?;
    let rest = name
        .strip_prefix(VOLUME)
        .and_then(|rest| rest.split_once(r"}\"));
    let Some((volume, names)) = rest else {
        return Err(io::Error::other(
            "Windows did not name the file by the volume it is on",
        ));
    };
    Ok(Place {
        volume: format!(r"{VOLUME}{volume}}}\"),
        names: names
            .split('\\')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect(),
    })
}

/// The path that leads to `place`, by the name of its volume, for the
/// usual layer: what the service opened before it went name by name,
/// and what a test still opens to show what that reaches.
#[cfg(test)]
fn path_of(place: &Place) -> io::Result<std::path::PathBuf> {
    let volume = place
        .volume
        .strip_prefix(VOLUME)
        .and_then(|rest| rest.strip_suffix(r"}\"));
    if !volume.is_some_and(|inside| !inside.contains(['\\', '/', '{', '}', '\0'])) {
        return Err(io::Error::other(
            "the place is on a volume that Windows does not name like that",
        ));
    }
    let mut path = place.volume.clone();
    for (index, name) in place.names.iter().enumerate() {
        if name.is_empty() || name == "." || name == ".." || name.contains(['\\', '/', '\0']) {
            return Err(io::Error::other(
                "the place has a name in it that is no name of a file",
            ));
        }
        if index > 0 {
            path.push('\\');
        }
        path.push_str(name);
    }
    Ok(std::path::PathBuf::from(path))
}

impl Places for Windows {
    fn place_of(&self, open: &File) -> io::Result<Place> {
        let handle = open.as_raw_handle();
        on_this_computer(handle)?;
        as_a_place(&name_of(handle)?)
    }

    fn names_of(&self, open: &File) -> io::Result<u64> {
        let mut about = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is open for as long as `open` lives, and
        // `about` is a place for one structure of the kind that the
        // function fills in.
        if unsafe { GetFileInformationByHandle(open.as_raw_handle(), &raw mut about) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(u64::from(about.nNumberOfLinks))
    }
}

/// What the volume of an open file says of itself: its flags, and
/// what its file system is called.
fn volume_of(handle: HANDLE) -> io::Result<(u32, String)> {
    let mut flags = 0;
    let mut file_system = [0_u16; 64];
    // SAFETY: the handle is open for as long as the caller's file
    // lives. The volume's name, its number and the longest name it
    // takes are not asked for, so those pointers may be null. `flags`
    // is a place for one number, and `file_system` is writable for the
    // length that is given with it.
    let asked = unsafe {
        GetVolumeInformationByHandleW(
            handle,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut flags,
            file_system.as_mut_ptr(),
            file_system.len() as u32,
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = file_system
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(file_system.len());
    Ok((flags, String::from_utf16_lossy(&file_system[..length])))
}

/// The mark of an open file: what NTFS calls its object identifier.
/// With `make`, a file that has none is given one, which the file
/// system makes up. `None` for a file that has none.
fn object_id(handle: HANDLE, make: bool) -> io::Result<Option<[u8; 16]>> {
    let mut answer = FILE_OBJECTID_BUFFER::default();
    let mut returned = 0;
    // SAFETY: the handle is open for as long as the caller's file
    // lives. Nothing is handed in, so that pointer may be null with a
    // length of zero. `answer` is writable for the length that is
    // given with it, `returned` is a place for one number, and the
    // call waits for its answer, so no structure for a later one is
    // given.
    let asked = unsafe {
        DeviceIoControl(
            handle,
            if make {
                FSCTL_CREATE_OR_GET_OBJECT_ID
            } else {
                FSCTL_GET_OBJECT_ID
            },
            ptr::null(),
            0,
            (&raw mut answer).cast::<c_void>(),
            size_of::<FILE_OBJECTID_BUFFER>() as u32,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    if asked == 0 {
        let error = io::Error::last_os_error();
        // What Windows says of a file that has no mark, when it is
        // only asked for one.
        if !make && error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_FILE_NOT_FOUND) {
            return Ok(None);
        }
        return Err(error);
    }
    if (returned as usize) < answer.ObjectId.len() {
        return Err(io::Error::other(
            "Windows answered with less than a mark is long",
        ));
    }
    Ok(Some(answer.ObjectId))
}

/// What a disk says of itself, as far as it is read here. The whole
/// answer is longer and ends in text about the maker; Windows gives as
/// much of it as there is room for. The same layout as Windows'
/// `STORAGE_DEVICE_DESCRIPTOR`, with a byte where that has a yes or
/// no, so that whatever a driver writes there is a value.
#[repr(C, align(8))]
#[derive(Default)]
struct DiskAnswer {
    version: u32,
    size: u32,
    device_type: u8,
    device_type_modifier: u8,
    removable_media: u8,
    command_queueing: u8,
    vendor_id_offset: u32,
    product_id_offset: u32,
    product_revision_offset: u32,
    serial_number_offset: u32,
    bus_type: i32,
    raw_properties_length: u32,
    raw_properties: [u8; 4],
}

/// How the disk of a volume is connected, and whether what is in it
/// can be taken out of it: asked of the volume itself, with no right
/// to read or write it.
fn disk_of(volume: &str) -> io::Result<(i32, bool)> {
    // The volume, not the folder at its top: its name without the
    // stroke at the end.
    let open = OpenOptions::new()
        .access_mode(0)
        .open(volume.trim_end_matches('\\'))?;
    let question = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut answer = DiskAnswer::default();
    let mut returned = 0;
    // SAFETY: the handle is open for as long as `open` lives.
    // `question` is readable and `answer` writable for the lengths
    // that are given with them, `returned` is a place for one number,
    // and the call waits for its answer.
    let asked = unsafe {
        DeviceIoControl(
            open.as_raw_handle(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const question).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            (&raw mut answer).cast::<c_void>(),
            size_of::<DiskAnswer>() as u32,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    // As far as the answer came: the way it is connected is the last
    // thing in it that is read here.
    if (returned as usize) < std::mem::offset_of!(DiskAnswer, raw_properties_length) {
        return Err(io::Error::other(
            "Windows answered with less than says how the disk is connected",
        ));
    }
    Ok((answer.bus_type, answer.removable_media != 0))
}

/// Whether a volume of that name is there at this moment.
fn is_there(volume: &str) -> bool {
    let volume = wide(volume);
    // SAFETY: `volume` ends in a zero and lives through the call.
    unsafe { GetDriveTypeW(volume.as_ptr()) != DRIVE_NO_ROOT_DIR }
}

/// A user or group as it is named in a sentence: by the form that
/// Windows writes one in, with the name that this computer has for it
/// where it has one. For a user of a domain, Windows may ask the
/// domain for the name, so this is asked for the few that a sentence
/// names and not for every entry of a list.
fn named(whom: PSID) -> String {
    let written = sid_text(whom);
    let mut name = [0_u16; 256];
    let mut domain = [0_u16; 256];
    let (mut name_length, mut domain_length) = (name.len() as u32, domain.len() as u32);
    let mut kind = 0;
    // SAFETY: `whom` points to a user or group in memory that the
    // caller keeps for the length of the call. No computer is named, so
    // this one is asked. The two buffers are writable for the lengths
    // that are given with them, and the three numbers are each a place
    // for one, which the function fills in.
    let found = unsafe {
        LookupAccountSidW(
            ptr::null(),
            whom,
            name.as_mut_ptr(),
            &raw mut name_length,
            domain.as_mut_ptr(),
            &raw mut domain_length,
            &raw mut kind,
        )
    };
    if found == 0 {
        return written;
    }
    let text = |units: &[u16], length: u32| {
        String::from_utf16_lossy(&units[..(length as usize).min(units.len())])
    };
    let (name, domain) = (text(&name, name_length), text(&domain, domain_length));
    if name.is_empty() {
        written
    } else if domain.is_empty() {
        format!("{name} ({written})")
    } else {
        format!("{domain}\\{name} ({written})")
    }
}

/// Whether `whom` is the system, the administrators, or the installer
/// of Windows: those who can write everywhere anyway.
fn administers(whom: PSID) -> bool {
    is_well_known(whom, WinLocalSystemSid)
        || is_well_known(whom, WinBuiltinAdministratorsSid)
        || sid_text(whom) == TRUSTED_INSTALLER
}

/// Whether `whom` is a group that every user of the computer is in.
fn is_everybody(whom: PSID) -> bool {
    [
        WinWorldSid,
        WinAuthenticatedUserSid,
        WinBuiltinUsersSid,
        WinInteractiveSid,
    ]
    .into_iter()
    .any(|group| is_well_known(whom, group))
}

/// Who else can write into an open folder, a sentence for each: see
/// [`System::others_who_can_write`]. `named` is how a user or group is
/// written in a sentence.
fn who_else_can_write(open: &File, named: fn(PSID) -> String) -> io::Result<Vec<String>> {
    let mut owner: PSID = ptr::null_mut();
    let mut list: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is open for as long as `open` lives. The
    // owner and the access list are asked for, so the pointers for
    // the group and the other list may be null. `owner`, `list`
    // and `descriptor` are each a place for one pointer, which the
    // function fills in on success.
    let status = unsafe {
        GetSecurityInfo(
            open.as_raw_handle(),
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
    // The owner and the list are pointers into this memory, which
    // lives to the end of the function.
    let _descriptor = Local(descriptor);

    let mut others = Vec::new();
    if owner.is_null() {
        others.push("Windows names no owner for it".to_owned());
    } else if !administers(owner) {
        others.push(format!(
            "it belongs to {}, who can change who may put files into it",
            named(owner)
        ));
    }
    if list.is_null() {
        others.push(
            "it has no list of access rights, which lets everybody do everything with it"
                .to_owned(),
        );
        return Ok(others);
    }

    let mut size = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `list` points to the access list inside the
    // descriptor above. `size` is writable for the length that is
    // given with it, which is what this question is answered with.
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
    // Who, in the form that Windows writes a user or group in, and
    // what was found for them: into the folder itself, and into
    // what is made in it from here on.
    let mut found: Vec<(String, PSID, bool, bool)> = Vec::new();
    let mut everybody = (false, false);
    for index in 0..size.AceCount {
        let mut entry: *mut c_void = ptr::null_mut();
        // SAFETY: `list` is the access list above and `index` is
        // below the number of its entries. `entry` is a place for
        // one pointer, which the function fills in on success.
        if unsafe { GetAce(list, index, &raw mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the function succeeded, so `entry` points to an
        // entry of the list, and every entry begins with this
        // header.
        let header = unsafe { entry.cast::<ACE_HEADER>().read_unaligned() };
        // An entry that refuses, or one of a kind that names what
        // it is about in another way, allows nothing here.
        if !matches!(header.AceType, ALLOWS | ALLOWS_ON_A_CONDITION)
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
        {
            continue;
        }
        let allowed = entry.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: the entry is of the kind that has this layout,
        // and is at least as long as it: both were checked above.
        let rights = unsafe { (&raw const (*allowed).Mask).read_unaligned() };
        // SAFETY: as above. In an entry of this kind, the user or
        // group that it is for begins where this field is.
        let whom: PSID = unsafe { (&raw mut (*allowed).SidStart).cast::<c_void>() };
        if rights & (PUTS_IN | SAYS_WHO_MAY) == 0 || administers(whom) {
            continue;
        }
        // "Whoever made it" and "whoever owns it" stand for a user
        // that the entry does not name: the owner was looked at
        // above.
        if is_well_known(whom, WinCreatorOwnerSid) || is_well_known(whom, WinCreatorOwnerRightsSid)
        {
            continue;
        }
        let flags = u32::from(header.AceFlags);
        // An entry can be for the folder itself, or only for what
        // is made in it from here on.
        let here = flags & INHERIT_ONLY_ACE == 0;
        let later = flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) != 0;
        if !here && !later {
            continue;
        }
        if is_everybody(whom) {
            everybody.0 |= here;
            everybody.1 |= !here;
            continue;
        }
        let who = sid_text(whom);
        match found.iter_mut().find(|(known, ..)| *known == who) {
            Some(known) => {
                known.2 |= here;
                known.3 |= !here;
            }
            None => found.push((who, whom, here, !here)),
        }
    }
    let said = |who: &str, here: bool| {
        if here {
            format!("{who} can put files into it")
        } else {
            format!("{who} can write to what is made in it")
        }
    };
    if everybody.0 || everybody.1 {
        others.push(said("every user of this computer", everybody.0));
    }
    let more = found.len().saturating_sub(NAMED_WRITERS);
    // The pointers lead into the descriptor, which is still there.
    for (_, whom, here, _) in found.iter().take(NAMED_WRITERS) {
        others.push(said(&named(*whom), *here));
    }
    if more > 0 {
        others.push(format!(
            "{more} more {} can write there",
            if more == 1 {
                "user or group"
            } else {
                "users or groups"
            }
        ));
    }
    Ok(others)
}

/// The names of volumes that hold for everybody, in Windows' own layer
/// below the usual one: `\GLOBAL??\Volume{...}\` is the top of a volume.
/// The usual layer writes `\\?\`, which that layer looks up among the
/// names of whoever the thread is at that moment first, and a user can
/// define a name there that looks like a volume's.
///
/// Three questions still go by the usual layer's name of a volume:
/// whether a volume [is there](is_there), how [its disk](disk_of) is
/// connected, and where the two folders are that Windows itself names,
/// when the module is made. None of them is asked while a thread acts
/// with a caller's rights, so the names are looked up among those of
/// the service's own account, which no user defines. A question that
/// is ever asked with a caller's rights on must not go that way.
const FOR_EVERYBODY: &str = r"\GLOBAL??\Volume{";

/// What a folder on the way to a place is opened for: to be asked what
/// it is, and no more. The next name is opened from it without a right
/// to pass through on this handle, for a program that Windows lets
/// pass through folders anyway: that is every program unless somebody
/// took the privilege away, and the installed service keeps it by its
/// registration. A whole path asks no folder on its way for more, so
/// the way name by name stops at no folder that a whole path goes
/// through.
const ON_THE_WAY: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// What the folder at a place is opened for: to be asked what it is
/// and who may do what with it.
const TO_ASK: u32 = READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// And to be listed besides.
const TO_LIST: u32 = TO_ASK | FILE_LIST_DIRECTORY;

/// The part of the mark on a file that stands for another place which
/// says so: junctions and symbolic links have it, and so has every
/// other mark of that kind, whoever made it. A folder that a cloud
/// service fills in carries a mark without it, and is a folder.
const STANDS_FOR_ANOTHER_NAME: u32 = 0x2000_0000;

/// How one step of the way to a place went, when it did not open
/// anything.
enum Stopped {
    /// Nothing of that name is there, or what is above it is no folder.
    NotFound,
    /// A folder was asked for, and what is there is none.
    NoFolder,
    /// Another program holds it in a way that makes Windows ask that
    /// program first, and has not let go.
    Held,
    /// Windows refused, with what it said.
    Refused(io::Error),
}

/// Opens one name: `name` in the folder that `from` is open on, or, if
/// `from` is null, the whole name of the top of a volume.
///
/// What has the name is opened as what it is. A link is not gone
/// through: it is opened as the link, and [`what_it_is`] then says so.
/// Nothing that the name leads to is spoken to if it is a link, which
/// is the point of going one name at a time: a whole path is resolved
/// by Windows in one go, through any link in the middle of it, and
/// what is at the end of the link has been spoken to before the
/// service can ask where it is.
///
/// The open does not wait for a program that holds the file back, and
/// if the name is a pipe after all, what answers there learns who
/// asked and cannot act for the service.
fn one_name(from: HANDLE, name: &[u16], access: u32, a_folder: bool) -> Result<File, Stopped> {
    let mut options = FILE_OPEN_REPARSE_POINT
        | FILE_SYNCHRONOUS_IO_NONALERT
        | FILE_OPEN_FOR_BACKUP_INTENT
        | FILE_COMPLETE_IF_OPLOCKED;
    if a_folder {
        options |= FILE_DIRECTORY_FILE;
    }
    // Upper and lower case as the usual layer has them: a folder whose
    // name is written in other letters since it was named is still
    // found.
    match in_the_layer_below(from, name, access, options, OBJ_CASE_INSENSITIVE) {
        // Opened, and another program is still being asked to let go:
        // the handle is there, and reading through it would wait for
        // that program. It is closed, and the service does not wait.
        Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => Err(Stopped::Held),
        Ok((open, _)) => Ok(open),
        Err(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND) => Err(Stopped::NotFound),
        Err(STATUS_NOT_A_DIRECTORY) => Err(Stopped::NoFolder),
        Err(status) => Err(Stopped::Refused(in_words(status))),
    }
}

/// Whether `name` is one name, as a listing gives one: nothing that
/// leads out of a folder or further down in it, and no second stream of
/// a file. What is not is refused before anything is looked up.
fn is_one_name(name: &[u16]) -> Result<(), Unopened> {
    let one_name = !name.is_empty()
        && name != [u16::from(b'.')]
        && name != [u16::from(b'.'); 2]
        && !name.iter().any(|&unit| {
            unit == 0
                || unit == u16::from(b'\\')
                || unit == u16::from(b'/')
                || unit == u16::from(b':')
        });
    if one_name {
        Ok(())
    } else {
        Err(Unopened::Failed(io::Error::new(
            io::ErrorKind::InvalidInput,
            "what is to be opened in a folder is not one name",
        )))
    }
}

/// Opens the folder called `name` in the folder that `from` is open
/// on, to be listed: see [`Tree::folder`].
///
/// As what it is, which is how a folder on the way to a place is
/// opened too: a link under the name is opened as the link, nothing
/// that it leads to is spoken to, and what was opened then says that
/// it is one. Nothing is read through this opening but the names in
/// the folder. The name is taken as it is written, because it comes
/// from a listing.
///
/// Unlike a folder on the way to a place, it is not opened with the
/// word that lets a program which has switched on the right to back
/// files up go into what is closed to it. The installed service does
/// not keep that right, so nothing follows from it there. A service
/// that an administrator starts in a terminal has the right switched
/// off unless something switches it on, and if something did, a walk
/// by paths would go into a closed folder that this one stays out of.
fn a_folder_by_name(from: HANDLE, name: &[u16]) -> Result<File, Unopened> {
    is_one_name(name)?;
    let options = FILE_DIRECTORY_FILE
        | FILE_OPEN_REPARSE_POINT
        | FILE_SYNCHRONOUS_IO_NONALERT
        | FILE_COMPLETE_IF_OPLOCKED;
    let open = match in_the_layer_below(from, name, TO_WALK, options, 0) {
        Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => return Err(Unopened::Held),
        Ok((open, _)) => open,
        Err(
            STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_DELETE_PENDING,
        ) => return Err(Unopened::NotThere),
        Err(STATUS_NOT_A_DIRECTORY) => return Err(Unopened::Other("a file")),
        Err(status) => return Err(Unopened::Failed(in_words(status))),
    };
    let (attributes, mark) = what_it_is(open.as_raw_handle()).map_err(Unopened::Failed)?;
    if is_a_link(attributes, mark) {
        return Err(Unopened::Link);
    }
    Ok(open)
}

/// What a folder is opened for when a scan walks into it: to be
/// listed, and to be asked what it is.
const TO_WALK: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// What a file is opened for when a scan reads it: its content, and to
/// be asked what it is.
const TO_READ: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// Opens the file called `name` in the folder that `from` is open on,
/// to be read from front to back: see [`Tree::file`].
///
/// `links` is how the name is read. The service says
/// [`OBJ_DONT_REPARSE`] there and nothing else, by which Windows
/// refuses a link of any kind before anything that it leads to is
/// spoken to. A test says nothing there, to show what that reaches.
///
/// Three things are different from the way that a folder on the way to
/// a place is opened, in [`one_name`]:
///
/// - **Not as what it is.** That option opens a link as the link, which
///   a walk wants of a folder. It also tells the parts of Windows that
///   put a file's content together to stay out of the way, and what is
///   then read of a file that is kept in another form is not the
///   file's content. So a link is refused here by the word to go
///   through none, and nothing is read through an opening that was
///   made as what it is.
/// - **Nothing that is a folder.** A folder that stands under the name
///   since the folder was listed is refused by Windows.
/// - **The name as it is written**, in upper and lower case: it comes
///   from a listing, and what is opened is what was listed. Where
///   Windows takes the two for the same anyway, which it does unless
///   it was told otherwise, that changes nothing.
fn a_file_by_name(from: HANDLE, name: &[u16], links: u32) -> Result<File, Unopened> {
    is_one_name(name)?;
    let options = FILE_NON_DIRECTORY_FILE
        | FILE_SYNCHRONOUS_IO_NONALERT
        | FILE_SEQUENTIAL_ONLY
        | FILE_COMPLETE_IF_OPLOCKED;
    match in_the_layer_below(from, name, TO_READ, options, links) {
        // Opened, and another program is still being asked to let go.
        // A read through this would wait for that program, so it is
        // closed here, unread.
        Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => Err(Unopened::Held),
        Ok((open, _)) => Ok(open),
        // Also a file that is being removed while another program still
        // has it open, and any name in a folder that was removed while
        // it is held here. Windows keeps such a name until the last
        // program lets go, and the usual layer reads what it says of it
        // as a refusal. It is gone, and a report should not call it
        // closed to the scan.
        Err(
            STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_DELETE_PENDING,
        ) => Err(Unopened::NotThere),
        Err(STATUS_REPARSE_POINT_ENCOUNTERED) => Err(Unopened::Link),
        Err(STATUS_FILE_IS_A_DIRECTORY) => Err(Unopened::Other("a folder")),
        Err(status) => Err(Unopened::Failed(in_words(status))),
    }
}

impl Tree for Windows {
    fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        let name: Vec<u16> = name.encode_wide().collect();
        a_folder_by_name(folder.as_raw_handle(), &name)
    }

    fn listing(&self) -> Box<dyn Listing> {
        Box::new(Entries::new())
    }

    fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        let name: Vec<u16> = name.encode_wide().collect();
        a_file_by_name(folder.as_raw_handle(), &name, OBJ_DONT_REPARSE)
    }
}

/// What Windows' layer below says with a number, as an error of the
/// usual kind.
fn in_words(status: NTSTATUS) -> io::Error {
    // SAFETY: the function takes a number and gives a number.
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)
}

/// Opens what is there under `name`, in the folder that `from` is open
/// on or, with a null `from`, by a whole name of Windows' layer below:
/// the one call of that layer that this module makes to open anything.
/// Returns what was opened with what Windows said, which is not always
/// plain success, or what it said when nothing was opened.
fn in_the_layer_below(
    from: HANDLE,
    name: &[u16],
    access: u32,
    options: u32,
    how_the_name_is_read: u32,
) -> Result<(File, NTSTATUS), NTSTATUS> {
    let Ok(bytes) = u16::try_from(name.len() * 2) else {
        // Longer than the layer takes a name: no such name is there.
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    };
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    // If what is opened is a pipe after all, what answers there learns
    // who asked, and cannot act for the service.
    let whose = SECURITY_QUALITY_OF_SERVICE {
        Length: size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32,
        ImpersonationLevel: SecurityIdentification,
        ContextTrackingMode: 0,
        EffectiveOnly: true,
    };
    let what = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: from,
        ObjectName: &raw const name,
        Attributes: how_the_name_is_read,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: &raw const whose,
    };
    let mut handle: HANDLE = ptr::null_mut();
    let mut how_it_went = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` and `how_it_went` are places for what the
    // function writes. `what`, and the name and the words about whose
    // rights that it points to, live through the call, and the name's
    // buffer is readable for the length that is given with it; the
    // function does not write to it. `from` is null or a handle that
    // the caller holds open. Nothing is created: the disposition is to
    // open what is there, so no size and no extended attributes are
    // given.
    let status: NTSTATUS = unsafe {
        NtCreateFile(
            &raw mut handle,
            access,
            &raw const what,
            &raw mut how_it_went,
            ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            options,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(status);
    }
    // SAFETY: the call succeeded, so `handle` is an open handle that
    // nobody else has, and the file closes it.
    Ok((unsafe { File::from_raw_handle(handle) }, status))
}

/// What an open file is: its attributes, and the mark that it carries
/// if it stands for something else. Asked of the open file, not of a
/// look at its name before or after.
fn what_it_is(handle: HANDLE) -> io::Result<(u32, u32)> {
    let mut about = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the handle is open for as long as the caller's file
    // lives. `about` is writable for the length that is given with it.
    let asked = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&raw mut about).cast::<c_void>(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if asked == 0 {
        let error = io::Error::last_os_error();
        // The file systems that a stick has, FAT and exFAT, do not
        // answer this question at all: they say that it is put wrongly.
        // Nothing on them can stand for another place, so there is no
        // mark to ask for, and what is open is asked for its attributes
        // the plain way.
        if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_INVALID_PARAMETER)
            && let Some(attributes) = where_nothing_stands_for_another_place(handle)
        {
            return Ok((attributes, 0));
        }
        return Err(error);
    }
    Ok((about.FileAttributes, about.ReparseTag))
}

/// The attributes of what is open, if it is on a volume whose file
/// system says of itself that nothing on it stands for another place.
/// Nothing if the file system has such things, or if either question
/// has no answer: then the caller's question stays unanswered, as it
/// was.
fn where_nothing_stands_for_another_place(handle: HANDLE) -> Option<u32> {
    let (flags, _) = volume_of(handle).ok()?;
    if flags & FILE_SUPPORTS_REPARSE_POINTS != 0 {
        return None;
    }
    let mut about = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open for as long as the caller's file
    // lives, and `about` is writable.
    let asked = unsafe { GetFileInformationByHandle(handle, &raw mut about) };
    if asked == 0 {
        return None;
    }
    the_plain_answer(about.dwFileAttributes)
}

/// What the plain answer is taken for. A file system that says of
/// itself that nothing on it stands for another place, and then says
/// of what is open that it does, contradicts itself. The file systems
/// of Windows do not; one of another maker's can, of the kind that
/// shows an archive, a phone or a store on the network as a drive.
/// Such an answer would come without the mark that says what kind of
/// thing it is, and a folder like that would be walked as a real one.
/// So it is no answer, and what is open stays what it was before: not
/// said to be a folder or a file. Asked for by the review, which read
/// it and met no such file system.
fn the_plain_answer(attributes: u32) -> Option<u32> {
    (attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0).then_some(attributes)
}

/// Whether attributes and a mark are those of a link: of something
/// that stands for another place.
fn is_a_link(attributes: u32, mark: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && mark & STANDS_FOR_ANOTHER_NAME != 0
}

/// The name of the top of `volume` in the layer below, and the names
/// of a place as that layer takes them, one at a time.
fn for_the_layer_below(place: &Place) -> io::Result<(Vec<u16>, Vec<Vec<u16>>)> {
    let inside = place
        .volume
        .strip_prefix(VOLUME)
        .and_then(|rest| rest.strip_suffix(r"}\"))
        .filter(|inside| !inside.contains(['\\', '/', '{', '}', ':', '\0']))
        .ok_or_else(|| {
            io::Error::other("the place is on a volume that Windows does not name like that")
        })?;
    // With the stroke at its end: without it the name is the volume's,
    // and not that of the folder at its top.
    let top = format!(r"{FOR_EVERYBODY}{inside}}}\");
    let mut names = Vec::with_capacity(place.names.len());
    for name in &place.names {
        // One name means one name. They come from Windows, and have
        // been in a file since.
        if name.is_empty() || name == "." || name == ".." || name.contains(['\\', '/', ':', '\0']) {
            return Err(io::Error::other(
                "the place has a name in it that is no name of a file",
            ));
        }
        names.push(name.encode_utf16().collect());
    }
    Ok((top.encode_utf16().collect(), names))
}

impl Windows {
    /// One look at what is at `place`, opened for `access`: see
    /// [`System::open`].
    ///
    /// The top of the volume is opened by the volume's own name, which
    /// no user can move, and every name below it from the folder
    /// before it. What stops the way, and what that means:
    ///
    /// | What is found | What it is |
    /// |---|---|
    /// | A name that is not there, or a file where a folder of the way was | Nothing is at the place: an answer |
    /// | A link at a name on the way | No answer: the folder may be where it was, behind a name that somebody changed. The service does not go through the link to see |
    /// | A link, or a file, at the last name | Something else is at the place: an answer |
    /// | Windows refuses, or another program holds a folder back | No answer |
    fn open_once(place: &Place, access: u32) -> Result<File, NotOpened> {
        let (top, names) = for_the_layer_below(place).map_err(NotOpened::Failed)?;
        let held = || {
            NotOpened::Failed(io::Error::other(
                "another program holds it back, and the service does not wait for that",
            ))
        };
        let a_volume = names.is_empty();
        let mut at = one_name(
            ptr::null_mut(),
            &top,
            if a_volume { access } else { ON_THE_WAY },
            true,
        )
        .map_err(|stopped| {
            // A drive that was taken out is another thing than a
            // folder that is gone: the folder may be on it still. And
            // a volume that Windows knows of and whose top is not to
            // be had says nothing about what is on it.
            if !is_there(&place.volume) {
                return NotOpened::NoVolume;
            }
            match stopped {
                Stopped::NotFound | Stopped::NoFolder => NotOpened::NoVolume,
                Stopped::Held => held(),
                Stopped::Refused(error) => NotOpened::Failed(error),
            }
        })?;
        // From here on the volume is there: its top is held open. So
        // "nothing is there" below is an answer from a volume that
        // answers.
        for (index, name) in names.iter().enumerate() {
            let last = index + 1 == names.len();
            let next = one_name(
                at.as_raw_handle(),
                name,
                if last { access } else { ON_THE_WAY },
                !last,
            );
            let next = match next {
                Ok(next) => next,
                Err(Stopped::NotFound) => return Err(NotOpened::NotThere),
                Err(Stopped::Held) => return Err(held()),
                Err(Stopped::Refused(error)) => return Err(NotOpened::Failed(error)),
                // On the way, and no folder. A file there means that
                // the folder of the place is gone. A link to a file is
                // a link: it is looked at once more, as whatever it
                // is, to tell the two apart.
                Err(Stopped::NoFolder) => {
                    let it = one_name(
                        at.as_raw_handle(),
                        name,
                        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                        false,
                    );
                    match it {
                        Ok(it) => {
                            let (attributes, mark) =
                                what_it_is(it.as_raw_handle()).map_err(NotOpened::Failed)?;
                            if is_a_link(attributes, mark) {
                                return Err(super::a_link_on_the_way(index + 1, names.len()));
                            }
                            return Err(NotOpened::NotThere);
                        }
                        Err(Stopped::NotFound | Stopped::NoFolder) => {
                            return Err(NotOpened::NotThere);
                        }
                        Err(Stopped::Held) => return Err(held()),
                        Err(Stopped::Refused(error)) => return Err(NotOpened::Failed(error)),
                    }
                }
            };
            // A link is what Windows marks as standing for another
            // place: a junction, a symbolic link. A folder can carry a
            // mark of another kind, as one that a cloud service fills
            // in does, and is a folder all the same: the listing of a
            // scan goes into it, so it can be left out.
            let (attributes, mark) = what_it_is(next.as_raw_handle()).map_err(NotOpened::Failed)?;
            if is_a_link(attributes, mark) {
                return Err(if last {
                    NotOpened::NoFolder("a link")
                } else {
                    super::a_link_on_the_way(index + 1, names.len())
                });
            }
            if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                // Only the last name is opened without asking for a
                // folder.
                return Err(NotOpened::NoFolder("a file"));
            }
            at = next;
        }
        Ok(at)
    }
}

/// One name in a folder as Windows' listing gives it.
struct Raw {
    name: Vec<u16>,
    attributes: u32,
    /// The mark of something that stands for something else. Windows
    /// puts it where the size of the extended attributes is for
    /// everything else, so it means a mark only where the attributes
    /// say that there is one.
    mark: u32,
}

/// The listing of an open folder, read through the handle: the folder
/// that is listed is the one that was opened, and not whatever a path
/// leads to a moment later. Windows keeps where the listing is with
/// the open folder, and gives a batch of names at a time.
struct Entries {
    /// In units of eight bytes, so that it begins where the structures
    /// of the answer may begin.
    answer: Vec<u64>,
    /// Where the next entry of the batch at hand begins, if it has one
    /// more.
    at: Option<usize>,
    begun: bool,
    over: bool,
}

impl Entries {
    fn new() -> Self {
        Self {
            answer: vec![0_u64; 2 * 1024],
            at: None,
            begun: false,
            over: false,
        }
    }

    /// One number of four bytes of the answer, wherever it lies.
    fn number(&self, at: usize) -> io::Result<u32> {
        if at
            .checked_add(4)
            .is_none_or(|end| end > self.answer.len() * 8)
        {
            return Err(not_whole());
        }
        // SAFETY: the four bytes from `at` lie within `answer`, as was
        // just asked, and a number may be read from any bytes.
        Ok(unsafe { ptr::read_unaligned(self.answer.as_ptr().cast::<u8>().add(at).cast::<u32>()) })
    }

    /// The entry that begins at `at`, and how far it is to the one
    /// after it: nought if it is the last of its batch.
    fn read(&self, at: usize) -> io::Result<(Raw, usize)> {
        let size = self.answer.len() * 8;
        let next =
            self.number(at + std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, NextEntryOffset))?;
        let attributes =
            self.number(at + std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes))?;
        let length =
            self.number(at + std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength))? as usize;
        let mark = self.number(at + std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, EaSize))?;
        let begins = at + std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        if !length.is_multiple_of(2) || begins.checked_add(length).is_none_or(|end| end > size) {
            return Err(not_whole());
        }
        let name: Vec<u16> = (0..length / 2)
            .map(|index| {
                // SAFETY: the two bytes lie within `answer`: the whole
                // name does, as was just asked.
                unsafe {
                    ptr::read_unaligned(
                        self.answer
                            .as_ptr()
                            .cast::<u8>()
                            .add(begins + index * 2)
                            .cast::<u16>(),
                    )
                }
            })
            .collect();
        Ok((
            Raw {
                name,
                attributes,
                mark,
            },
            next as usize,
        ))
    }

    /// The next name in the folder that `open` is open on, which is
    /// the same at every call. Not the folder's names for itself and
    /// for the folder above it. After an error the listing is over.
    fn next(&mut self, open: &File) -> Option<io::Result<Raw>> {
        loop {
            if self.over {
                return None;
            }
            let at = match self.at {
                Some(at) => at,
                None => {
                    let class = if self.begun {
                        FileIdBothDirectoryInfo
                    } else {
                        FileIdBothDirectoryRestartInfo
                    };
                    // SAFETY: the handle is open for as long as `open`
                    // lives, and `answer` is writable for the length
                    // that is given with it.
                    let asked = unsafe {
                        GetFileInformationByHandleEx(
                            open.as_raw_handle(),
                            class,
                            self.answer.as_mut_ptr().cast::<c_void>(),
                            (self.answer.len() * 8) as u32,
                        )
                    };
                    if asked == 0 {
                        self.over = true;
                        let error = io::Error::last_os_error();
                        if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_MORE_FILES)
                        {
                            return None;
                        }
                        return Some(Err(error));
                    }
                    self.begun = true;
                    0
                }
            };
            let (raw, next) = match self.read(at) {
                Ok(read) => read,
                Err(error) => {
                    self.over = true;
                    return Some(Err(error));
                }
            };
            self.at = match next {
                0 => None,
                next => match at.checked_add(next) {
                    Some(at) => Some(at),
                    None => {
                        self.over = true;
                        return Some(Err(not_whole()));
                    }
                },
            };
            if raw.name == [u16::from(b'.')] || raw.name == [u16::from(b'.'); 2] {
                continue;
            }
            return Some(Ok(raw));
        }
    }
}

fn not_whole() -> io::Error {
    io::Error::other("Windows answered with a listing that is not whole")
}

impl Listing for Entries {
    fn next(&mut self, folder: &File) -> Option<io::Result<Entry>> {
        Some(Self::next(self, folder)?.map(|raw| Entry {
            name: OsString::from_wide(&raw.name),
            // A link is known by its mark, and a mark is there only
            // where the attributes say so. Whatever carries another
            // mark is opened and asked.
            kind: if is_a_link(raw.attributes, raw.mark) {
                Kind::Link
            } else if raw.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                Kind::Folder
            } else {
                Kind::File
            },
            // Known by the attributes alone: Windows keeps the mark of
            // such a file from a program that asks.
            not_on_this_disk: content_is_elsewhere(raw.attributes),
        }))
    }
}

/// The folders that are directly in an open folder, and no links to
/// folders: what the look below a folder of the list goes by.
fn folders_of(open: &File) -> io::Result<Listed> {
    let mut entries = Entries::new();
    let mut listed = Listed::default();
    while let Some(entry) = entries.next(open) {
        let entry = entry?;
        if entry.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            && !is_a_link(entry.attributes, entry.mark)
        {
            match String::from_utf16(&entry.name) {
                Ok(name) => listed.folders.push(name),
                Err(_) => listed.without_a_place += 1,
            }
        }
    }
    listed.folders.sort();
    Ok(listed)
}

/// The name, in the layer below, of a path that a scan is to start at:
/// the path under the name that this layer has for the drives of
/// whoever the thread is at that moment. A caller's own letters are
/// found there with the caller's rights on.
///
/// Only a path on a drive, in the form in which every name is taken as
/// it is written, gets such a name: the layer takes a name as it
/// stands, so a path that the usual layer would still have to work out
/// would name something else or nothing. The stroke behind the drive's
/// colon has to be there: a drive's letter and colon alone are the
/// whole volume in that layer and no folder. And there is no colon
/// behind that one: in a name it begins the name of a stream of a
/// file, and those are not what a scan starts at.
fn for_a_start(path: &Path) -> io::Result<Vec<u16>> {
    let refuse = |why: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, why.to_owned()));
    let written: Vec<u16> = path.as_os_str().encode_wide().collect();
    let exact: Vec<u16> = r"\\?\".encode_utf16().collect();
    let Some(rest) = written.strip_prefix(exact.as_slice()) else {
        return refuse("a scan starts at a path in the form in which every name is taken as it is");
    };
    let colon = u16::from(b':');
    let [letter, after_it, stroke, behind @ ..] = rest else {
        return refuse("a scan starts at a path on a drive");
    };
    let a_letter = u8::try_from(*letter).is_ok_and(|letter| letter.is_ascii_alphabetic());
    if !a_letter || *after_it != colon || *stroke != u16::from(b'\\') {
        return refuse("a scan starts at a path on a drive");
    }
    if behind.contains(&colon) || behind.contains(&0) {
        return refuse("a scan does not start at a name with a colon in it");
    }
    let mut name: Vec<u16> = r"\??\".encode_utf16().collect();
    name.extend_from_slice(rest);
    Ok(name)
}

/// What a scan starts at is opened for: to be read if it is a file, to
/// be listed if it is a folder, which is the same right under two
/// names, and to be asked what it is. Not the right to pass through,
/// which on a file is the right to run it: a file that its caller may
/// read and not run would be refused.
const TO_START: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

impl System for Windows {
    fn open(&self, place: &Place) -> Result<File, NotOpened> {
        super::twice(|| Self::open_once(place, TO_ASK))
    }

    fn start(&self, path: &Path) -> Result<Started, NotStarted> {
        let name = for_a_start(path).map_err(NotStarted::Failed)?;
        // One call, and neither told to open only a folder nor only a
        // file: with two calls something could be put there between
        // them. Links are gone through, on the way and at the end: it
        // is the caller's path. Told to come back at once. Not opened
        // with the word for a program that may back files up, and the
        // caller's own names for drives are the ones that count: the
        // word that would have the service's used instead is not given.
        let options = FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED;
        let open = match in_the_layer_below(
            ptr::null_mut(),
            &name,
            TO_START,
            options,
            OBJ_CASE_INSENSITIVE,
        ) {
            Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => return Err(NotStarted::Held),
            Ok((open, _)) => open,
            Err(status) => return Err(NotStarted::Failed(in_words(status))),
        };
        // What was opened is asked what it is before anything is read
        // through it. A link at the end can lead to a pipe or a device,
        // and those are no files of a disk.
        // SAFETY: the handle is open for as long as `open` lives.
        if unsafe { GetFileType(open.as_raw_handle()) } != FILE_TYPE_DISK {
            return Err(NotStarted::Other("a pipe or a device"));
        }
        // A whole volume is of a disk too, and does not answer this.
        let (attributes, _) =
            what_it_is(open.as_raw_handle()).map_err(|error| NotStarted::does_not_say(&error))?;
        if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            Ok(Started::Folder(open))
        } else {
            Ok(Started::File(open))
        }
    }

    fn open_to_list(&self, place: &Place) -> Result<File, NotOpened> {
        super::twice(|| Self::open_once(place, TO_LIST))
    }

    fn is_the_volume_of(&self, place: &Place, number: &str) -> io::Result<bool> {
        // The top of the volume that is there now has a number like
        // every folder, and that number begins with the volume's own.
        let top = Self::open_once(
            &Place {
                volume: place.volume.clone(),
                names: Vec::new(),
            },
            ON_THE_WAY,
        )
        .map_err(|not_opened| match not_opened {
            NotOpened::Failed(error) => error,
            _ => io::Error::other("the top of its volume is not to be had"),
        })?;
        // A volume whose file system gives its folders no such number
        // is the volume of no number: another medium, of another kind.
        let (flags, _) = volume_of(top.as_raw_handle())?;
        if flags & FILE_SUPPORTS_OPEN_BY_FILE_ID == 0 {
            return Ok(false);
        }
        let of_the_top = self.number_of(&top)?;
        Ok(super::volume_part(&of_the_top) == super::volume_part(number))
    }

    fn number_of(&self, open: &File) -> io::Result<String> {
        let handle = open.as_raw_handle();
        let (flags, file_system) = volume_of(handle)?;
        if flags & FILE_SUPPORTS_OPEN_BY_FILE_ID == 0 {
            return Err(io::Error::other(format!(
                "its file system ({file_system}) gives a folder no number that stays with it"
            )));
        }
        let mut number = FILE_ID_INFO::default();
        // SAFETY: the handle is open for as long as `open` lives.
        // `number` is writable for the length that is given with it,
        // and the function writes no further.
        let asked = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&raw mut number).cast::<c_void>(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if asked == 0 {
            let error = io::Error::last_os_error();
            // A file system can say that its files are found by a
            // number and still not answer this question, which asks
            // for the number in the one form that every file system
            // has: UDF and the file system of a CD, on a disc, say
            // that the question is put wrongly. To whoever named the
            // folder that comes to the same as no number, and it is
            // said in words and not in Windows' own for a wrong
            // question.
            if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_INVALID_PARAMETER) {
                return Err(io::Error::other(format!(
                    "its file system ({file_system}) does not say which number a folder has"
                )));
            }
            return Err(error);
        }
        let mut written = format!("{:016x}-", number.VolumeSerialNumber);
        for byte in number.FileId.Identifier {
            written.push_str(&format!("{byte:02x}"));
        }
        Ok(written)
    }

    fn owner_of(&self, open: &File) -> io::Result<String> {
        let mut owner: PSID = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: the handle is open for as long as `open` lives. Only
        // the owner is asked for, so the pointers for the group and the
        // two lists may be null. `owner` and `descriptor` are each a
        // place for one pointer, which the function fills in on
        // success.
        let status = unsafe {
            GetSecurityInfo(
                open.as_raw_handle(),
                SE_FILE_OBJECT,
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
        // The owner is a pointer into this memory, which lives to the
        // end of the function.
        let _descriptor = Local(descriptor);
        if owner.is_null() {
            return Err(io::Error::other("Windows names no owner for it"));
        }
        let written = sid_text(owner);
        if !written.starts_with("S-") {
            return Err(io::Error::other("Windows does not write down who owns it"));
        }
        Ok(written)
    }

    fn mark_of(&self, open: &File, make: bool) -> io::Result<Option<String>> {
        let handle = open.as_raw_handle();
        let (flags, file_system) = volume_of(handle)?;
        if flags & FILE_SUPPORTS_OBJECT_IDS == 0 {
            return Err(io::Error::other(format!(
                "its file system ({file_system}) keeps no mark for a folder"
            )));
        }
        Ok(object_id(handle, make)?.map(|mark| {
            let mut written = String::with_capacity(2 * mark.len());
            for byte in mark {
                written.push_str(&format!("{byte:02x}"));
            }
            written
        }))
    }

    fn others_who_can_write(&self, open: &File) -> io::Result<Vec<String>> {
        who_else_can_write(open, named)
    }

    fn open_to_others(&self, open: &File) -> io::Result<bool> {
        // The same look, without asking for anybody's name: that can
        // take a question to another computer, and this is asked of
        // every folder of the list before every scan.
        Ok(!who_else_can_write(open, sid_text)?.is_empty())
    }

    fn folders_in(&self, place: &Place) -> io::Result<Listed> {
        // Opened as every folder of the list is, from the top of its
        // volume and through no link, and listed through what was
        // opened. Once, where a look at an entry asks twice: nothing
        // ends by this answer, and a folder that is not found is a
        // look below that did not get everywhere.
        let open = Self::open_once(place, TO_LIST).map_err(|not_opened| match not_opened {
            NotOpened::Failed(error) => error,
            NotOpened::NotThere => io::Error::from(io::ErrorKind::NotFound),
            NotOpened::NoVolume => io::Error::other("the drive that it is on is not there"),
            NotOpened::NoFolder(what) => io::Error::other(format!("there is {what} at its place")),
        })?;
        folders_of(&open)
    }

    fn can_be_taken_out(&self, place: &Place) -> bool {
        let volume = wide(&place.volume);
        // SAFETY: `volume` ends in a zero and lives through the call.
        let kind = unsafe { GetDriveTypeW(volume.as_ptr()) };
        if matches!(kind, DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK) {
            return true;
        }
        // Windows calls a disk in a case that is plugged in "fixed",
        // like one that is built in. How the disk is connected tells
        // them apart where the connection is one for plugging in. A
        // volume that does not say, as one that is spread over several
        // disks may not, is taken for built in.
        disk_of(&place.volume).is_ok_and(|(connection, medium_comes_out)| {
            medium_comes_out || PLUGGED_IN.contains(&connection)
        })
    }

    fn named(&self) -> Vec<(Named, Place)> {
        self.named.clone()
    }

    fn written(&self, place: &Place) -> String {
        let names = place.names.join("\\");
        let volume = wide(&place.volume);
        let mut letters = [0_u16; 512];
        let mut length = 0;
        // SAFETY: `volume` ends in a zero and lives through the call.
        // `letters` is writable for the length that is given with it,
        // in units, and `length` is a place for one number.
        let asked = unsafe {
            GetVolumePathNamesForVolumeNameW(
                volume.as_ptr(),
                letters.as_mut_ptr(),
                letters.len() as u32,
                &raw mut length,
            )
        };
        // The answer is one path after another, each ended by a zero:
        // the first is the one that is shown.
        let first = letters
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(letters.len());
        if asked != 0 && first > 0 {
            let root = String::from_utf16_lossy(&letters[..first]);
            return format!("{root}{names}");
        }
        // A volume without a drive letter is written by its own name.
        format!("{}{names}", place.volume)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_TRACKING_INFORMATION, FileTrackingInformation, NtSetInformationFile,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
        PIPE_ACCESS_INBOUND,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_GET_EXTERNAL_BACKING, FSCTL_REQUEST_BATCH_OPLOCK, FSCTL_REQUEST_OPLOCK,
        FSCTL_SET_OBJECT_ID, FSCTL_SET_REPARSE_POINT, OPLOCK_LEVEL_CACHE_HANDLE,
        OPLOCK_LEVEL_CACHE_READ, REQUEST_OPLOCK_CURRENT_VERSION, REQUEST_OPLOCK_INPUT_BUFFER,
        REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

    use super::*;

    fn folder() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    /// Prints what Windows said, on a machine that the tests may
    /// change: a hosted runner, or the virtual machine for tests. The
    /// documents quote from that. On a developer's computer it would
    /// name that computer's user and where its files are, so there it
    /// is not printed.
    fn say(what: std::fmt::Arguments<'_>) {
        if std::env::var("WARDEN_SERVICE_INSTALL_TESTS").as_deref()
            == Ok("this-machine-may-be-changed")
        {
            println!("{what}");
        }
    }

    fn asked(path: &std::path::Path) -> Place {
        let windows = Windows::new();
        windows
            .place_of(&warden_engine::places::open_to_ask(path).unwrap())
            .unwrap()
    }

    /// Whether this is a machine that the tests may change, and whose
    /// answers the documents quote.
    fn on_a_machine_for_tests() -> bool {
        std::env::var("WARDEN_SERVICE_INSTALL_TESTS").as_deref()
            == Ok("this-machine-may-be-changed")
    }

    /// Opens what is at `path` with the rights that its owner has to
    /// change it, as a program of that user would.
    fn open_to_change(path: &Path) -> File {
        OpenOptions::new()
            .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE | WRITE_DAC)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap()
    }

    /// A mark as it is printed, and "none" for a file without one.
    fn written(mark: io::Result<Option<[u8; 16]>>) -> String {
        match mark {
            Ok(Some(mark)) => mark.iter().map(|byte| format!("{byte:02x}")).collect(),
            Ok(None) => "none".to_owned(),
            Err(error) => format!("not told ({error})"),
        }
    }

    /// Makes a link of the kind that every user may make: one folder
    /// that leads to another.
    fn junction(at: &std::path::Path, to: &std::path::Path) {
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(at)
            .arg(to)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    /// How a look at a place went, in a few words: for a test to
    /// compare, and to print.
    fn how(windows: &Windows, place: &Place) -> String {
        match windows.open(place) {
            Ok(_) => "opened".to_owned(),
            Err(NotOpened::NotThere) => "not there".to_owned(),
            Err(NotOpened::NoVolume) => "no volume".to_owned(),
            Err(NotOpened::NoFolder(what)) => format!("no folder: {what}"),
            Err(NotOpened::Failed(error)) => format!("no answer: {error}"),
        }
    }

    /// Sets the list of access rights of what is at `path` as a whole,
    /// from the notation that Windows has for one.
    fn rights(path: &Path, list: &str) {
        let descriptor = crate::win::Descriptor::from_text(list).unwrap();
        let name = wide(path.to_str().unwrap());
        // SAFETY: `name` ends in a zero and lives through the call. The
        // descriptor is one that Windows made, and is there for as long
        // as `descriptor` is. Only its list of access rights is asked
        // to be set.
        let set = unsafe {
            SetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor.as_ptr(),
            )
        };
        assert_ne!(set, 0, "{}", io::Error::last_os_error());
    }

    #[test]
    fn the_way_to_a_place_goes_through_no_link_and_each_stop_is_what_it_is() {
        let windows = Windows::new();
        let dir = folder();
        let (a, b) = (dir.path().join("a"), dir.path().join("a").join("b"));
        let games = b.join("games");
        fs::create_dir_all(games.join("saves")).unwrap();
        let place = asked(&games);
        let names = place.names.len();
        assert_eq!(how(&windows, &place), "opened");
        // What is in it, read through what was opened.
        assert_eq!(windows.folders_in(&place).unwrap().folders, ["saves"]);
        // And the top of its volume is a place like any other.
        let top = Place {
            volume: place.volume.clone(),
            names: Vec::new(),
        };
        assert_eq!(how(&windows, &top), "opened");

        // Somewhere else, with folders of the same names in it, for
        // links to lead to: whoever goes through a link finds a folder
        // of the right name there, with another folder in it.
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir_all(elsewhere.join("b").join("games").join("behind a link")).unwrap();
        fs::create_dir_all(elsewhere.join("games").join("behind a link")).unwrap();
        let kept = dir.path().join("kept");
        let on_the_way = |name_from_the_top: usize| {
            format!(
                "no answer: there is a link on the way to it, at name {name_from_the_top} of \
                 {names} from the top, and the service does not go through a link to see what \
                 is behind it"
            )
        };

        // A link at the last name. Something else is at the place: an
        // answer.
        fs::rename(&games, &kept).unwrap();
        junction(&games, &elsewhere.join("games"));
        assert_eq!(how(&windows, &place), "no folder: a link");
        assert!(windows.folders_in(&place).is_err());
        fs::remove_dir(&games).unwrap();
        fs::rename(&kept, &games).unwrap();
        assert_eq!(how(&windows, &place), "opened");

        // A link at the name above it. No answer: the folder may be
        // where it was, behind a name that somebody changed. And what
        // is behind the link is not listed.
        fs::rename(&b, &kept).unwrap();
        junction(&b, &elsewhere.join("b"));
        assert_eq!(how(&windows, &place), on_the_way(names - 1));
        let listed = windows.folders_in(&place);
        assert!(listed.is_err(), "{listed:?}");
        // The old way of opening goes through it, and finds the folder
        // that is behind the link.
        let through = the_old_way(&place).unwrap();
        assert_ne!(windows.place_of(&through).unwrap(), place);
        fs::remove_dir(&b).unwrap();
        fs::rename(&kept, &b).unwrap();
        assert_eq!(how(&windows, &place), "opened");

        // And at the name above that.
        fs::rename(&a, &kept).unwrap();
        junction(&a, &elsewhere);
        assert_eq!(how(&windows, &place), on_the_way(names - 2));
        assert!(windows.folders_in(&place).is_err());
        fs::remove_dir(&a).unwrap();
        fs::rename(&kept, &a).unwrap();
        assert_eq!(how(&windows, &place), "opened");

        // A folder on the way that lets its owner read it and set its
        // rights, and gives nobody the right to pass through. A whole
        // path goes through it, because Windows lets every program
        // pass through folders unless somebody took that away, and so
        // does the way name by name, which asks such a folder for no
        // more than what it is.
        rights(&b, "D:P(A;;0x160089;;;OW)");
        let name_by_name = how(&windows, &place);
        say(format_args!(
            "a folder on the way that gives nobody the right to pass through: name by name, \
             {name_by_name}; as one path, {:?}",
            the_old_way(&place).map(|_| "opened")
        ));
        assert_eq!(name_by_name, "opened");
        assert!(the_old_way(&place).is_ok());
        rights(&b, "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        assert_eq!(how(&windows, &place), "opened");

        // The folder itself, closed to whoever asks: no answer. Its
        // owner keeps the right to open it again, and no more.
        rights(&games, "D:P(A;;0x40080;;;OW)");
        let closed = windows.open(&place);
        say(format_args!(
            "a folder that is closed to whoever asks: {:?}",
            closed.as_ref().map(|_| "opened")
        ));
        assert!(
            matches!(&closed, Err(NotOpened::Failed(error))
                if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_ACCESS_DENIED)),
            "{closed:?}"
        );
        rights(
            &games,
            "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        );
        assert_eq!(how(&windows, &place), "opened");

        // A file at the last name: something else is at the place.
        fs::remove_dir_all(&games).unwrap();
        fs::write(&games, "x").unwrap();
        assert_eq!(how(&windows, &place), "no folder: a file");
        // A name that is not there: nothing is at the place. The last
        // name, a name on the way, and a file where a folder of the way
        // was.
        fs::remove_file(&games).unwrap();
        assert_eq!(how(&windows, &place), "not there");
        fs::remove_dir(&b).unwrap();
        assert_eq!(how(&windows, &place), "not there");
        fs::write(&b, "x").unwrap();
        assert_eq!(how(&windows, &place), "not there");
    }

    /// The whole path of a place, opened in one go by the usual layer:
    /// how the service opened a folder of the list before it went name
    /// by name. Kept here, so that a test can show what that reaches.
    fn the_old_way(place: &Place) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path_of(place)?)
    }

    /// A pipe that the test holds and listens at, to see whether
    /// anybody comes.
    struct Pipe {
        pipe: HANDLE,
        told: HANDLE,
        // Where Windows writes while it waits for a caller: it has to
        // stay where it is for as long as the pipe is there.
        _waiting: Box<OVERLAPPED>,
        there_at_once: bool,
    }

    impl Pipe {
        /// A pipe that a caller writes to.
        fn listening(name: &str) -> Self {
            Self::made(name, PIPE_ACCESS_INBOUND)
        }

        /// A pipe that a caller may read from as well: what opens a
        /// file to read it can open this.
        fn for_both_ways(name: &str) -> Self {
            Self::made(name, PIPE_ACCESS_DUPLEX)
        }

        fn made(name: &str, ways: u32) -> Self {
            let name = wide(name);
            // SAFETY: `name` ends in a zero and lives through the call.
            // The pipe is made with the access rights that Windows
            // gives one by default.
            let pipe = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    ways | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_WAIT,
                    1,
                    0,
                    0,
                    0,
                    ptr::null(),
                )
            };
            assert_ne!(pipe, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
            // SAFETY: an event without a name and with the default
            // rights, which stays set once it is set.
            let told = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            assert!(!told.is_null(), "{}", io::Error::last_os_error());
            let mut waiting = Box::new(OVERLAPPED {
                hEvent: told,
                ..Default::default()
            });
            // SAFETY: the pipe is open, and `waiting` stays where it
            // is, in its box, until the pipe is closed.
            let connected = unsafe { ConnectNamedPipe(pipe, &raw mut *waiting) };
            let error = io::Error::last_os_error();
            let said = error.raw_os_error().map(i32::cast_unsigned);
            let there_at_once = connected != 0 || said == Some(ERROR_PIPE_CONNECTED);
            assert!(there_at_once || said == Some(ERROR_IO_PENDING), "{error}");
            Self {
                pipe,
                told,
                _waiting: waiting,
                there_at_once,
            }
        }

        /// Whether a caller has come since the pipe began to listen,
        /// asked once and without waiting.
        fn somebody_came(&self) -> bool {
            // SAFETY: the event is open for as long as `self` is.
            self.there_at_once || unsafe { WaitForSingleObject(self.told, 0) } == WAIT_OBJECT_0
        }
    }

    impl Drop for Pipe {
        fn drop(&mut self) {
            // SAFETY: both handles are open, are this value's own, and
            // are closed once. Closing the pipe ends the waiting.
            unsafe {
                CloseHandle(self.pipe);
                CloseHandle(self.told);
            }
        }
    }

    /// The fault that this module had: a link further up in a place was
    /// gone through by the opening itself, and what the link led to was
    /// spoken to before the service asked where it was. Here the link
    /// leads to a pipe that the test holds, in two ways, and the pipe
    /// says whether anybody came.
    ///
    /// The old way of opening is tried first, each time, with a pipe of
    /// its own. If it reaches no pipe by either link, this test cannot
    /// tell a way of opening that reaches nobody from a link that leads
    /// nowhere, and fails.
    #[test]
    fn what_a_link_on_the_way_leads_to_sees_nobody() {
        if !on_a_machine_for_tests() {
            println!("not run: it takes the right to make a symbolic link, which CI's runner has");
            return;
        }
        let windows = Windows::new();
        let mut reached_by_the_old_way = Vec::new();
        let mut number = 0;
        for (which, target) in [
            ("this computer's own pipes", r"\\.\pipe\"),
            ("the pipes of a computer by its name", r"\\localhost\pipe\"),
        ] {
            for the_new_way in [false, true] {
                number += 1;
                let dir = folder();
                let up = dir.path().join("up");
                let games = up.join("games");
                fs::create_dir_all(&games).unwrap();
                let place = asked(&games);
                // The pipe is called what the link leads to, with the
                // rest of the place behind it.
                let name = format!("warden-test-{}-{number}", std::process::id());
                let pipe = Pipe::listening(&format!(r"\\.\pipe\{name}\games"));
                fs::rename(&up, dir.path().join("was up")).unwrap();
                let made = std::os::windows::fs::symlink_dir(format!("{target}{name}"), &up);
                assert!(made.is_ok(), "the link could not be made: {made:?}");

                if the_new_way {
                    let opened = how(&windows, &place);
                    let came = pipe.somebody_came();
                    say(format_args!(
                        "a link further up that leads to {which}, opened name by name: \
                         {opened}; somebody came to the pipe: {came}"
                    ));
                    assert!(!came, "{opened}");
                    assert!(
                        opened.starts_with("no answer: there is a link on the way to it"),
                        "{opened}"
                    );
                    // And the look below it.
                    let listed = windows.folders_in(&place);
                    assert!(listed.is_err(), "{listed:?}");
                    assert!(!pipe.somebody_came());
                } else {
                    let opened = the_old_way(&place).map(|_| "opened");
                    let came = pipe.somebody_came();
                    say(format_args!(
                        "a link further up that leads to {which}, opened as one path, which \
                         is how it was done before: {opened:?}; somebody came to the pipe: \
                         {came}"
                    ));
                    if came {
                        reached_by_the_old_way.push(which);
                    }
                }
                fs::remove_dir(&up).unwrap();
            }
        }
        assert!(
            !reached_by_the_old_way.is_empty(),
            "the old way of opening reached no pipe by either link, so this test cannot tell \
             whether the new way would"
        );
    }

    /// How an opening by name went, in a word.
    fn by_name(opened: &Result<File, Unopened>) -> String {
        match opened {
            Ok(_) => "opened".to_owned(),
            Err(Unopened::NotThere) => "not there".to_owned(),
            Err(Unopened::Link) => "a link".to_owned(),
            Err(Unopened::Other(what)) => format!("there is {what}"),
            Err(Unopened::Held) => "held".to_owned(),
            Err(Unopened::Failed(error)) => format!("failed: {error}"),
        }
    }

    /// An opening by name, tried again for a while if another program
    /// holds the file back at that moment: on a computer with a
    /// resident antivirus a new file can be held for a moment, and
    /// what a test asks here is what the opening does with a file that
    /// nobody holds.
    fn when_nobody_holds_it(open: impl Fn() -> Result<File, Unopened>) -> Result<File, Unopened> {
        for attempt in 0..50 {
            match open() {
                Err(Unopened::Held) => {
                    if attempt == 0 {
                        say(format_args!(
                            "an opening by name found the file held back, and is tried again"
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                other => return other,
            }
        }
        open()
    }

    #[test]
    fn a_file_is_opened_by_its_name_from_its_open_folder_and_nothing_else_is() {
        use std::io::Read;

        let windows = Windows::new();
        let dir = folder();
        let games = dir.path().join("games");
        fs::create_dir_all(games.join("a folder")).unwrap();
        fs::create_dir_all(dir.path().join("elsewhere")).unwrap();
        fs::write(games.join("file.bin"), "what was listed").unwrap();
        fs::write(games.join("a folder").join("below.bin"), "x").unwrap();
        fs::write(dir.path().join("outside.bin"), "outside the folder").unwrap();
        let held = windows.open(&asked(&games)).unwrap();
        let file = |name: &str| when_nobody_holds_it(|| windows.file(&held, OsStr::new(name)));
        let read = |mut file: File| {
            let mut content = String::new();
            file.read_to_string(&mut content).unwrap();
            content
        };

        // The file, to be read.
        assert_eq!(read(file("file.bin").unwrap()), "what was listed");
        // Nothing of that name.
        assert_eq!(by_name(&file("no such file")), "not there");
        // A folder under the name.
        assert_eq!(by_name(&file("a folder")), "there is a folder");
        // A junction under the name: a link, which leads to a folder.
        // It is not opened. Which of the two Windows says first is
        // printed, and either is right.
        junction(&games.join("a junction"), &dir.path().join("elsewhere"));
        let at_a_junction = by_name(&file("a junction"));
        say(format_args!(
            "a junction where a file is to be opened by its name: {at_a_junction}"
        ));
        assert!(
            at_a_junction == "a link" || at_a_junction == "there is a folder",
            "{at_a_junction}"
        );
        // What is not one name is not looked up at all: nothing that
        // leads out of the folder or further down in it, and no second
        // stream of a file.
        for not_a_name in [
            "",
            ".",
            "..",
            r"..\outside.bin",
            r"a folder\below.bin",
            "a folder/below.bin",
            "file.bin:stream",
            "file.bin::$DATA",
        ] {
            let refused = file(not_a_name);
            assert!(
                matches!(&refused, Err(Unopened::Failed(error))
                    if error.kind() == io::ErrorKind::InvalidInput),
                "{not_a_name:?}: {}",
                by_name(&refused)
            );
        }

        // Nobody is kept out by it: while the file is open so, another
        // program writes to it, renames it and removes it.
        let open = file("file.bin").unwrap();
        fs::write(games.join("file.bin"), "written while it was open").unwrap();
        fs::rename(games.join("file.bin"), games.join("renamed.bin")).unwrap();
        fs::remove_file(games.join("renamed.bin")).unwrap();
        drop(open);
        fs::write(games.join("file.bin"), "what was listed").unwrap();
        // A file that another program keeps to itself is refused, with
        // the word that Windows has for a file in use.
        let kept = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(games.join("file.bin"))
            .unwrap();
        let refused = file("file.bin");
        assert!(
            matches!(&refused, Err(Unopened::Failed(error)) if error.raw_os_error() == Some(32)),
            "{}",
            by_name(&refused)
        );
        drop(kept);

        // A file that is being removed while another program still has
        // it open. Windows keeps its name until that program lets go,
        // and refuses whoever asks for it by its path. It is gone, and
        // is called so.
        fs::write(games.join("going.bin"), "x").unwrap();
        let still_open = File::open(games.join("going.bin")).unwrap();
        drop(
            OpenOptions::new()
                .access_mode(DELETE)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
                .open(games.join("going.bin"))
                .unwrap(),
        );
        let by_its_path = File::open(games.join("going.bin"))
            .map(|_| "opened")
            .map_err(|error| error.raw_os_error());
        let going = by_name(&file("going.bin"));
        say(format_args!(
            "a file that is being removed while another program has it open: by its name, \
             {going}; by its path, {by_its_path:?}"
        ));
        assert_eq!(going, "not there");
        drop(still_open);

        // The point of it. The folder is moved away after it was
        // opened, and another is put where it was, with a file of the
        // same name. The path now leads to that one. What is opened by
        // the name is the file in the folder that was listed.
        fs::rename(&games, dir.path().join("moved")).unwrap();
        fs::create_dir_all(&games).unwrap();
        fs::write(games.join("file.bin"), "what the path leads to now").unwrap();
        assert_eq!(read(file("file.bin").unwrap()), "what was listed");
        assert_eq!(
            fs::read_to_string(games.join("file.bin")).unwrap(),
            "what the path leads to now"
        );

        // And the folder that is held is removed, with all that is in
        // it. Whatever is asked of it by a name after that is gone,
        // and not refused.
        fs::remove_dir_all(dir.path().join("moved")).unwrap();
        let in_a_folder_that_is_gone = by_name(&file("file.bin"));
        say(format_args!(
            "a name in a folder that was removed while it is held: {in_a_folder_that_is_gone}"
        ));
        assert_eq!(in_a_folder_that_is_gone, "not there");
    }

    /// Everything that a listing gives for an open folder, by name:
    /// what each is, and whether its content is said to be elsewhere.
    fn listed(windows: &Windows, folder: &File) -> Vec<(String, Kind, bool)> {
        let mut listing = windows.listing();
        let mut entries = Vec::new();
        while let Some(entry) = listing.next(folder) {
            let entry = entry.unwrap();
            entries.push((
                entry.name.to_string_lossy().into_owned(),
                entry.kind,
                entry.not_on_this_disk,
            ));
        }
        entries.sort_by(|one, other| one.0.cmp(&other.0));
        entries
    }

    #[test]
    fn a_folder_is_opened_by_its_name_and_listed_through_what_was_opened() {
        let windows = Windows::new();
        let dir = folder();
        let games = dir.path().join("games");
        fs::create_dir_all(games.join("a folder").join("deeper")).unwrap();
        fs::create_dir_all(dir.path().join("elsewhere")).unwrap();
        fs::write(games.join("a folder").join("below.bin"), "x").unwrap();
        fs::write(games.join("file.bin"), "x").unwrap();
        junction(&games.join("a junction"), &dir.path().join("elsewhere"));
        // A file that is marked as one whose content is not on this
        // disk. The mark is one that a program may set, and it is all
        // that is made here.
        fs::write(games.join("kept elsewhere.bin"), "x").unwrap();
        let marked = Command::new("attrib")
            .arg("+O")
            .arg(games.join("kept elsewhere.bin"))
            .output()
            .unwrap();
        assert!(marked.status.success(), "{marked:?}");
        // A name that is no text: half of a pair of units.
        let no_text = OsString::from_wide(&[0xd800, u16::from(b'x')]);
        fs::write(games.join(&no_text), "no text in its name").unwrap();
        let open = windows.open_to_list(&asked(&games)).unwrap();

        // The listing: every name once, with what it is, and neither
        // the folder's name for itself nor for the folder above it. A
        // junction is a link.
        assert_eq!(
            listed(&windows, &open),
            [
                ("a folder".to_owned(), Kind::Folder, false),
                ("a junction".to_owned(), Kind::Link, false),
                ("file.bin".to_owned(), Kind::File, false),
                ("kept elsewhere.bin".to_owned(), Kind::File, true),
                ("\u{fffd}x".to_owned(), Kind::File, false),
            ]
        );
        // The name that is no text is given as it is written, and the
        // file is opened by it.
        let mut listing = windows.listing();
        let mut as_written = None;
        while let Some(entry) = listing.next(&open) {
            let entry = entry.unwrap();
            if entry.name == no_text {
                as_written = Some(entry.name);
            }
        }
        let as_written = as_written.expect("the listing has the name as it is written");
        assert_eq!(
            by_name(&when_nobody_holds_it(|| windows.file(&open, &as_written))),
            "opened"
        );

        // A folder by its name, and what is not one.
        let folder_called = |name: &str| windows.folder(&open, OsStr::new(name));
        let below = folder_called("a folder").unwrap();
        assert_eq!(
            listed(&windows, &below),
            [
                ("below.bin".to_owned(), Kind::File, false),
                ("deeper".to_owned(), Kind::Folder, false),
            ]
        );
        assert_eq!(by_name(&folder_called("no such folder")), "not there");
        assert_eq!(by_name(&folder_called("file.bin")), "there is a file");
        assert_eq!(by_name(&folder_called("a junction")), "a link");
        for not_a_name in [
            "",
            ".",
            "..",
            r"..\games",
            r"a folder\deeper",
            "a folder/deeper",
        ] {
            let refused = folder_called(not_a_name);
            assert!(
                matches!(&refused, Err(Unopened::Failed(error))
                    if error.kind() == io::ErrorKind::InvalidInput),
                "{not_a_name:?}: {}",
                by_name(&refused)
            );
        }
        // And a file in it, by its name from what was opened.
        assert_eq!(
            by_name(&when_nobody_holds_it(
                || windows.file(&below, OsStr::new("below.bin"))
            )),
            "opened"
        );
        drop(below);

        // A listing keeps where it is while another folder is listed,
        // and a folder with many names gives each of them once: more
        // than Windows hands over at a time.
        let many = dir.path().join("many");
        fs::create_dir_all(many.join("in the middle")).unwrap();
        for number in 0..3000 {
            fs::write(many.join(format!("file {number:04}.bin")), "").unwrap();
        }
        let open_many = windows.open_to_list(&asked(&many)).unwrap();
        let mut listing = windows.listing();
        let mut names = Vec::new();
        while let Some(entry) = listing.next(&open_many) {
            let entry = entry.unwrap();
            if entry.kind == Kind::Folder {
                // Into it, and back.
                let inner = windows.folder(&open_many, &entry.name).unwrap();
                assert_eq!(listed(&windows, &inner), []);
            }
            names.push(entry.name.to_string_lossy().into_owned());
        }
        names.sort();
        let mut expected: Vec<String> = (0..3000)
            .map(|number| format!("file {number:04}.bin"))
            .collect();
        expected.push("in the middle".to_owned());
        expected.sort();
        assert_eq!(names, expected);
        drop(open_many);

        // The point of it. The folder is moved away after it was
        // opened, and another is put where it was. What is listed, and
        // what is opened by a name, is in the folder that was opened.
        fs::rename(&games, dir.path().join("moved")).unwrap();
        fs::create_dir_all(games.join("put there since")).unwrap();
        assert_eq!(listed(&windows, &open).len(), 5);
        assert_eq!(by_name(&folder_called("put there since")), "not there");
        assert_eq!(by_name(&folder_called("a folder")), "opened");
        // A junction where a folder was listed is a link.
        fs::remove_dir_all(dir.path().join("moved").join("a folder")).unwrap();
        junction(
            &dir.path().join("moved").join("a folder"),
            &dir.path().join("elsewhere"),
        );
        assert_eq!(by_name(&folder_called("a folder")), "a link");
        // The folder is removed while it is held. Nothing in it is
        // found by a name, and what a listing of it says is printed.
        fs::remove_dir_all(dir.path().join("moved")).unwrap();
        assert_eq!(by_name(&folder_called("a folder")), "not there");
        let mut listing = windows.listing();
        let first = listing.next(&open);
        say(format_args!(
            "a listing of a folder that was removed while it is held begins with: {:?}",
            first.map(|entry| entry.map(|entry| entry.name))
        ));
    }

    /// Makes the file at `path` one that stands for something else,
    /// with a mark that no part of Windows knows what to do with. That
    /// is what the alias of an app in a user's folder is to every
    /// program but the one part of Windows that starts apps. The mark is
    /// of the kind that anybody may set on a file of their own, and it
    /// leads nowhere.
    fn stands_for_what_nobody_knows(path: &Path) {
        // The form for a mark that is not Microsoft's: the mark, how
        // long the data is, two bytes of nothing, sixteen bytes that
        // say whose mark it is, and the data.
        const MARK: u32 = 0x0000_5744;
        let mut said = Vec::new();
        said.extend(MARK.to_le_bytes());
        said.extend(4_u16.to_le_bytes());
        said.extend(0_u16.to_le_bytes());
        said.extend(*b"a test of warden");
        said.extend(*b"none");
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .unwrap();
        let mut returned = 0;
        // SAFETY: the handle is open for as long as `file` lives,
        // `said` is readable for the length that is given with it,
        // nothing is asked back, so that pointer may be null with a
        // length of zero, `returned` is a place for one number, and
        // the call waits for its answer.
        let set = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_REPARSE_POINT,
                said.as_ptr().cast::<c_void>(),
                said.len() as u32,
                ptr::null_mut(),
                0,
                &raw mut returned,
                ptr::null_mut(),
            )
        };
        assert_ne!(set, 0, "{}", io::Error::last_os_error());
    }

    /// A file that stands for something which no part of Windows
    /// handles is no link, and cannot be read: an app's alias is one,
    /// and every user has some. The walk by paths and the walk on what
    /// is open come to it by different openings, and have to say the
    /// same of it.
    #[test]
    fn a_file_that_stands_for_what_nobody_knows_is_told_the_same_by_both_walks() {
        use warden_engine::{CancelToken, NoObserver, Scanner, SkipReason, Start};

        let windows = Windows::new();
        let dir = folder();
        let tree = dir.path().join("tree");
        fs::create_dir(&tree).unwrap();
        fs::write(tree.join("plain.bin"), "x").unwrap();
        let alias = tree.join("alias.exe");
        fs::write(&alias, "").unwrap();
        stands_for_what_nobody_knows(&alias);

        // What Windows says of it to each way of asking.
        let open = windows.open_to_list(&asked(&tree)).unwrap();
        let as_listed = listed(&windows, &open);
        let by_its_path = File::open(&alias).map(|_| "opened");
        let by_its_name = by_name(&when_nobody_holds_it(|| {
            windows.file(&open, OsStr::new("alias.exe"))
        }));
        say(format_args!(
            "a file with a mark that nobody handles: listed as {:?}; opened by its path,              {by_its_path:?}; by its name from its open folder, {by_its_name}",
            as_listed
                .iter()
                .find(|(name, _, _)| name == "alias.exe")
                .map(|(_, kind, elsewhere)| (kind, elsewhere)),
        ));
        assert_eq!(
            as_listed,
            [
                ("alias.exe".to_owned(), Kind::File, false),
                ("plain.bin".to_owned(), Kind::File, false),
            ]
        );
        // The plain file next to it is read by both, when nobody holds
        // it.
        assert_eq!(
            by_name(&when_nobody_holds_it(
                || windows.file(&open, OsStr::new("plain.bin"))
            )),
            "opened"
        );

        let scanner = Scanner::builder().build();
        let by_paths = scanner
            .scan(
                std::slice::from_ref(&tree),
                &mut NoObserver,
                &CancelToken::new(),
            )
            .unwrap();
        let on_open = scanner
            .scan_open_folders(
                vec![Start::Folder {
                    open,
                    shown: tree.clone(),
                }],
                &windows,
                &mut NoObserver,
                &CancelToken::new(),
                None,
                crate::places::DEEPEST,
            )
            .unwrap();
        say(format_args!(
            "the walk by paths says of it: {:?}; the walk on what is open: {:?}",
            by_paths.skipped, on_open.skipped
        ));
        assert_eq!(on_open.skipped, by_paths.skipped);
        assert_eq!(by_paths.skipped.len(), 1, "{:?}", by_paths.skipped);
        assert_eq!(by_paths.skipped[0].reason, SkipReason::SpecialFile);
        assert!(by_paths.skipped[0].path.ends_with("alias.exe"));
        for report in [&by_paths, &on_open] {
            assert_eq!(
                (
                    report.stats.files_scanned,
                    report.stats.files_skipped,
                    report.stats.links_not_followed
                ),
                (1, 1, 0)
            );
        }
    }

    /// A hold on a file: the file is open, and Windows was asked to
    /// tell whoever has it open before anybody else opens it. Windows
    /// calls that a batch oplock. Whoever opens the file then is kept
    /// waiting until the holder has let go, or until Windows gives up
    /// on the holder, unless the opening says that it does not wait.
    ///
    /// Made, kept and let go of on one thread.
    struct Hold {
        /// Kept for what closing it does.
        _file: File,
        told: HANDLE,
    }

    impl Hold {
        /// Takes hold of the file at `path`. Tried for a while: Windows
        /// gives a hold only while nobody else has the file open, and
        /// a file that was just written or just let go of can be open
        /// elsewhere for a moment.
        fn on(path: &Path) -> Self {
            let mut said = String::new();
            for _ in 0..200 {
                match Self::once(path) {
                    Ok(hold) => return hold,
                    Err(why) => said = why,
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("Windows gave no hold on {}: {said}", path.display());
        }

        fn once(path: &Path) -> Result<Self, String> {
            let file = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OVERLAPPED)
                .open(path)
                .map_err(|error| format!("it was not opened: {error}"))?;
            // SAFETY: an event without a name and with the default
            // rights, which stays set once it is set.
            let told = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            assert!(!told.is_null(), "{}", io::Error::last_os_error());
            // Where Windows writes when it tells the holder. It is
            // never given back: Windows may write there for as long as
            // the file is open, and a little memory that a test keeps
            // is the price of not having to know exactly how long.
            let waiting: &'static mut OVERLAPPED = Box::leak(Box::new(OVERLAPPED {
                hEvent: told,
                ..Default::default()
            }));
            // SAFETY: the file is open for as long as `file` lives,
            // nothing is handed over or asked back, so those pointers
            // may be null with a length of zero, and `waiting` lives
            // for the rest of the program.
            let asked = unsafe {
                DeviceIoControl(
                    file.as_raw_handle(),
                    FSCTL_REQUEST_BATCH_OPLOCK,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &raw mut *waiting,
                )
            };
            let error = io::Error::last_os_error();
            // Given, when Windows says that its answer is still to
            // come: the answer is the telling.
            if asked == 0 && error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_IO_PENDING)
            {
                return Ok(Self { _file: file, told });
            }
            // SAFETY: the event is open and this function's own.
            unsafe { CloseHandle(told) };
            drop(file);
            Err(format!("the hold was not given: {asked}, {error}"))
        }

        /// Whether Windows has told the holder to let go, waiting for
        /// that as long as `milliseconds`.
        fn was_told(&self, milliseconds: u32) -> bool {
            // SAFETY: the event is open for as long as `self` is.
            unsafe { WaitForSingleObject(self.told, milliseconds) == WAIT_OBJECT_0 }
        }
    }

    impl Drop for Hold {
        fn drop(&mut self) {
            // SAFETY: the event is open, is this value's own, and is
            // closed once. The file is closed after it, with the
            // value, which is what lets go of the file.
            unsafe { CloseHandle(self.told) };
        }
    }

    /// What a program that holds a file does when Windows tells it to
    /// let go.
    #[derive(Clone, Copy)]
    enum WhenTold {
        /// It lets go: what a program does that held its file for an
        /// honest reason.
        LetsGo,
        /// Nothing, ever.
        Keeps,
        /// It lets go and takes hold of the file again at once.
        TakesItAgain,
    }

    /// A program that holds a file back, as a thread of the test.
    struct Holder {
        done: Option<std::sync::mpsc::Sender<()>>,
        thread: Option<std::thread::JoinHandle<u32>>,
    }

    impl Holder {
        /// Holds the file at `path`. Comes back when the hold is there.
        fn of(path: &Path, when_told: WhenTold) -> Self {
            use std::sync::mpsc::{self, TryRecvError};

            let (ready, is_ready) = mpsc::channel();
            let (done, is_done) = mpsc::channel::<()>();
            let path = path.to_path_buf();
            let thread = std::thread::spawn(move || {
                let mut hold = Some(Hold::on(&path));
                ready.send(()).unwrap();
                let mut told = 0;
                loop {
                    if !matches!(is_done.try_recv(), Err(TryRecvError::Empty)) {
                        break;
                    }
                    let Some(held) = &hold else {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    };
                    if !held.was_told(10) {
                        continue;
                    }
                    told += 1;
                    match when_told {
                        WhenTold::LetsGo => hold = None,
                        WhenTold::Keeps => {
                            // As it is, until the test is over.
                            let _ = is_done.recv();
                            break;
                        }
                        WhenTold::TakesItAgain => {
                            // The old hold has to be gone before a new
                            // one is asked for.
                            drop(hold.take());
                            hold = Some(Hold::on(&path));
                        }
                    }
                }
                drop(hold);
                told
            });
            is_ready.recv().unwrap();
            Self {
                done: Some(done),
                thread: Some(thread),
            }
        }

        /// Ends the program. How often Windows told it to let go.
        fn ended(mut self) -> u32 {
            drop(self.done.take());
            self.thread.take().unwrap().join().unwrap()
        }
    }

    /// What the third step is about, as Windows does it. Three
    /// programs hold a file each, and a scan that walks on what is
    /// open does not wait for any of them: the file whose holder lets
    /// go when it is told is read at the second try, and the two whose
    /// holders do not are named. And the opening by name says of a
    /// file that is held that it is held, at once.
    #[test]
    fn a_file_that_another_program_holds_back_is_not_waited_for() {
        use std::time::{Duration, Instant};

        use warden_engine::{CancelToken, NoObserver, Scanner, SkipReason, Start};

        let windows = Windows::new();
        let dir = folder();
        let tree = dir.path().join("tree");
        fs::create_dir(&tree).unwrap();
        for name in ["free.bin", "let go.bin", "kept.bin", "taken again.bin"] {
            fs::write(tree.join(name), name).unwrap();
        }
        let open = windows.open_to_list(&asked(&tree)).unwrap();

        // The opening by itself, of a file whose holder never lets go:
        // it comes back at once, both times, and says that the file is
        // held. An opening that waited would be here until Windows
        // gives up on the holder.
        let kept = Holder::of(&tree.join("kept.bin"), WhenTold::Keeps);
        let began = Instant::now();
        let first = by_name(&windows.file(&open, OsStr::new("kept.bin")));
        let second = by_name(&windows.file(&open, OsStr::new("kept.bin")));
        let took = began.elapsed();
        say(format_args!(
            "a file that a program holds and never lets go of, opened by its name twice: \
             {first}, then {second}, in {took:?}"
        ));
        assert_eq!((first.as_str(), second.as_str()), ("held", "held"));
        assert!(took < Duration::from_secs(10), "it waited: {took:?}");

        // The scan, with two more holders.
        let let_go = Holder::of(&tree.join("let go.bin"), WhenTold::LetsGo);
        let taken_again = Holder::of(&tree.join("taken again.bin"), WhenTold::TakesItAgain);
        let began = Instant::now();
        let report = Scanner::builder()
            .build()
            .scan_open_folders(
                vec![Start::Folder {
                    open,
                    shown: tree.clone(),
                }],
                &windows,
                &mut NoObserver,
                &CancelToken::new(),
                None,
                crate::places::DEEPEST,
            )
            .unwrap();
        let lasted = began.elapsed();
        let not_read: Vec<(String, SkipReason)> = report
            .skipped
            .iter()
            .map(|skipped| {
                (
                    skipped
                        .path
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    skipped.reason,
                )
            })
            .collect();
        say(format_args!(
            "a scan of four files, of which three are held by a program each: {} read, and not \
             read {not_read:?}, in {lasted:?}",
            report.stats.files_scanned
        ));
        let told = (let_go.ended(), kept.ended(), taken_again.ended());
        say(format_args!(
            "Windows told the holders to let go: the one that lets go {} times, the one that \
             never does {} times, the one that takes the file again {} times",
            told.0, told.1, told.2
        ));
        // The file that nobody held, and the one that was let go of.
        assert_eq!(report.stats.files_scanned, 2);
        assert_eq!(
            not_read,
            [
                ("kept.bin".to_owned(), SkipReason::HeldBack),
                ("taken again.bin".to_owned(), SkipReason::HeldBack),
            ]
        );
        // Half a second for the second tries, and not what Windows
        // gives a holder.
        assert!(
            lasted < Duration::from_secs(20),
            "the scan waited: {lasted:?}"
        );
    }

    /// How the opening of a start went, in a word.
    fn started(start: &Result<Started, NotStarted>) -> String {
        match start {
            Ok(Started::Folder(_)) => "a folder".to_owned(),
            Ok(Started::File(_)) => "a file".to_owned(),
            Err(NotStarted::Held) => "held".to_owned(),
            Err(NotStarted::Other(what)) => format!("there is {what}"),
            Err(NotStarted::Failed(error)) => format!("failed: {error}"),
        }
    }

    /// A path in the form in which every name is taken as it is
    /// written: the form in which the service names a start.
    fn exact(path: &Path) -> PathBuf {
        warden_path::exact(path).unwrap()
    }

    /// What a scan starts at is opened by the path that its caller
    /// named: a folder to be listed, or a file to be read. Links are
    /// gone through, at the end of the path and on the way, because it
    /// is the caller's path. What is not a path on a drive in the exact
    /// form is refused before Windows is asked anything, and so is a
    /// colon behind the drive's own.
    #[test]
    fn a_start_is_opened_by_its_exact_path_as_a_folder_or_a_file() {
        use std::io::Read;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use std::time::{Duration, Instant};

        let windows = Windows::new();
        let dir = folder();
        let games = dir.path().join("games");
        fs::create_dir(&games).unwrap();
        fs::write(games.join("file.bin"), "what is in the file").unwrap();
        // Tried again for a while if another program holds what is
        // there at that moment, as a resident antivirus can do with a
        // new file: what is asked here is what the opening does where
        // nobody holds anything.
        let when_nobody_holds_it = |path: &Path| {
            for _ in 0..50 {
                match windows.start(path) {
                    Err(NotStarted::Held) => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    other => return other,
                }
            }
            windows.start(path)
        };
        let read = |path: &Path| {
            let start = when_nobody_holds_it(path);
            let Ok(Started::File(mut open)) = start else {
                panic!("{}: not a file: {}", path.display(), started(&start));
            };
            let mut content = String::new();
            open.read_to_string(&mut content).unwrap();
            content
        };
        let names_in = |path: &Path| {
            let start = when_nobody_holds_it(path);
            let Ok(Started::Folder(open)) = start else {
                panic!("{}: not a folder: {}", path.display(), started(&start));
            };
            listed(&windows, &open)
        };
        let the_one_file = [("file.bin".to_owned(), Kind::File, false)];

        // A folder, open to be listed, and a file, open to be read.
        assert_eq!(names_in(&exact(&games)), the_one_file);
        assert_eq!(read(&exact(&games.join("file.bin"))), "what is in the file");
        // The names in other letters than they are written in, and the
        // drive's letter too: Windows takes them for the same, as it
        // does for a caller that opens the path in the usual way.
        let in_other_letters = |path: &Path| {
            let written = exact(path).to_string_lossy().into_owned();
            let (form, rest) = written.split_at(4);
            let switched: String = rest
                .chars()
                .map(|letter| {
                    if letter.is_ascii_uppercase() {
                        letter.to_ascii_lowercase()
                    } else {
                        letter.to_ascii_uppercase()
                    }
                })
                .collect();
            PathBuf::from(format!("{form}{switched}"))
        };
        assert_eq!(names_in(&in_other_letters(&games)), the_one_file);
        // The top of a drive is a folder.
        let top: PathBuf = exact(&games)
            .to_string_lossy()
            .chars()
            .take(7)
            .collect::<String>()
            .into();
        assert_eq!(
            started(&windows.start(&top)),
            "a folder",
            "{}",
            top.display()
        );

        // A link is gone through: at the end of the path, and on the
        // way.
        let link = dir.path().join("to the folder");
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&games)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        assert_eq!(names_in(&exact(&link)), the_one_file);
        assert_eq!(read(&exact(&link.join("file.bin"))), "what is in the file");

        // Nothing there: under the name, in a folder that is not
        // there, and below a file.
        for (what, path) in [
            ("nothing of that name", games.join("gone")),
            (
                "a folder on the way that is not there",
                games.join("gone").join("file.bin"),
            ),
            ("a name below a file", games.join("file.bin").join("below")),
        ] {
            let start = windows.start(&exact(&path));
            say(format_args!("a start at {what}: {}", started(&start)));
            let Err(NotStarted::Failed(error)) = start else {
                panic!("{what}: {}", started(&start));
            };
            // Which of the ways that Windows has to say it, is printed
            // above.
            assert!(
                matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::InvalidFilename
                ),
                "{what}: {error}"
            );
        }

        // What is no path on a drive in the exact form, and what has a
        // colon behind the drive's own: refused before Windows is
        // asked, whatever is there.
        let exact_file = exact(&games.join("file.bin"))
            .to_string_lossy()
            .into_owned();
        let drive: String = exact_file.chars().skip(4).take(2).collect();
        let mut with_a_nul: Vec<u16> = exact(&games).as_os_str().encode_wide().collect();
        with_a_nul.push(0);
        with_a_nul.extend("file.bin".encode_utf16());
        for refused in [
            // The usual form: Windows would still work that one out.
            games.clone(),
            PathBuf::from(format!(r"\\.\{drive}\Windows")),
            // A share, and a name of the layer below.
            PathBuf::from(r"\\?\UNC\localhost\c$\Windows"),
            PathBuf::from(r"\\?\GLOBALROOT\Device\Null"),
            // The whole volume, and a path from wherever the drive
            // stands.
            PathBuf::from(format!(r"\\?\{drive}")),
            PathBuf::from(format!(r"\\?\{drive}Windows")),
            PathBuf::from(format!(r"\\?\{drive}/Windows")),
            // A stream of a file, by its name and by its kind.
            PathBuf::from(format!("{exact_file}:stream")),
            PathBuf::from(format!("{exact_file}::$DATA")),
            PathBuf::from(format!(
                r"{}:$I30:$INDEX_ALLOCATION",
                exact(&games).display()
            )),
            // A name that ends before its end.
            PathBuf::from(std::ffi::OsString::from_wide(&with_a_nul)),
        ] {
            let start = windows.start(&refused);
            let Err(NotStarted::Failed(error)) = &start else {
                panic!("{}: {}", refused.display(), started(&start));
            };
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "{}: {error}",
                refused.display()
            );
            assert_eq!(error.raw_os_error(), None, "{}: {error}", refused.display());
        }

        // A file and a folder that a program has open and shares with
        // nobody: in use, said at once, and not the word for what is
        // held back.
        let file_in_use = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(games.join("file.bin"))
            .unwrap();
        let began = Instant::now();
        let of_the_file = windows.start(&exact(&games.join("file.bin")));
        drop(file_in_use);
        let folder_in_use = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&games)
            .unwrap();
        let of_the_folder = windows.start(&exact(&games));
        drop(folder_in_use);
        let took = began.elapsed();
        say(format_args!(
            "a start that a program has open and shares with nobody: a file, {}; a folder, {}; \
             both in {took:?}",
            started(&of_the_file),
            started(&of_the_folder)
        ));
        for start in [of_the_file, of_the_folder] {
            let Err(NotStarted::Failed(error)) = &start else {
                panic!("{}", started(&start));
            };
            assert_eq!(error.raw_os_error(), Some(32), "{error}");
        }
        assert!(took < Duration::from_secs(10), "it waited: {took:?}");
    }

    /// The check of who signed a file, with Windows itself, in scans
    /// as the service makes them. Such a scan opens a file by its one
    /// name from an open folder, in the layer below, and the check has
    /// Windows open that same file once more from what is open. That
    /// the second opening comes about from the first, and that Windows
    /// reads a signature through it, is shown here on a copy of a file
    /// of Windows, in each of the three kinds of scan.
    ///
    /// Every file in the folder has a finding that gives way to a
    /// trusted signature: the detector is a stand-in that finds
    /// something in each. The copy is vouched for by its own signature.
    /// A text file is vouched for by nobody, and what is said of it
    /// differs with the kind of scan: one that goes by no name says
    /// that it looked for no package.
    ///
    /// Whether the copy is trusted in the end also takes Windows'
    /// answer about revocation, which it gets over the network. That is
    /// asserted on a machine for tests, where the other tests of the
    /// check count on it too. Everywhere, the check has to have got as
    /// far as an answer of Windows'.
    #[test]
    fn a_scan_as_the_service_makes_them_checks_who_signed_a_file_through_what_is_open() {
        use warden_engine::{
            Confidence, Detector, DetectorError, FileView, Finding, ScanOptions, Scanner, Session,
            ThreatCategory, TrustAnswer, Whose,
        };

        struct FindsSomething;

        impl Detector for FindsSomething {
            fn id(&self) -> &'static str {
                "stand-in"
            }

            fn needs_content(&self) -> bool {
                false
            }

            fn session(&self) -> Box<dyn Session + '_> {
                Box::new(self)
            }
        }

        impl Session for &FindsSomething {
            fn inspect(&mut self, _: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
                Ok(vec![
                    Finding::new(
                        "stand-in",
                        "Test.Published",
                        ThreatCategory::Malware,
                        Confidence::High,
                        vec!["is a file".to_owned()],
                    )
                    .yielding_to_trust(),
                ])
            }
        }

        let windows = Windows::new();
        let dir = folder();
        let tree = dir.path().join("tree");
        fs::create_dir_all(&tree).unwrap();
        let system =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
                .join("System32");
        let library = tree.join("a library of Windows.bin");
        fs::copy(system.join("ntdll.dll"), &library).unwrap();
        let notes = tree.join("notes.txt");
        fs::write(&notes, "what nobody signed").unwrap();
        let scanner = Scanner::builder()
            .detector(FindsSomething)
            .trust(warden_trust::Verifier::new(
                warden_trust::TrustList::builtin().unwrap(),
                warden_trust::Options::default(),
            ))
            .options(ScanOptions {
                threads: 1,
                ..ScanOptions::default()
            })
            .build();

        for (whose, kind, looks_for_a_package) in [
            (
                Whose::Own,
                "with the program's own rights and by no name",
                false,
            ),
            (
                Whose::OwnAndTheirs,
                "with the program's own rights, which are its user's",
                true,
            ),
            (
                Whose::Theirs(&NothingElse),
                "with rights that it was handed",
                true,
            ),
        ] {
            let report = crate::server::scan_on_what_is_open(
                &windows,
                &scanner,
                std::slice::from_ref(&tree),
                &mut warden_engine::NoObserver,
                &warden_engine::CancelToken::new(),
                whose,
                &[],
            )
            .unwrap();
            assert_eq!(
                (report.stats.files_scanned, report.stats.trust_checks),
                (2, 2),
                "{kind}: {:?}",
                report.skipped
            );
            let said_of = |path: &Path| {
                report
                    .detections
                    .iter()
                    .map(|found| (&found.path, &found.trust))
                    .chain(
                        report
                            .recorded
                            .iter()
                            .map(|found| (&found.path, &found.trust)),
                    )
                    .find(|(named, _)| named.as_path() == path)
                    .and_then(|(_, trust)| trust.clone())
                    .unwrap_or_else(|| panic!("{kind}: nothing is said of {}", path.display()))
            };
            let of_the_library = said_of(&library);
            let of_the_notes = said_of(&notes);
            say(format_args!(
                "a scan as the service makes them, {kind}: a copy of a library of Windows: \
                 {of_the_library:?}; a text file: {of_the_notes:?}"
            ));

            // The check got as far as an answer of Windows' about the
            // copy: it was opened once more, and is what was scanned.
            match &of_the_library {
                // In the file itself on the Windows of CI; listed in a
                // catalogue would do as well.
                TrustAnswer::Trusted { route, .. } => assert!(
                    route == "embedded" || route == "windows_catalog",
                    "{kind}: {route}"
                ),
                TrustAnswer::NotTrusted { reason, detail } => {
                    assert!(
                        !on_a_machine_for_tests(),
                        "{kind}: not trusted: {reason}: {detail}"
                    );
                    assert!(
                        !["not_checked", "changed", "unavailable", "no_signature"]
                            .contains(&reason.as_ref()),
                        "{kind}: {reason}: {detail}"
                    );
                }
            }
            // Nobody vouches for the text file, and a scan that goes by
            // no name says that it looked for no package.
            let TrustAnswer::NotTrusted { reason, detail } = &of_the_notes else {
                panic!("{kind}: {of_the_notes:?}");
            };
            assert_eq!(reason, "no_signature", "{kind}");
            assert_eq!(
                !detail.contains("a package was not looked for"),
                looks_for_a_package,
                "{kind}: {detail}"
            );
        }
    }

    /// Rights that change nothing about what a thread may open. A scan
    /// that is handed them goes the way of a scan for a caller, which
    /// takes rights on for every listing and every opening.
    struct NothingElse;

    impl warden_engine::Rights for NothingElse {
        fn take_on(&self) -> io::Result<()> {
            Ok(())
        }

        fn lay_down(&self) {}
    }

    /// A scan of `root` as the service makes every scan, with rights
    /// that it is handed, and how long it took.
    fn as_the_service_scans(
        windows: &Windows,
        root: &Path,
    ) -> (
        Result<warden_engine::ScanReport, warden_engine::ScanError>,
        std::time::Duration,
    ) {
        let began = std::time::Instant::now();
        let outcome = crate::server::scan_on_what_is_open(
            windows,
            &warden_engine::Scanner::builder().build(),
            std::slice::from_ref(&root.to_path_buf()),
            &mut warden_engine::NoObserver,
            &warden_engine::CancelToken::new(),
            warden_engine::Whose::Theirs(&NothingElse),
            &[],
        );
        (outcome, began.elapsed())
    }

    /// An error and what caused it, in one line.
    fn in_one_line(error: &dyn std::error::Error) -> String {
        let mut text = error.to_string();
        let mut cause = error.source();
        while let Some(inner) = cause {
            text.push_str(": ");
            text.push_str(&inner.to_string());
            cause = inner.source();
        }
        text
    }

    /// The other half of the third step, for a file: a scan as the
    /// service makes them for a caller does not wait for a file that a
    /// program holds back. In a folder such a file is tried twice and
    /// named. Named as the start of a scan, it is an error at once,
    /// which says that the file is held.
    #[test]
    fn a_scan_as_the_service_makes_them_does_not_wait_for_a_file_that_is_held_back() {
        use std::time::Duration;

        use warden_engine::{ScanError, SkipReason};

        let windows = Windows::new();
        let dir = folder();
        let tree = dir.path().join("tree");
        fs::create_dir(&tree).unwrap();
        fs::write(tree.join("free.bin"), "free").unwrap();
        fs::write(tree.join("kept.bin"), "kept").unwrap();
        let kept = Holder::of(&tree.join("kept.bin"), WhenTold::Keeps);

        // In a folder that the scan starts at.
        let (in_a_folder, lasted) = as_the_service_scans(&windows, &tree);
        // As the start itself: asked of the system, and through the
        // scan.
        let began = std::time::Instant::now();
        let alone = windows.start(&exact(&tree.join("kept.bin")));
        let (as_the_start, _) = as_the_service_scans(&windows, &tree.join("kept.bin"));
        let took = began.elapsed();
        let told = kept.ended();

        let report = in_a_folder.unwrap();
        say(format_args!(
            "a scan with rights that it was handed, of a folder with a file that a program holds \
             and never lets go of: {} read, not read {:?}, in {lasted:?}; Windows told the holder \
             {told} times",
            report.stats.files_scanned,
            report
                .skipped
                .iter()
                .map(|skipped| (skipped.path.file_name().unwrap().to_owned(), skipped.reason))
                .collect::<Vec<_>>()
        ));
        assert_eq!(report.stats.files_scanned, 1);
        assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.skipped[0].reason, SkipReason::HeldBack);
        assert_eq!(report.skipped[0].path, tree.join("kept.bin"));
        // The second try comes half a second after the first, and the
        // scan does not wait for what Windows gives a holder.
        assert!(lasted >= Duration::from_millis(500), "{lasted:?}");
        assert!(
            lasted < Duration::from_secs(20),
            "the scan waited: {lasted:?}"
        );

        say(format_args!(
            "the same file as the start of a scan: {}; and the scan says: {}; both in {took:?}",
            started(&alone),
            match &as_the_start {
                Ok(_) => "a report".to_owned(),
                Err(error) => in_one_line(error),
            }
        ));
        assert!(
            matches!(alone, Err(NotStarted::Held)),
            "{}",
            started(&alone)
        );
        let error = as_the_start.unwrap_err();
        assert!(matches!(error, ScanError::Root { .. }), "{error:?}");
        assert_eq!(
            in_one_line(&error),
            format!(
                "cannot scan {}: another program holds it back, and the service does not wait \
                 for that",
                tree.join("kept.bin").display()
            )
        );
        assert!(took < Duration::from_secs(10), "it waited: {took:?}");
    }

    /// Where the first question about what is open has no answer and
    /// the plain one is asked: an answer that says "this stands for
    /// another place", from a file system that has said it has no such
    /// things, is no answer. No file system of Windows gives one, so
    /// the answers are the test's.
    #[test]
    fn a_plain_answer_that_contradicts_its_file_system_is_no_answer() {
        assert_eq!(
            the_plain_answer(FILE_ATTRIBUTE_DIRECTORY),
            Some(FILE_ATTRIBUTE_DIRECTORY)
        );
        // A file: no attribute that matters here.
        assert_eq!(the_plain_answer(0x20), Some(0x20));
        assert_eq!(
            the_plain_answer(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT),
            None
        );
        assert_eq!(the_plain_answer(0x20 | FILE_ATTRIBUTE_REPARSE_POINT), None);
    }

    /// A link can lead to a whole volume. By the reviewer's trial on a
    /// Windows 11, what is opened then is of a disk and does not answer
    /// whether it is a folder or a file, and Windows' own words for
    /// that read as if the path were written wrongly. Such a start is
    /// refused, nothing is read through what was opened, and the
    /// caller is told that the path cannot be scanned and not that the
    /// request was wrong.
    #[test]
    fn a_link_that_leads_to_a_whole_volume_is_no_start() {
        if !on_a_machine_for_tests() {
            println!(
                "not run: it takes the right to make a symbolic link, which CI's runner has, \
                 and it opens a whole volume, which is not for a developer's computer"
            );
            return;
        }
        let windows = Windows::new();
        let dir = folder();
        let link = dir.path().join("to a volume");
        // The volume that the folder of the test is on.
        let drive: String = exact(dir.path())
            .to_string_lossy()
            .chars()
            .skip(4)
            .take(2)
            .collect();
        let made = std::os::windows::fs::symlink_file(format!(r"\\.\{drive}"), &link);
        assert!(made.is_ok(), "the link could not be made: {made:?}");

        let alone = windows.start(&exact(&link));
        let (through_the_scan, _) = as_the_service_scans(&windows, &link);
        say(format_args!(
            "a link that leads to the whole volume {drive}, as the start of a scan: {}; and the \
             scan says: {}",
            started(&alone),
            match &through_the_scan {
                Ok(_) => "a report".to_owned(),
                Err(error) => in_one_line(error),
            }
        ));
        // No start, whatever Windows made of the opening.
        let Err(NotStarted::Failed(error)) = &alone else {
            panic!("{}", started(&alone));
        };
        // If it was the question to what was opened that failed, the
        // words say so, and they carry Windows' own behind them.
        if error.raw_os_error().is_none() {
            assert!(
                error
                    .to_string()
                    .starts_with("what was opened does not say whether it is a folder or a file: "),
                "{error}"
            );
        }
        // And the scan did not begin, with the code of a path that
        // cannot be scanned.
        let error = through_the_scan.unwrap_err();
        assert!(
            matches!(error, warden_engine::ScanError::Root { .. }),
            "{error:?}"
        );
        assert_eq!(
            crate::server::code_of(&error),
            warden_ipc::ErrorCode::NotFound,
            "{error:?}"
        );
    }

    /// A hold on a folder: the folder is open and shared with nobody,
    /// and Windows was asked to tell whoever has it open before
    /// anybody else gets it. Windows calls that an oplock for reading
    /// and for the handle. What the usual listing of such a folder
    /// does is the control of the test below.
    struct FolderHold {
        /// Kept for what closing it does.
        _folder: File,
        told: HANDLE,
    }

    impl FolderHold {
        /// Takes hold of the folder at `path`. Tried for a while, as
        /// for a file: Windows gives a hold only while nothing that
        /// has the folder open stands against it.
        fn on(path: &Path) -> Self {
            let mut said = String::new();
            for _ in 0..200 {
                match Self::once(path) {
                    Ok(hold) => return hold,
                    Err(why) => said = why,
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!(
                "Windows gave no hold on the folder {}: {said}",
                path.display()
            );
        }

        fn once(path: &Path) -> Result<Self, String> {
            let folder = OpenOptions::new()
                .access_mode(GENERIC_READ)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .map_err(|error| format!("it was not opened: {error}"))?;
            // SAFETY: an event without a name and with the default
            // rights, which stays set once it is set.
            let told = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            assert!(!told.is_null(), "{}", io::Error::last_os_error());
            // What is asked for, where Windows answers, and where it
            // writes when it tells the holder. None of the three is
            // ever given back: Windows may read and write there for as
            // long as the folder is open, and a little memory that a
            // test keeps is the price of not having to know exactly
            // how long.
            let asked_for: &'static REQUEST_OPLOCK_INPUT_BUFFER =
                Box::leak(Box::new(REQUEST_OPLOCK_INPUT_BUFFER {
                    StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
                    StructureLength: size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
                    RequestedOplockLevel: OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE,
                    Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
                }));
            let answer: &'static mut REQUEST_OPLOCK_OUTPUT_BUFFER =
                Box::leak(Box::new(REQUEST_OPLOCK_OUTPUT_BUFFER::default()));
            let waiting: &'static mut OVERLAPPED = Box::leak(Box::new(OVERLAPPED {
                hEvent: told,
                ..Default::default()
            }));
            // SAFETY: the folder is open for as long as `folder`
            // lives. What is handed over is readable and what is asked
            // back is writable for the lengths that are given with
            // them, and all three live for the rest of the program.
            let asked = unsafe {
                DeviceIoControl(
                    folder.as_raw_handle(),
                    FSCTL_REQUEST_OPLOCK,
                    ptr::from_ref(asked_for).cast(),
                    size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
                    ptr::from_mut(answer).cast(),
                    size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
                    ptr::null_mut(),
                    &raw mut *waiting,
                )
            };
            let error = io::Error::last_os_error();
            // Given, when Windows says that its answer is still to
            // come: the answer is the telling.
            if asked == 0 && error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_IO_PENDING)
            {
                return Ok(Self {
                    _folder: folder,
                    told,
                });
            }
            // SAFETY: the event is open and this function's own.
            unsafe { CloseHandle(told) };
            drop(folder);
            Err(format!("the hold was not given: {asked}, {error}"))
        }

        /// Whether Windows has told the holder that somebody else
        /// wants the folder.
        fn was_told(&self) -> bool {
            // SAFETY: the event is open for as long as `self` is.
            unsafe { WaitForSingleObject(self.told, 0) == WAIT_OBJECT_0 }
        }
    }

    impl Drop for FolderHold {
        fn drop(&mut self) {
            // SAFETY: the event is open, is this value's own, and is
            // closed once. The folder is closed after it, with the
            // value, which is what lets go of the folder.
            unsafe { CloseHandle(self.told) };
        }
    }

    /// A program that holds a folder so and never lets go when it is
    /// told, as a thread of the test. It lets go when the test says
    /// so, and by itself after a minute: whatever waits for the folder
    /// then goes on, so that a test which went wrong ends instead of
    /// waiting for good.
    struct FolderHolder {
        done: Option<std::sync::mpsc::Sender<()>>,
        told: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl FolderHolder {
        /// Holds the folder at `path`. Comes back when the hold is
        /// there.
        fn of(path: &Path) -> Self {
            use std::sync::atomic::Ordering;
            use std::sync::mpsc::{self, RecvTimeoutError};
            use std::time::{Duration, Instant};

            let (ready, is_ready) = mpsc::channel();
            let (done, is_done) = mpsc::channel::<()>();
            let told = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let path = path.to_path_buf();
            let thread = {
                let told = std::sync::Arc::clone(&told);
                std::thread::spawn(move || {
                    let hold = FolderHold::on(&path);
                    ready.send(()).unwrap();
                    let until = Instant::now() + Duration::from_secs(60);
                    while Instant::now() < until {
                        if hold.was_told() {
                            told.store(true, Ordering::SeqCst);
                        }
                        match is_done.recv_timeout(Duration::from_millis(10)) {
                            Err(RecvTimeoutError::Timeout) => {}
                            _ => break,
                        }
                    }
                    drop(hold);
                })
            };
            // A hold that was not given ends the holder, and with it
            // this wait and the test.
            is_ready
                .recv()
                .expect("the folder could not be held: see what the holder said");
            Self {
                done: Some(done),
                told,
                thread: Some(thread),
            }
        }

        /// Whether Windows has told the holder so far that somebody
        /// else wants the folder.
        fn was_told(&self) -> bool {
            self.told.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Ends the program, which lets go of the folder.
        fn ended(mut self) {
            drop(self.done.take());
            self.thread.take().unwrap().join().unwrap();
        }
    }

    /// The other half of the third step, for a folder. A program holds
    /// a folder and shares it with nobody, and has asked to be told
    /// before anybody else gets it. The usual listing of that folder
    /// waits for the program for as long as the program likes: that is
    /// the control, as a thread of this test, and it is still waiting
    /// after a time in which the scan has come and gone many times. A
    /// scan as the service makes them names the folder as in use and
    /// ends, before anybody else waits there and while somebody does.
    /// Named as the start of a scan, the folder is an error at once.
    #[test]
    fn a_scan_as_the_service_makes_them_does_not_wait_for_a_folder_that_is_held() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        use warden_engine::{ScanError, SkipReason};

        let windows = Windows::new();
        let dir = folder();
        let tree = dir.path().join("tree");
        let held = tree.join("held");
        fs::create_dir_all(held.join("deeper")).unwrap();
        fs::write(held.join("deeper").join("hidden.bin"), "hidden").unwrap();
        fs::write(tree.join("beside.bin"), "beside").unwrap();
        let holder = FolderHolder::of(&held);

        // The scan, while nobody else waits at the folder, and the
        // folder as the start of a scan.
        let (first, first_lasted) = as_the_service_scans(&windows, &tree);
        let began = Instant::now();
        let alone = windows.start(&exact(&held));
        let (as_the_start, _) = as_the_service_scans(&windows, &held);
        let start_took = began.elapsed();
        let told_by_the_scan = holder.was_told();

        // The control: the usual listing, which waits.
        let (listed, was_listed) = mpsc::channel();
        let control = {
            let held = held.clone();
            std::thread::spawn(move || {
                let began = Instant::now();
                let listing = fs::read_dir(&held).map(Iterator::count);
                let _ = listed.send(());
                (listing, began.elapsed())
            })
        };
        let still_waiting = was_listed.recv_timeout(Duration::from_secs(5)).is_err();
        let told_by_the_listing = holder.was_told();
        // The scan again, while the listing waits there.
        let (second, second_lasted) = if still_waiting {
            let (report, lasted) = as_the_service_scans(&windows, &tree);
            (Some(report), lasted)
        } else {
            (None, Duration::ZERO)
        };
        // The program lets go, and the listing comes back.
        holder.ended();
        let (listing, listing_lasted) = control.join().unwrap();

        let not_read = |report: &warden_engine::ScanReport| {
            report
                .skipped
                .iter()
                .map(|skipped| {
                    (
                        skipped.path.file_name().unwrap().to_owned(),
                        skipped.folder,
                        skipped.reason,
                        skipped.detail.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let first = first.unwrap();
        say(format_args!(
            "a folder that a program holds, shares with nobody and has asked to be told about: a \
             scan with rights that it was handed read {} file, named {:?}, and ended in \
             {first_lasted:?}; Windows had told the holder by then: {told_by_the_scan}",
            first.stats.files_scanned,
            not_read(&first)
        ));
        say(format_args!(
            "that folder as the start of a scan: {}; and the scan says: {}; both in \
             {start_took:?}",
            started(&alone),
            match &as_the_start {
                Ok(_) => "a report".to_owned(),
                Err(error) => in_one_line(error),
            }
        ));
        say(format_args!(
            "the usual listing of that folder: still waiting after five seconds: \
             {still_waiting}; Windows had told the holder by then: {told_by_the_listing}; when \
             the holder let go, the listing came back after {listing_lasted:?} with {listing:?}"
        ));
        if let Some(Ok(second)) = &second {
            say(format_args!(
                "the scan again, while the listing waited at the folder: read {} file, named \
                 {:?}, and ended in {second_lasted:?}",
                second.stats.files_scanned,
                not_read(second)
            ));
        }

        // Nothing waited for the holder: not the scan, and not the
        // opening of the folder as a start. A wait would have lasted
        // until the holder ended by itself, after a minute.
        assert!(
            first_lasted < Duration::from_secs(20),
            "the scan waited: {first_lasted:?}"
        );
        assert!(
            start_took < Duration::from_secs(10),
            "it waited: {start_took:?}"
        );
        // Without the control, the test could not tell a scan that
        // does not wait from a hold that keeps nobody waiting.
        assert!(
            still_waiting,
            "the usual listing did not wait for the holder: {listing:?} after {listing_lasted:?}"
        );

        // The scan: the file beside the folder is read, the folder is
        // named as in use and counted as held, and it was tried a
        // second time half a second after the first.
        assert_eq!(first.stats.files_scanned, 1, "{:?}", first.skipped);
        assert_eq!(first.skipped.len(), 1, "{:?}", first.skipped);
        let named = &first.skipped[0];
        assert_eq!(named.path, held);
        assert!(named.folder);
        assert_eq!(named.reason, SkipReason::InUse);
        assert_eq!(
            (first.stats.folders_skipped, first.stats.folders_held),
            (1, 1)
        );
        assert!(
            first_lasted >= Duration::from_millis(500),
            "{first_lasted:?}"
        );

        // The start: in use, which is not the word for what is held
        // back.
        let Err(NotStarted::Failed(in_use)) = &alone else {
            panic!("{}", started(&alone));
        };
        assert_eq!(in_use.raw_os_error(), Some(32), "{in_use}");
        let error = as_the_start.unwrap_err();
        let ScanError::Root { path, source } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(path, &held);
        assert_eq!(source.raw_os_error(), Some(32), "{source}");

        // While the listing waited there: the scan ended all the same,
        // and left the folder out. In which words, is printed above
        // and is not this test's to say: Windows is in the middle of
        // telling the holder then.
        let second = second.unwrap().unwrap();
        assert_eq!(second.stats.files_scanned, 1, "{:?}", second.skipped);
        assert_eq!(second.skipped.len(), 1, "{:?}", second.skipped);
        assert_eq!(second.skipped[0].path, held);
        assert!(second.skipped[0].folder);
        assert!(
            second_lasted < Duration::from_secs(20),
            "the scan waited: {second_lasted:?}"
        );
    }

    /// The third way of the test of the contact: the opening of a file
    /// by its name from an open folder. A file is in the folder, and by
    /// the time it is opened a link has its name, which leads to a pipe
    /// that the test holds.
    ///
    /// The control is this opening's own: the same call without the
    /// word to go through no link. If that reaches no pipe by either
    /// link, the test cannot tell an opening that reaches nobody from
    /// a link that leads nowhere, and fails.
    #[test]
    fn what_a_link_where_a_file_was_listed_leads_to_sees_nobody() {
        if !on_a_machine_for_tests() {
            println!("not run: it takes the right to make a symbolic link, which CI's runner has");
            return;
        }
        let windows = Windows::new();
        let listed: Vec<u16> = "listed.bin".encode_utf16().collect();
        let mut reached_without_the_word = Vec::new();
        let mut number = 0;
        for (which, target) in [
            ("this computer's own pipes", r"\\.\pipe\"),
            ("the pipes of a computer by its name", r"\\localhost\pipe\"),
        ] {
            for told_to_go_through_no_link in [false, true] {
                number += 1;
                let dir = folder();
                let games = dir.path().join("games");
                fs::create_dir_all(&games).unwrap();
                fs::write(games.join("listed.bin"), "what was listed").unwrap();
                let held = windows.open(&asked(&games)).unwrap();
                // The file was listed, and now a link has its name.
                let name = format!("warden-test-file-{}-{number}", std::process::id());
                let pipe = Pipe::for_both_ways(&format!(r"\\.\pipe\{name}"));
                fs::remove_file(games.join("listed.bin")).unwrap();
                let made = std::os::windows::fs::symlink_file(
                    format!("{target}{name}"),
                    games.join("listed.bin"),
                );
                assert!(made.is_ok(), "the link could not be made: {made:?}");

                let opened = a_file_by_name(
                    held.as_raw_handle(),
                    &listed,
                    if told_to_go_through_no_link {
                        OBJ_DONT_REPARSE
                    } else {
                        0
                    },
                );
                let came = pipe.somebody_came();
                say(format_args!(
                    "a link where a file was listed, which leads to {which}, opened by its name \
                     {}: {}; somebody came to the pipe: {came}",
                    if told_to_go_through_no_link {
                        "and told to go through no link"
                    } else {
                        "without that word"
                    },
                    by_name(&opened)
                ));
                if told_to_go_through_no_link {
                    assert!(
                        matches!(opened, Err(Unopened::Link)),
                        "{}",
                        by_name(&opened)
                    );
                    assert!(!came);
                    // And as a scan asks for it.
                    let asked_for = windows.file(&held, OsStr::new("listed.bin"));
                    assert!(
                        matches!(asked_for, Err(Unopened::Link)),
                        "{}",
                        by_name(&asked_for)
                    );
                    assert!(!pipe.somebody_came());
                } else if came {
                    reached_without_the_word.push(which);
                }
                drop(opened);
                fs::remove_file(games.join("listed.bin")).unwrap();
            }
        }
        assert!(
            !reached_without_the_word.is_empty(),
            "the opening without the word to go through no link reached no pipe by either \
             link, so this test cannot tell whether the opening with it would"
        );
    }

    /// Whether Windows keeps an open file in another form than its
    /// content, asked of the file itself: by which provider and with
    /// which algorithm, or `None` if it keeps the content as it is.
    fn kept_in_another_form(open: &File) -> io::Result<Option<(u32, u32)>> {
        // What Windows calls a file that is not kept in another form.
        const NOT_KEPT_IN_ANOTHER_FORM: i32 = 342;
        // Two numbers about whose form it is, the second of them the
        // provider, and three about the form, the second of them the
        // algorithm.
        let mut answer = [0_u32; 8];
        let mut returned = 0;
        // SAFETY: the handle is open for as long as `open` lives. No
        // input is given. `answer` is writable for the length that is
        // given with it, `returned` is a place for one number, and the
        // call waits for its answer.
        let asked = unsafe {
            DeviceIoControl(
                open.as_raw_handle(),
                FSCTL_GET_EXTERNAL_BACKING,
                ptr::null(),
                0,
                answer.as_mut_ptr().cast::<c_void>(),
                size_of_val(&answer) as u32,
                &raw mut returned,
                ptr::null_mut(),
            )
        };
        if asked == 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(NOT_KEPT_IN_ANOTHER_FORM) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        Ok(Some((answer[1], answer[3])))
    }

    /// A file that Windows keeps in another form than its content is
    /// read as its content through the opening by name. `compact`
    /// compresses one in the way that leaves a mark on the file, which
    /// Windows keeps from a program that asks, and an opening "as what
    /// it is" would tell the part of Windows that unpacks it to stay
    /// out of the way.
    ///
    /// The content is harmless, and a throwaway signature database
    /// names it, so that a scan of what was opened has to find it: the
    /// bytes are tested, and not only the opening.
    #[test]
    fn a_file_that_windows_keeps_compressed_is_read_as_its_content() {
        if !on_a_machine_for_tests() {
            println!("not run: it changes how Windows keeps a file, which is tried on CI");
            return;
        }
        let content: Vec<u8> = b"Harmless, and written over and over. "
            .iter()
            .copied()
            .cycle()
            .take(1 << 16)
            .collect();
        let dir = folder();
        let games = dir.path().join("games");
        fs::create_dir_all(&games).unwrap();
        fs::write(games.join("kept small.bin"), &content).unwrap();
        fs::write(games.join("as it is.bin"), &content).unwrap();
        let compacted = Command::new("compact")
            .args(["/c", "/exe:xpress4k"])
            .arg(games.join("kept small.bin"))
            .output()
            .unwrap();
        assert!(compacted.status.success(), "{compacted:?}");

        let windows = Windows::new();
        let held = windows.open(&asked(&games)).unwrap();
        let mut builder = warden_sigdb::SigDbBuilder::new();
        builder
            .add(
                warden_engine::sha256(&content),
                "Test.KeptSmall",
                warden_sigdb::Category::Malware,
            )
            .unwrap();
        let database = warden_sigdb::SigDb::from_bytes(builder.build().unwrap().0).unwrap();
        let scanner = warden_engine::Scanner::builder()
            .detector(warden_engine::HashDetector::with_database(
                std::sync::Arc::new(database),
            ))
            .build();
        let mut session = scanner.session();
        for (name, compressed) in [("kept small.bin", true), ("as it is.bin", false)] {
            let open = when_nobody_holds_it(|| windows.file(&held, OsStr::new(name))).unwrap();
            // Asked of what was opened: is this the file that Windows
            // keeps in another form?
            let kept = kept_in_another_form(&open);
            say(format_args!(
                "{name:?}, opened by its name: kept in another form by the provider and with \
                 the algorithm {kept:?}"
            ));
            assert_eq!(matches!(kept, Ok(Some(_))), compressed, "{name}: {kept:?}");
            let found = session.scan_open(&games.join(name), open).unwrap();
            say(format_args!(
                "{name:?}, scanned through that opening: {} bytes, {} finding",
                found.size,
                found.findings.len()
            ));
            assert_eq!(found.size, 1 << 16, "{name}");
            assert_eq!(found.sha256, warden_engine::sha256(&content), "{name}");
            assert_eq!(found.findings.len(), 1, "{name}: {found:?}");
        }
    }

    /// Windows has a way to refuse every link on a path in one call.
    /// Whether a scan can open that way depends on what else it
    /// refuses: this asks, and prints what Windows said. Nothing is
    /// asked of the answers, and nothing in the service opens so.
    #[test]
    fn what_windows_does_when_one_call_is_told_to_go_through_no_link() {
        if !on_a_machine_for_tests() {
            println!("not run: what it prints is for the documents, and is taken from CI");
            return;
        }
        let dir = folder();
        let plain = dir.path().join("plain").join("games");
        fs::create_dir_all(&plain).unwrap();
        fs::write(plain.join("file.bin"), vec![b'x'; 1 << 16]).unwrap();
        fs::write(plain.join("kept small.bin"), vec![b'x'; 1 << 16]).unwrap();
        // A file that Windows keeps compressed in the way that carries
        // a mark, if this Windows can.
        let compacted = Command::new("compact")
            .args(["/c", "/exe:xpress4k"])
            .arg(plain.join("kept small.bin"))
            .output();
        say(format_args!(
            "`compact /c /exe:xpress4k` on a file ended with {:?}",
            compacted.as_ref().map(|done| done.status.code())
        ));
        // In its own words, which say how much it stored: the file
        // itself shows a program no mark of that.
        if let Ok(done) = &compacted {
            for line in String::from_utf8_lossy(&done.stdout)
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
            {
                say(format_args!("  it said: {line}"));
            }
        }
        let behind = dir.path().join("behind");
        fs::create_dir_all(behind.join("games")).unwrap();
        fs::write(behind.join("games").join("file.bin"), "x").unwrap();
        junction(&dir.path().join("linked"), &behind);

        let place = asked(dir.path());
        let (top, _) = for_the_layer_below(&place).unwrap();
        let units = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        let options = FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;
        let said = |opened: Result<(File, NTSTATUS), NTSTATUS>| match opened {
            Ok((_, status)) => format!("opened, {:#010x}", status.cast_unsigned()),
            Err(status) => format!("not opened, {:#010x}", status.cast_unsigned()),
        };
        // The whole name of a volume's top, which is itself a name
        // that stands for another.
        say(format_args!(
            "the top of a volume by its whole name, with no link to be gone through: {}",
            said(in_the_layer_below(
                ptr::null_mut(),
                &top,
                ON_THE_WAY,
                options | FILE_DIRECTORY_FILE,
                OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            ))
        ));
        // From the top, held open, the rest of a path in one call.
        let (held, _) = in_the_layer_below(
            ptr::null_mut(),
            &top,
            ON_THE_WAY,
            options | FILE_DIRECTORY_FILE,
            OBJ_CASE_INSENSITIVE,
        )
        .unwrap();
        let below = place.names.join(r"\");
        // What the two that carry a mark are marked with, asked of
        // each as what it is.
        for (what, rest) in [
            (
                "the file that is kept compressed",
                r"plain\games\kept small.bin",
            ),
            ("the link", "linked"),
        ] {
            let it = in_the_layer_below(
                held.as_raw_handle(),
                &units(&format!(r"{below}\{rest}")),
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                options | FILE_OPEN_REPARSE_POINT,
                OBJ_CASE_INSENSITIVE,
            );
            say(format_args!(
                "{what} has the attributes and the mark {:x?}; a link by its mark: {:?}",
                it.as_ref()
                    .map(|(it, _)| what_it_is(it.as_raw_handle()))
                    .map_err(|status| status.cast_unsigned()),
                it.as_ref().ok().and_then(|(it, _)| {
                    what_it_is(it.as_raw_handle())
                        .ok()
                        .map(|(attributes, mark)| is_a_link(attributes, mark))
                }),
            ));
            // And opened as what it is, with no link to be gone
            // through: whether the one call can still look at a link.
            say(format_args!(
                "{what}, opened as what it is and with no link to be gone through: {}",
                said(in_the_layer_below(
                    held.as_raw_handle(),
                    &units(&format!(r"{below}\{rest}")),
                    FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    options | FILE_OPEN_REPARSE_POINT,
                    OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
                ))
            ));
        }
        for (what, rest) in [
            ("a file behind plain folders", r"plain\games\file.bin"),
            (
                "a file that is kept compressed",
                r"plain\games\kept small.bin",
            ),
            ("a folder behind plain folders", r"plain\games"),
            ("a file behind a link", r"linked\games\file.bin"),
            ("the link itself", "linked"),
        ] {
            let name = units(&format!(r"{below}\{rest}"));
            say(format_args!(
                "{what}, from the top of the volume in one call: with no link to be gone \
                 through, {}; and without that, {}",
                said(in_the_layer_below(
                    held.as_raw_handle(),
                    &name,
                    FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    options,
                    OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
                )),
                said(in_the_layer_below(
                    held.as_raw_handle(),
                    &name,
                    FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    options,
                    OBJ_CASE_INSENSITIVE,
                )),
            ));
        }
    }

    #[test]
    fn a_name_of_windows_is_read_as_a_volume_and_names() {
        let units = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        let volume = r"\\?\Volume{0f4b2e1c-0000-0000-0000-100000000000}\";
        let place = as_a_place(&units(&format!(r"{volume}Users\a\Games"))).unwrap();
        assert_eq!(place.volume, volume);
        assert_eq!(place.names, ["Users", "a", "Games"]);
        // The top of a volume has no names.
        assert_eq!(as_a_place(&units(volume)).unwrap().names, [""; 0]);
        // And the way back, for the layer below: the top of the
        // volume by the name that holds for everybody, with its stroke
        // at the end, and the names one by one.
        let (top, names) = for_the_layer_below(&place).unwrap();
        assert_eq!(
            top,
            units(r"\GLOBAL??\Volume{0f4b2e1c-0000-0000-0000-100000000000}\")
        );
        assert_eq!(names, [units("Users"), units("a"), units("Games")]);
        // What is not named by its volume is no place.
        for other in [r"\\?\C:\Users", r"C:\Users", r"\\?\UNC\server\share\x", ""] {
            assert!(as_a_place(&units(other)).is_err(), "{other}");
        }
        // Half of a pair of units is no text, and no text is made of
        // it: the name next to it that has the character for "no text"
        // in that spot is another name.
        let mut not_text = units(&format!(r"{volume}Games\"));
        not_text.push(0xd800);
        assert!(as_a_place(&not_text).is_err());
        assert!(as_a_place(&units(&format!("{volume}Games\\\u{fffd}"))).is_ok());
        // A place that would lead somewhere else than it says is not
        // turned into a path.
        for bad in [
            Place {
                volume: r"C:\".to_owned(),
                names: Vec::new(),
            },
            Place {
                volume: r"\\?\Volume{x}\..\".to_owned(),
                names: Vec::new(),
            },
            Place {
                volume: volume.to_owned(),
                names: vec!["..".to_owned()],
            },
            Place {
                volume: volume.to_owned(),
                names: vec![r"a\b".to_owned()],
            },
            Place {
                volume: volume.to_owned(),
                names: vec![String::new()],
            },
            Place {
                volume: volume.to_owned(),
                names: vec![".".to_owned()],
            },
            Place {
                volume: volume.to_owned(),
                names: vec!["a/b".to_owned()],
            },
            // A name with a colon in it would name a stream of a file,
            // and one in a volume's name another volume.
            Place {
                volume: volume.to_owned(),
                names: vec!["a:b".to_owned()],
            },
            Place {
                volume: r"\\?\Volume{0f4b:1c}\".to_owned(),
                names: Vec::new(),
            },
        ] {
            assert!(for_the_layer_below(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn windows_says_where_an_open_file_is_whatever_it_was_opened_by() {
        let dir = folder();
        let games = dir.path().join("Games");
        fs::create_dir(&games).unwrap();
        fs::write(games.join("File.bin"), "x").unwrap();
        let windows = Windows::new();
        let place = asked(&games);
        say(format_args!("a folder for temporary files is at {place:?}"));
        assert!(place.volume.starts_with(VOLUME) && place.volume.ends_with(r"}\"));
        assert_eq!(place.names.last().map(String::as_str), Some("Games"));

        // A file in it, opened to be read as a scan opens one.
        let file = windows
            .place_of(&File::open(games.join("File.bin")).unwrap())
            .unwrap();
        assert_eq!(file, place.of("File.bin"));
        assert!(file.is_in(&place));
        // By other letters, and by the form that is taken as written.
        assert_eq!(asked(&dir.path().join("GAMES")), place);
        let exact = PathBuf::from(format!(r"\\?\{}", games.display()));
        if exact.exists() {
            assert_eq!(asked(&exact), place);
        }
        // Through a link from somewhere else.
        let link = dir.path().join("link");
        junction(&link, &games);
        assert_eq!(asked(&link), place);
        assert_eq!(
            windows
                .place_of(&File::open(link.join("File.bin")).unwrap())
                .unwrap(),
            file
        );
        // And the place leads back to the folder.
        let open = windows.open(&place).unwrap();
        assert_eq!(windows.place_of(&open).unwrap(), place);
        // It is written for a person with a drive letter, as the
        // folder for temporary files is on a drive that has one.
        let written = windows.written(&place);
        say(format_args!("which is written {written}"));
        assert!(written.ends_with(r"\Games") && !written.starts_with(VOLUME));
        assert!(!windows.can_be_taken_out(&place));
    }

    /// A file that is reached over the network is not asked where it
    /// is. No other computer is at hand in a test, so the file is on
    /// this one and is reached through the share that Windows keeps of
    /// each drive for the administrators: by the computer's name, it
    /// comes the way a file on another computer comes.
    #[test]
    fn a_file_that_is_reached_over_the_network_has_no_place() {
        if std::env::var("WARDEN_SERVICE_INSTALL_TESTS").as_deref()
            != Ok("this-machine-may-be-changed")
        {
            println!("not run: it calls at this computer's own share, and does that only on CI");
            return;
        }
        let windows = Windows::new();
        let local = known_folder(&FOLDERID_Windows).unwrap();
        let (drive, rest) = local.to_str().unwrap().split_once(r":\").unwrap();
        let shared = PathBuf::from(format!(r"\\localhost\{drive}$\{rest}"));
        let open = match warden_engine::places::open_to_ask(&shared) {
            Ok(open) => open,
            Err(error) => {
                say(format_args!(
                    "{} could not be opened ({error}): nothing was tried",
                    shared.display()
                ));
                return;
            }
        };
        let answer = windows.place_of(&open);
        say(format_args!(
            "asked where {} is: {answer:?}",
            shared.display()
        ));
        let error = answer.unwrap_err();
        assert!(
            error.to_string().contains("it is on another computer"),
            "{error}"
        );
        // Each of the two looks says so by itself.
        let handle = open.as_raw_handle();
        let device = device_of(handle).unwrap();
        say(format_args!(
            "its device: kind {:#x}, says of itself {:#x}; reached by a protocol for another \
             computer's files: {:?}",
            device.DeviceType,
            device.Characteristics,
            reached_over_a_network(handle)
        ));
        assert!(on_a_device_of_another_computer(handle).unwrap());
        assert!(reached_over_a_network(handle).unwrap());
        // The same folder by its own path has a place.
        let place = windows
            .place_of(&warden_engine::places::open_to_ask(&local).unwrap())
            .unwrap();
        assert_eq!(place.names.len(), 1, "{place:?}");
    }

    /// What the two questions about a file cost. A scan that leaves a
    /// folder out asks the first, where a file is, of every file that
    /// it opens, and the second, how many names it has, only of a file
    /// that lies in such a folder. Timed on files of Windows' own,
    /// opened as a scan opens them. Nothing is asked of the times.
    /// They are printed, for the documents.
    #[test]
    fn what_the_two_questions_about_a_file_cost() {
        if std::env::var("WARDEN_SERVICE_INSTALL_TESTS").as_deref()
            != Ok("this-machine-may-be-changed")
        {
            println!("not run: the times are taken on CI, where the documents have them from");
            return;
        }
        let windows = Windows::new();
        let folder = known_folder(&FOLDERID_Windows).unwrap().join("System32");
        let mut files = Vec::new();
        for entry in fs::read_dir(&folder).unwrap().flatten() {
            if files.len() == 2_000 {
                break;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_file())
                && let Ok(open) = File::open(entry.path())
            {
                files.push(open);
            }
        }
        // Once over all of them before the clock runs, so that what is
        // timed is the questions and not the first touch of each file.
        for open in &files {
            let _ = (windows.place_of(open), windows.names_of(open));
        }
        let started = std::time::Instant::now();
        let places = files
            .iter()
            .filter(|open| windows.place_of(open).is_ok())
            .count();
        let for_places = started.elapsed();
        let started = std::time::Instant::now();
        let counted = files
            .iter()
            .filter(|open| windows.names_of(open).is_ok())
            .count();
        let for_names = started.elapsed();
        let each = |all: std::time::Duration| all.as_secs_f64() * 1e6 / files.len() as f64;
        say(format_args!(
            "{} open files of {}: where each is, {:.1} microseconds a file ({places} answered); \
             how many names each has, {:.1} microseconds a file ({counted} answered)",
            files.len(),
            folder.display(),
            each(for_places),
            each(for_names)
        ));
        // The first question is three of Windows: what kind of device
        // the file is on, by which protocol it is reached, and what it
        // is called. Each by itself, over the same files.
        let timed = |question: &dyn Fn(HANDLE) -> bool| {
            let started = std::time::Instant::now();
            let answered = files
                .iter()
                .filter(|open| question(open.as_raw_handle()))
                .count();
            (each(started.elapsed()), answered)
        };
        let device = timed(&|handle| on_a_device_of_another_computer(handle).is_ok());
        let protocol = timed(&|handle| reached_over_a_network(handle).is_ok());
        let name = timed(&|handle| name_of(handle).is_ok());
        say(format_args!(
            "of that: the device, {:.1} microseconds a file ({} answered); the protocol, {:.1} \
             ({} answered); the name, {:.1} ({} answered)",
            device.0, device.1, protocol.0, protocol.1, name.0, name.1
        ));
        assert!(files.len() > 100, "{} files", files.len());
        assert_eq!(places, files.len());
        assert_eq!(counted, files.len());
    }

    #[test]
    fn a_folder_has_no_mark_until_it_is_given_one_and_keeps_the_one_it_was_given() {
        let dir = folder();
        let windows = Windows::new();
        let games = dir.path().join("games");
        fs::create_dir(&games).unwrap();
        // Opened as the service opens a folder of its list: to read
        // what it is and who may do what with it, and nothing more.
        let mark = |path: &Path, make: bool| {
            windows
                .mark_of(&windows.open(&asked(path)).unwrap(), make)
                .unwrap()
        };
        // A new folder has none, and asking does not give it one.
        assert_eq!(mark(&games, false), None);
        assert_eq!(mark(&games, false), None);
        // Given one, it has that one from then on, however often it is
        // asked and whichever way.
        let given = mark(&games, true).unwrap();
        assert_eq!(given.len(), 32, "{given}");
        assert!(
            given.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{given}"
        );
        assert_eq!(mark(&games, false), Some(given.clone()));
        assert_eq!(mark(&games, true), Some(given.clone()));
        // It goes with the folder to another name.
        let moved = dir.path().join("moved");
        fs::rename(&games, &moved).unwrap();
        assert_eq!(mark(&moved, false), Some(given.clone()));
        // A new folder of its old name has none, and is given another.
        fs::create_dir(&games).unwrap();
        assert_eq!(mark(&games, false), None);
        let second = mark(&games, true).unwrap();
        assert_ne!(second, given);
        // And a file system that keeps marks says so of itself.
        let (flags, file_system) = volume_of(
            warden_engine::places::open_to_ask(&games)
                .unwrap()
                .as_raw_handle(),
        )
        .unwrap();
        assert_ne!(flags & FILE_SUPPORTS_OBJECT_IDS, 0, "{file_system}");
        say(format_args!(
            "a new folder on {file_system} has no mark; it was given {given}, and a new folder \
             of its name {second}"
        ));
    }

    /// What the mark is for rests on this: nobody gives a folder a mark
    /// of their own choosing, unless they hold the right to restore
    /// files and have switched it on, which a program of an
    /// administrator can and these tests do not. Microsoft's
    /// description of the file systems says so (MS-FSA, 2.1.5.10.35),
    /// and here Windows is asked.
    #[test]
    fn a_mark_of_somebodys_choosing_is_refused_without_the_right_to_restore_files() {
        let dir = folder();
        let games = dir.path().join("games");
        fs::create_dir(&games).unwrap();
        // With everything that the owner of a folder may do to it.
        let open = open_to_change(&games);
        let chosen = FILE_OBJECTID_BUFFER {
            ObjectId: *b"a mark we chose!",
            ..FILE_OBJECTID_BUFFER::default()
        };
        let mut returned = 0;
        // SAFETY: the handle is open for as long as `open` lives.
        // `chosen` is readable for the length that is given with it,
        // nothing is asked back, so that pointer may be null with a
        // length of zero, `returned` is a place for one number, and
        // the call waits for its answer.
        let set = unsafe {
            DeviceIoControl(
                open.as_raw_handle(),
                FSCTL_SET_OBJECT_ID,
                (&raw const chosen).cast::<c_void>(),
                size_of::<FILE_OBJECTID_BUFFER>() as u32,
                ptr::null_mut(),
                0,
                &raw mut returned,
                ptr::null_mut(),
            )
        };
        let error = io::Error::last_os_error();
        say(format_args!(
            "setting a mark of our own choosing on a folder of our own: {}",
            if set == 0 {
                format!("refused, {error}")
            } else {
                "done".to_owned()
            }
        ));
        assert_eq!(set, 0, "Windows set a mark that this program chose");
        assert_eq!(
            error.raw_os_error().map(i32::cast_unsigned),
            Some(ERROR_ACCESS_DENIED),
            "{error}"
        );
        assert_eq!(object_id(open.as_raw_handle(), false).unwrap(), None);
    }

    /// Windows has a way of its own to carry the mark of a file to
    /// another file: a program that has moved a file by copying it
    /// tells Windows so, and Windows gives the copy the mark, so that
    /// a shortcut to the file still finds it. Microsoft describes it
    /// for a move between two volumes of one computer (MS-DLTW,
    /// 3.1.6.1). This asks Windows what it does when a program says
    /// that of two files that it may write to, without the right to
    /// restore files: within a volume, and between two if the tests'
    /// own program lies on another volume than their folder.
    ///
    /// Nothing is asked of the answers. The service does the same
    /// whatever they are; what the documents say about how far a mark
    /// can be trusted is taken from what is printed here. A review
    /// asked the same on a Windows 11 as a user without an
    /// administrator's token, which is not tried here: the mark went
    /// to the target there too, where both were opened to read and to
    /// write, and did not where they were opened for less.
    #[test]
    fn whether_a_mark_goes_to_another_file_when_windows_is_told_that_a_file_moved() {
        if !on_a_machine_for_tests() {
            println!("not run: what it prints is for the documents, and is taken from CI");
            return;
        }
        // Tells Windows that what `source` is open on has moved to
        // what `target` is open on, as a program does that moved a
        // file by copying it. Windows' own word for how it went.
        let tell = |source: &File, target: &File| -> i32 {
            let moved = FILE_TRACKING_INFORMATION {
                DestinationFile: target.as_raw_handle(),
                ObjectInformationLength: 0,
                ObjectInformation: [0],
            };
            let mut how_it_went = IO_STATUS_BLOCK::default();
            // SAFETY: both handles are open for the length of the
            // call. `moved` is readable for the length that is given
            // with it, and `how_it_went` is a place for one structure
            // of the kind that the function fills in.
            unsafe {
                NtSetInformationFile(
                    source.as_raw_handle(),
                    &raw mut how_it_went,
                    (&raw const moved).cast::<c_void>(),
                    size_of::<FILE_TRACKING_INFORMATION>() as u32,
                    FileTrackingInformation,
                )
            }
        };
        let make = |path: &Path, a_folder: bool| {
            if a_folder {
                fs::create_dir(path).unwrap();
            } else {
                fs::write(path, "x").unwrap();
            }
        };
        let here = folder();
        let tried =
            |what: &str, from: &Path, source_is_a_folder: bool, target_is_a_folder: bool| {
                let source = from.join("source");
                let target = here.path().join(format!("target of {what}"));
                make(&source, source_is_a_folder);
                make(&target, target_is_a_folder);
                let (source, target) = (open_to_change(&source), open_to_change(&target));
                let before = object_id(source.as_raw_handle(), true);
                let status = tell(&source, &target);
                let (of_source, of_target) = (
                    object_id(source.as_raw_handle(), false),
                    object_id(target.as_raw_handle(), false),
                );
                let went =
                    matches!((&before, &of_target), (Ok(Some(was)), Ok(Some(is))) if was == is);
                say(format_args!(
                    "{what}: Windows answered {:#010x}; the source had the mark {}, and after it \
                 the source has {} and the target has {}: the mark {}",
                    status.cast_unsigned(),
                    written(before),
                    written(of_source),
                    written(of_target),
                    if went {
                        "went to the target"
                    } else {
                        "did not go to the target"
                    }
                ));
            };
        let within = here.path().join("within");
        for (what, source_is_a_folder, target_is_a_folder) in [
            ("a file to a file, on one volume", false, false),
            ("a file to a folder, on one volume", false, true),
            ("a folder to a folder, on one volume", true, true),
        ] {
            let from = within.join(what);
            fs::create_dir_all(&from).unwrap();
            tried(what, &from, source_is_a_folder, target_is_a_folder);
        }
        // Between two volumes, if this program lies on another one
        // than the folder for the tests' files, as it does where the
        // code is checked out on a second disk.
        let Some(beside) = std::env::current_exe()
            .ok()
            .and_then(|program| program.parent().map(Path::to_path_buf))
        else {
            say(format_args!("where this program lies is not told"));
            return;
        };
        let (there, at_home) = (asked(&beside), asked(here.path()));
        if there.volume == at_home.volume {
            say(format_args!(
                "this program and the folder for the tests' files are on one volume: nothing \
                 was tried between two"
            ));
            return;
        }
        let other = match tempfile::tempdir_in(&beside) {
            Ok(other) => other,
            Err(error) => {
                say(format_args!(
                    "no folder could be made beside this program ({error}): nothing was tried \
                     between two volumes"
                ));
                return;
            }
        };
        say(format_args!(
            "between two volumes: from {} to {}",
            there.volume, at_home.volume
        ));
        // What each of the two says of itself. One machine of CI
        // answered otherwise between two volumes than the three before
        // it, and nothing that was printed said what differed.
        let says_of_itself = |folder: &Path, volume: &str| {
            let open = open_to_change(folder);
            match volume_of(open.as_raw_handle()) {
                Ok((flags, file_system)) => format!(
                    "{file_system}, with the flags {flags:#x}, and its disk says {:?}",
                    disk_of(volume)
                ),
                Err(error) => format!("nothing ({error})"),
            }
        };
        say(format_args!(
            "the volume that it comes from says of itself: {}; the one that it goes to: {}",
            says_of_itself(other.path(), &there.volume),
            says_of_itself(here.path(), &at_home.volume)
        ));
        for (what, source_is_a_folder, target_is_a_folder) in [
            ("a file to a file, from another volume", false, false),
            ("a file to a folder, from another volume", false, true),
            ("a folder to a folder, from another volume", true, true),
        ] {
            let from = other.path().join(what);
            fs::create_dir_all(&from).unwrap();
            tried(what, &from, source_is_a_folder, target_is_a_folder);
        }
    }

    #[test]
    fn the_volume_at_a_place_is_the_one_that_a_folders_number_begins_with() {
        let windows = Windows::new();
        let dir = folder();
        let games = dir.path().join("games");
        fs::create_dir(&games).unwrap();
        let place = asked(&games);
        let number = windows.number_of(&windows.open(&place).unwrap()).unwrap();
        assert!(windows.is_the_volume_of(&place, &number).unwrap());
        // Also when the folder is gone: the question is about the
        // volume, and what the top of it says.
        fs::remove_dir(&games).unwrap();
        assert!(windows.is_the_volume_of(&place, &number).unwrap());
        // A number that a folder of another volume would have, with
        // the rest as it was: what the card in a card reader's drive
        // says after another card was put into it.
        let (volume, rest) = number.split_once('-').unwrap();
        assert_ne!(volume, "0123456789abcdef");
        assert!(
            !windows
                .is_the_volume_of(&place, &format!("0123456789abcdef-{rest}"))
                .unwrap()
        );
        // And of a volume that is not there, nothing is said.
        let away = Place {
            volume: r"\\?\Volume{00000000-0000-4000-8000-0123456789ab}\".to_owned(),
            names: place.names.clone(),
        };
        assert!(windows.is_the_volume_of(&away, &number).is_err());
    }

    #[test]
    fn a_volume_that_is_not_there_is_told_apart_from_a_folder_that_is_gone() {
        let windows = Windows::new();
        // A name that Windows has for no volume.
        let volume = r"\\?\Volume{00000000-0000-4000-8000-0123456789ab}\";
        for names in [vec![], vec!["games".to_owned()]] {
            let place = Place {
                volume: volume.to_owned(),
                names,
            };
            let opened = windows.open(&place);
            assert!(matches!(opened, Err(NotOpened::NoVolume)), "{opened:?}");
            // And nothing is said about a drive that is not there.
            assert!(!windows.can_be_taken_out(&place));
        }
        say(format_args!(
            "opening a folder on a volume that is not there: {:?}",
            fs::metadata(format!("{volume}games")).map(|_| ())
        ));
        // A folder that is gone from a volume that is there is "not
        // there", as before.
        let dir = folder();
        let games = dir.path().join("games");
        fs::create_dir(&games).unwrap();
        let place = asked(&games);
        fs::remove_dir(&games).unwrap();
        assert!(matches!(windows.open(&place), Err(NotOpened::NotThere)));
        assert!(is_there(&place.volume));
        assert!(!is_there(volume));
    }

    #[test]
    fn a_file_on_a_disk_of_this_computer_is_on_this_computer_by_both_looks() {
        let dir = folder();
        let path = dir.path().join("file.bin");
        fs::write(&path, "x").unwrap();
        let windows = Windows::new();
        for open in [
            File::open(&path).unwrap(),
            warden_engine::places::open_to_ask(dir.path()).unwrap(),
        ] {
            let handle = open.as_raw_handle();
            assert!(!on_a_device_of_another_computer(handle).unwrap());
            assert!(!reached_over_a_network(handle).unwrap());
            assert!(on_this_computer(handle).is_ok());
            let device = device_of(handle).unwrap();
            say(format_args!(
                "the device of a file in the folder for the tests' files: kind {:#x}, says of \
                 itself {:#x}",
                device.DeviceType, device.Characteristics
            ));
        }
        // How the disk of that folder is connected. On a machine for
        // tests it is one that is built in.
        let place = asked(dir.path());
        say(format_args!(
            "the disk of that folder: {:?} (how it is connected, and whether what is in it \
             comes out); a drive that can be taken out: {}",
            disk_of(&place.volume),
            windows.can_be_taken_out(&place)
        ));
        if on_a_machine_for_tests() {
            assert!(disk_of(&place.volume).is_ok());
            assert!(!windows.can_be_taken_out(&place));
        }
    }

    #[test]
    fn a_file_has_one_name_until_it_is_given_another() {
        let dir = folder();
        let path = dir.path().join("file.bin");
        fs::write(&path, "x").unwrap();
        let windows = Windows::new();
        let open = File::open(&path).unwrap();
        assert_eq!(windows.names_of(&open).unwrap(), 1);
        fs::hard_link(&path, dir.path().join("second-name.bin")).unwrap();
        assert_eq!(windows.names_of(&open).unwrap(), 2);
        // Each of the two is answered for by the name it was opened by.
        let other = File::open(dir.path().join("second-name.bin")).unwrap();
        say(format_args!(
            "a file with two names is at {:?} and at {:?}",
            windows.place_of(&open).unwrap().names.last(),
            windows.place_of(&other).unwrap().names.last()
        ));
    }

    #[test]
    fn a_folder_is_opened_by_its_place_and_a_link_or_a_file_there_is_no_folder() {
        let dir = folder();
        let games = dir.path().join("games");
        fs::create_dir(&games).unwrap();
        let windows = Windows::new();
        let place = asked(&games);
        assert!(windows.open(&place).is_ok());

        fs::remove_dir(&games).unwrap();
        assert!(matches!(windows.open(&place), Err(NotOpened::NotThere)));
        fs::write(&games, "x").unwrap();
        assert!(matches!(
            windows.open(&place),
            Err(NotOpened::NoFolder("a file"))
        ));
        fs::remove_file(&games).unwrap();
        fs::create_dir(dir.path().join("elsewhere")).unwrap();
        junction(&games, &dir.path().join("elsewhere"));
        assert!(matches!(
            windows.open(&place),
            Err(NotOpened::NoFolder("a link"))
        ));
    }

    #[test]
    fn a_folders_number_stays_with_it_and_a_new_folder_of_its_name_has_another() {
        let dir = folder();
        let windows = Windows::new();
        let number = |path: &std::path::Path| {
            windows
                .number_of(&warden_engine::places::open_to_ask(path).unwrap())
                .unwrap()
        };
        let games = dir.path().join("games");
        fs::create_dir(&games).unwrap();
        let first = number(&games);
        let (flags, file_system) = volume_of(
            warden_engine::places::open_to_ask(&games)
                .unwrap()
                .as_raw_handle(),
        )
        .unwrap();
        say(format_args!(
            "a folder's number is written {first}, on a volume whose file system calls itself \
             {file_system} and says that a file on it can be opened by its number: {}",
            flags & FILE_SUPPORTS_OPEN_BY_FILE_ID != 0
        ));
        // Asked of what the place opens, which is opened another way.
        assert_eq!(
            windows
                .number_of(&windows.open(&asked(&games)).unwrap())
                .unwrap(),
            first
        );
        // Who owns it is told of the same folder, in the form that
        // Windows writes a user or group in, and of the folder next to
        // it, which the same program made, it is the same.
        let owner = windows
            .owner_of(&windows.open(&asked(&games)).unwrap())
            .unwrap();
        say(format_args!("and it belongs to {owner}"));
        assert!(owner.starts_with("S-1-"), "{owner}");
        fs::create_dir(dir.path().join("next")).unwrap();
        assert_eq!(
            windows
                .owner_of(&windows.open(&asked(&dir.path().join("next"))).unwrap())
                .unwrap(),
            owner
        );
        // Another spelling of its name, another place, something in it.
        fs::rename(&games, dir.path().join("Games")).unwrap();
        assert_eq!(number(&dir.path().join("Games")), first);
        fs::create_dir(dir.path().join("other")).unwrap();
        let moved = dir.path().join("other").join("Games");
        fs::rename(dir.path().join("Games"), &moved).unwrap();
        fs::write(moved.join("file"), "x").unwrap();
        assert_eq!(number(&moved), first);
        // Removed, and a folder made under the name it had.
        fs::remove_dir_all(dir.path().join("other")).unwrap();
        fs::create_dir(&games).unwrap();
        assert_ne!(number(&games), first);
    }

    #[test]
    fn who_else_can_write_is_read_from_the_owner_and_the_access_rights() {
        let dir = folder();
        let windows = Windows::new();
        // What is read of a folder, without what is said of its owner:
        // who that is depends on who runs the tests.
        let look = |path: &std::path::Path| -> Vec<String> {
            windows
                .others_who_can_write(&windows.open(&asked(path)).unwrap())
                .unwrap()
                .into_iter()
                .filter(|said| !said.starts_with("it belongs to"))
                .collect()
        };
        // What `icacls` says of a folder, to print next to that.
        let listed = |path: &std::path::Path| {
            let said = Command::new("icacls").arg(path).output().unwrap();
            String::from_utf8_lossy(&said.stdout)
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with("Successfully"))
                .collect::<Vec<_>>()
                .join(" | ")
        };
        // A folder in a user's own folder for temporary files, as it is
        // made: that user can write into it, by one entry or another.
        let own = dir.path().join("own");
        fs::create_dir(&own).unwrap();
        say(format_args!(
            "an ordinary folder of a user: {:?}; icacls: {}",
            look(&own),
            listed(&own)
        ));

        // A folder whose list of access rights is set as a whole, in
        // the notation that Windows has for one, and that takes nothing
        // over from the folder above it. `icacls` was tried first. On
        // CI it was told to take off what the folder has from the one
        // above and to grant the system and the administrators, and the
        // folder still had its entry for the user whose folder for
        // temporary files it is in.
        //
        // Every such folder is open to the system, to the
        // administrators, and to whoever owns it, which is how the
        // test, whose folder it is, can still list and remove it. The
        // owner is no entry that names somebody: who that is, is said
        // of a folder apart from its list.
        let folder_with = |name: &str, refuses: &str, allows: &str| {
            let path = dir.path().join(name);
            fs::create_dir(&path).unwrap();
            let descriptor = crate::win::Descriptor::from_text(&format!(
                "D:P{refuses}(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW){allows}"
            ))
            .unwrap();
            let name = wide(path.to_str().unwrap());
            // SAFETY: `name` ends in a zero and lives through the call.
            // The descriptor is one that Windows made, and is there for
            // as long as `descriptor` is. Only its list of access
            // rights is asked to be set.
            let set = unsafe {
                SetFileSecurityW(
                    name.as_ptr(),
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    descriptor.as_ptr(),
                )
            };
            assert_ne!(set, 0, "{}", io::Error::last_os_error());
            path
        };
        let nobody: [&str; 0] = [];
        // To put files in and change them, in the numbers that Windows
        // has for the rights; and to read and run.
        let (change, read) = ("0x1301bf", "0x1200a9");

        // Closed to all but the system and the administrators.
        let closed = folder_with("closed", "", "");
        say(format_args!(
            "closed to all but the system and the administrators: {:?}; icacls: {}",
            look(&closed),
            listed(&closed)
        ));
        assert_eq!(look(&closed), nobody);
        // Open to every user: to the group that all of them are in.
        let open = folder_with("open", "", &format!("(A;OICI;{change};;;BU)"));
        say(format_args!(
            "open to the users: {:?}; icacls: {}",
            look(&open),
            listed(&open)
        ));
        assert_eq!(
            look(&open),
            ["every user of this computer can put files into it"]
        );
        // Open to them only in what is made in it from here on.
        let later = folder_with("later", "", &format!("(A;OICIIO;{change};;;BU)"));
        say(format_args!(
            "open to the users only in what is made in it: {:?}; icacls: {}",
            look(&later),
            listed(&later)
        ));
        assert_eq!(
            look(&later),
            ["every user of this computer can write to what is made in it"]
        );
        // To read alone, which is no way in.
        let for_reading = folder_with("read", "", &format!("(A;OICI;{read};;;BU)"));
        assert_eq!(look(&for_reading), nobody);
        // An entry that refuses is not worked out against one that
        // allows: the users are named, although an entry before that
        // one refuses them just what this is about, to put a file or a
        // folder into it. (Those two rights alone, so that the folder
        // can still be listed and removed when the test is over.)
        let refused = folder_with(
            "refused",
            "(D;OICI;0x6;;;BU)",
            &format!("(A;OICI;{change};;;BU)"),
        );
        say(format_args!(
            "refused to the users and then allowed: {:?}; icacls: {}",
            look(&refused),
            listed(&refused)
        ));
        assert_eq!(
            look(&refused),
            ["every user of this computer can put files into it"]
        );
        // Somebody who is not everybody is named, by the form that
        // Windows writes a user or group in and by the name that this
        // computer has for it. Here: the account that services of
        // Windows itself run as.
        let named = folder_with("named", "", &format!("(A;OICI;{change};;;LS)"));
        let others = look(&named);
        say(format_args!("open to one account: {others:?}"));
        assert_eq!(others.len(), 1, "{others:?}");
        assert!(
            others[0].ends_with("(S-1-5-19) can put files into it"),
            "{others:?}"
        );
        // Four are named, and the rest are counted.
        let many = folder_with(
            "many",
            "",
            &["LS", "NS", "BG", "PU", "BO", "RD"]
                .map(|who| format!("(A;OICI;{change};;;{who})"))
                .concat(),
        );
        let others = look(&many);
        say(format_args!("open to six accounts and groups: {others:?}"));
        assert_eq!(others.len(), 5, "{others:?}");
        assert_eq!(others[4], "2 more users or groups can write there");

        // What `icacls` leaves when it is told to take off what a
        // folder has from the one above it: printed where the tests
        // print, and nothing is asked of it. The folder is given back
        // what it had, so that it can be removed with the others.
        if std::env::var("WARDEN_SERVICE_INSTALL_TESTS").as_deref()
            == Ok("this-machine-may-be-changed")
        {
            let apart = dir.path().join("apart");
            fs::create_dir(&apart).unwrap();
            let before = listed(&apart);
            let taken_off = Command::new("icacls")
                .arg(&apart)
                .arg("/inheritance:r")
                .output()
                .unwrap();
            say(format_args!(
                "a new folder, as icacls has it: {before}; after `icacls /inheritance:r` \
                 (which ended with {:?}): {}",
                taken_off.status.code(),
                listed(&apart)
            ));
            let given_back = Command::new("icacls")
                .arg(&apart)
                .arg("/reset")
                .output()
                .unwrap();
            say(format_args!(
                "and after `icacls /reset` (which ended with {:?}): {}",
                given_back.status.code(),
                listed(&apart)
            ));
        }
    }

    #[test]
    fn the_folders_that_have_a_name_are_found_and_listed() {
        let windows = Windows::new();
        let named = windows.named();
        say(format_args!("the folders that have a name here: {named:?}"));
        assert!(named.iter().any(|(which, _)| *which == Named::System));
        assert!(named.iter().any(|(which, _)| *which == Named::Users));
        let (_, system) = named
            .iter()
            .find(|(which, _)| *which == Named::System)
            .unwrap();
        let listed = windows.folders_in(system).unwrap();
        assert!(
            listed.folders.iter().any(|name| name == "System32"),
            "{:?}",
            &listed.folders[..listed.folders.len().min(10)]
        );
        // Who else can write into the folder of Windows itself: nobody
        // into the folder, on a Windows as it is installed.
        let open = windows.open(system).unwrap();
        let others = windows.others_who_can_write(&open).unwrap();
        say(format_args!(
            "who else can write into the folder of Windows: {others:?}; it belongs to {:?}",
            windows.owner_of(&open)
        ));
    }

    /// The two files that describe a package of the Store, by the names
    /// that the check of who signed a file looks for.
    const OF_A_PACKAGE: [&str; 2] = ["AppxBlockMap.xml", "AppxSignature.p7x"];

    /// How many folders the search for a file's package asks, the
    /// file's own included, as the search by names does.
    const FOLDERS_ASKED: usize = 32;

    /// What a try at the way to a file's package came to.
    #[derive(Debug, PartialEq, Eq)]
    enum Way {
        /// The nearest folder above the file that has both files of a
        /// package, by how many folders it is above the file's own.
        Package(usize),
        /// No folder on the way has both.
        NoPackage,
        /// The way stopped, with what was asked for and what Windows
        /// said.
        Stopped(String),
    }

    /// One try at the way to a file's package by where the open file
    /// is, as the layout of the scheduled scans has it. Nothing in the
    /// program goes this way yet, and this is not it either: it is the
    /// way written down once, to be tried.
    ///
    /// The open file is asked where it is. The folders on that way are
    /// opened from the top of the volume, each by its name from the one
    /// before it, as what it is, and with the right that is asked for
    /// on the way to a place and no more. The file's own name is then
    /// opened from its folder, to see that it is the open file. And the
    /// two files of a package are asked for from the file's own folder
    /// upwards, as a scan opens a file, until a folder has both.
    ///
    /// Every opening is told to `tell`, with the right that was asked
    /// for and with what Windows said in its own number.
    fn the_way_to_a_package(windows: &Windows, open: &File, tell: &mut dyn FnMut(String)) -> Way {
        let place = match windows.place_of(open) {
            Ok(place) => place,
            Err(error) => {
                return Way::Stopped(format!("the open file was not told where it is: {error}"));
            }
        };
        let (top, names) = match for_the_layer_below(&place) {
            Ok(names) => names,
            Err(error) => return Way::Stopped(format!("its place is no way to go: {error}")),
        };
        let Some((own, above)) = names.split_last() else {
            return Way::Stopped("its place is the top of a volume".to_owned());
        };
        tell(format!(
            "the place has {} names below the top of its volume",
            names.len()
        ));

        // Down, and each folder kept open.
        let as_a_folder = FILE_DIRECTORY_FILE
            | FILE_OPEN_REPARSE_POINT
            | FILE_SYNCHRONOUS_IO_NONALERT
            | FILE_OPEN_FOR_BACKUP_INTENT
            | FILE_COMPLETE_IF_OPLOCKED;
        let mut chain: Vec<File> = Vec::with_capacity(names.len());
        for (level, name) in std::iter::once(&top).chain(above).enumerate() {
            let from = chain
                .last()
                .map_or(ptr::null_mut(), |folder| folder.as_raw_handle());
            let said =
                in_the_layer_below(from, name, ON_THE_WAY, as_a_folder, OBJ_CASE_INSENSITIVE);
            let status = match &said {
                Ok((_, status)) | Err(status) => *status,
            };
            tell(format!(
                "down, folder {level}: asked for {ON_THE_WAY:#010x}, Windows said {status:#010x}"
            ));
            let folder = match said {
                Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => {
                    return Way::Stopped(format!("folder {level} is held by another program"));
                }
                Ok((folder, _)) => folder,
                Err(status) => {
                    return Way::Stopped(format!("folder {level} was not opened: {status:#010x}"));
                }
            };
            match what_it_is(folder.as_raw_handle()) {
                Ok((attributes, mark)) if is_a_link(attributes, mark) => {
                    return Way::Stopped(format!("folder {level} is a link"));
                }
                Ok(_) => {}
                Err(error) => {
                    return Way::Stopped(format!("folder {level} did not say what it is: {error}"));
                }
            }
            chain.push(folder);
        }
        let Some(its_folder) = chain.last() else {
            return Way::Stopped("no folder was opened".to_owned());
        };

        // The file's own name from its folder: the open file, or
        // another one that has its name by now.
        let to_be_told = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let said = in_the_layer_below(
            its_folder.as_raw_handle(),
            own,
            to_be_told,
            FILE_NON_DIRECTORY_FILE
                | FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | FILE_COMPLETE_IF_OPLOCKED,
            OBJ_CASE_INSENSITIVE,
        );
        let status = match &said {
            Ok((_, status)) | Err(status) => *status,
        };
        let the_same = match &said {
            Ok((by_its_name, _)) => {
                match (windows.number_of(by_its_name), windows.number_of(open)) {
                    (Ok(one), Ok(other)) => format!("{}", one == other),
                    (one, other) => format!("not told ({one:?}, {other:?})"),
                }
            }
            Err(_) => "not opened".to_owned(),
        };
        tell(format!(
            "the file's own name from its folder: asked for {to_be_told:#010x}, Windows said \
             {status:#010x}; the same file as the open one: {the_same}"
        ));

        // Up, from the file's own folder: the nearest folder that has
        // both files is the package, and nothing above it is asked.
        let as_a_file = FILE_NON_DIRECTORY_FILE
            | FILE_SYNCHRONOUS_IO_NONALERT
            | FILE_SEQUENTIAL_ONLY
            | FILE_COMPLETE_IF_OPLOCKED;
        for (up, folder) in chain.iter().rev().enumerate().take(FOLDERS_ASKED) {
            let mut both = true;
            for name in OF_A_PACKAGE {
                let wide: Vec<u16> = name.encode_utf16().collect();
                let said = in_the_layer_below(
                    folder.as_raw_handle(),
                    &wide,
                    TO_READ,
                    as_a_file,
                    OBJ_DONT_REPARSE,
                );
                let status = match &said {
                    Ok((_, status)) | Err(status) => *status,
                };
                tell(format!(
                    "up, {up} above the file's folder, {name}: asked for {TO_READ:#010x}, \
                     Windows said {status:#010x}"
                ));
                match said {
                    Ok((_, STATUS_OPLOCK_BREAK_IN_PROGRESS)) => {
                        return Way::Stopped(format!(
                            "{name}, {up} above the file's folder, is held by another program"
                        ));
                    }
                    Ok(_) => {}
                    // No such name; or a folder of that name, which is
                    // not the file and is not gone into. The search by
                    // names asks for a file as well, and goes on.
                    Err(
                        STATUS_OBJECT_NAME_NOT_FOUND
                        | STATUS_OBJECT_PATH_NOT_FOUND
                        | STATUS_FILE_IS_A_DIRECTORY,
                    ) => {
                        both = false;
                    }
                    Err(status) => {
                        return Way::Stopped(format!(
                            "{name}, {up} above the file's folder, was not opened: {status:#010x}"
                        ));
                    }
                }
            }
            if both {
                return Way::Package(up);
            }
        }
        Way::NoPackage
    }

    /// The folders of the packages of the Store that this Windows
    /// has, as Windows' own command tells them, and what the command
    /// said if it told none. Asked only on a machine for tests: on a
    /// person's computer the list says what is installed there.
    fn folders_of_packages() -> (Vec<PathBuf>, String) {
        let asked = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$all = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue; \
                 if (-not $all) { $all = Get-AppxPackage -ErrorAction SilentlyContinue }; \
                 $all | ForEach-Object { $_.InstallLocation }",
            ])
            .output();
        match asked {
            Ok(said) => {
                let folders = String::from_utf8_lossy(&said.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(PathBuf::from)
                    .collect();
                (
                    folders,
                    format!(
                        "exit code {:?}; {}",
                        said.status.code(),
                        String::from_utf8_lossy(&said.stderr).trim()
                    ),
                )
            }
            Err(error) => (Vec::new(), format!("the command did not run: {error}")),
        }
    }

    /// A file in `folder` or below it that is not in `folder` itself,
    /// with how many folders its own is below `folder`: the first that
    /// a look three folders down comes to.
    fn a_file_below(folder: &Path, deeper: usize) -> Option<(PathBuf, usize)> {
        let entries: Vec<_> = fs::read_dir(folder).ok()?.flatten().collect();
        if deeper > 0
            && let Some(file) = entries
                .iter()
                .find(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        {
            return Some((file.path(), deeper));
        }
        if deeper == 3 {
            return None;
        }
        entries
            .iter()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .find_map(|entry| a_file_below(&entry.path(), deeper + 1))
    }

    /// A trial for the layout of the scheduled scans, and no test of
    /// anything that is built: whether a file's package is found by
    /// where the open file is, with no path that anybody wrote. The
    /// layout says what is not known about that, and this is run to
    /// know it for whoever runs the tests. The half with the rights of
    /// the installed service is the service's own test,
    /// `tests/way_to_a_package.rs`.
    ///
    /// The way is first held against folders of the test's own, on
    /// every Windows, and those are asserted: they are the controls
    /// that the review of the layout asked for. A file in no package,
    /// and a file in a folder that is named like a package's and has
    /// neither of the two files, end in "no package" and not in an
    /// error. A folder that has both files is found from two folders
    /// below it, the nearer of two such folders is the one, and a
    /// folder with one of the two files is no package, also when a
    /// folder there carries the other name.
    ///
    /// Then the packages that this Windows has, on a machine for tests
    /// only. That half prints and asserts nothing: what Windows answers
    /// is what the trial is there to learn. That there is no package at
    /// all is an answer of its own, and is said as one.
    #[test]
    fn a_trial_of_the_way_to_a_files_package_by_where_the_open_file_is() {
        let windows = Windows::new();
        let dir = folder();
        let root = dir.path();
        let quiet = &mut |_: String| {};

        // A file in no package.
        fs::create_dir_all(root.join("plain").join("deeper")).unwrap();
        let plain = root.join("plain").join("deeper").join("file.bin");
        fs::write(&plain, b"in no package").unwrap();
        assert_eq!(
            the_way_to_a_package(&windows, &File::open(&plain).unwrap(), quiet),
            Way::NoPackage
        );

        // A folder that carries one of the two names, next to a file
        // that carries the other: a folder is not the file, and the
        // search goes on past it.
        let with_a_folder = root.join("plain").join("deeper");
        fs::create_dir(with_a_folder.join(OF_A_PACKAGE[0])).unwrap();
        fs::write(with_a_folder.join(OF_A_PACKAGE[1]), b"no signature").unwrap();
        assert_eq!(
            the_way_to_a_package(&windows, &File::open(&plain).unwrap(), quiet),
            Way::NoPackage
        );

        // A folder that is named like a package's, with neither of the
        // two files: the name says nothing.
        let named_like_one = root.join("Contoso.Trial_1.0.0.0_x64__0000000000000");
        fs::create_dir_all(named_like_one.join("bin")).unwrap();
        let in_it = named_like_one.join("bin").join("app.bin");
        fs::write(&in_it, b"in a folder that is named like a package's").unwrap();
        assert_eq!(
            the_way_to_a_package(&windows, &File::open(&in_it).unwrap(), quiet),
            Way::NoPackage
        );

        // One of the two files is no package.
        fs::write(
            named_like_one.join(OF_A_PACKAGE[0]),
            b"a list and no signature",
        )
        .unwrap();
        assert_eq!(
            the_way_to_a_package(&windows, &File::open(&in_it).unwrap(), quiet),
            Way::NoPackage
        );

        // Both: found from the folder itself and from two folders
        // below it. What the two files say is nothing that Windows
        // would accept, and this way does not read them.
        fs::write(named_like_one.join(OF_A_PACKAGE[1]), b"no signature").unwrap();
        assert_eq!(
            the_way_to_a_package(&windows, &File::open(&in_it).unwrap(), quiet),
            Way::Package(1)
        );
        let beside_them = named_like_one.join("beside.bin");
        fs::write(&beside_them, b"beside the two files").unwrap();
        assert_eq!(
            the_way_to_a_package(&windows, &File::open(&beside_them).unwrap(), quiet),
            Way::Package(0)
        );
        fs::create_dir_all(named_like_one.join("bin").join("deeper")).unwrap();
        let two_below = named_like_one.join("bin").join("deeper").join("app.bin");
        fs::write(&two_below, b"two folders below the two files").unwrap();
        assert_eq!(
            the_way_to_a_package(&windows, &File::open(&two_below).unwrap(), quiet),
            Way::Package(2)
        );

        // The nearer of two folders that have both.
        for name in OF_A_PACKAGE {
            fs::write(named_like_one.join("bin").join(name), b"nearer").unwrap();
        }
        assert_eq!(
            the_way_to_a_package(&windows, &File::open(&two_below).unwrap(), quiet),
            Way::Package(1)
        );

        if !on_a_machine_for_tests() {
            return;
        }
        // What is told of the folders of the test's own, once, for the
        // documents: the rights that are asked for and what Windows
        // says where nothing stands in the way.
        let mut told = Vec::new();
        let way = the_way_to_a_package(&windows, &File::open(&two_below).unwrap(), &mut |line| {
            told.push(line);
        });
        println!("TRIAL way to a package, a folder of the test's own with both files: {way:?}");
        for line in &told {
            println!("TRIAL    {line}");
        }

        let (named, said) = folders_of_packages();
        let with_both: Vec<&PathBuf> = named
            .iter()
            .filter(|folder| OF_A_PACKAGE.iter().all(|name| folder.join(name).is_file()))
            .collect();
        println!(
            "TRIAL way to a package, as whoever runs the tests: Windows names {} folders of \
             packages ({said}); {} of them have both files as the test sees them by their paths",
            named.len(),
            with_both.len()
        );
        if with_both.is_empty() {
            println!(
                "TRIAL RESULT, as whoever runs the tests: NO PACKAGE OF THE STORE with both \
                 files on this Windows. Nothing was tried about a real package, which says \
                 nothing for the way and nothing against it"
            );
            return;
        }
        // The folder in which Windows keeps the apps of the Store is
        // the one that is closed in a way of its own, so its packages
        // come first. That it has none is an answer as well.
        let (apps, others): (Vec<&PathBuf>, Vec<&PathBuf>) =
            with_both.iter().copied().partition(|folder| {
                folder
                    .components()
                    .any(|part| part.as_os_str().eq_ignore_ascii_case("WindowsApps"))
            });
        println!(
            "TRIAL    {} of them are in the folder of the Store's apps, {} elsewhere",
            apps.len(),
            others.len()
        );
        if apps.is_empty() {
            println!(
                "TRIAL RESULT, as whoever runs the tests: NO PACKAGE IN THE FOLDER OF THE \
                 STORE'S APPS on this Windows. What follows was tried on packages elsewhere, \
                 and says nothing about that folder"
            );
        }
        let chosen: Vec<&PathBuf> = apps
            .iter()
            .take(3)
            .chain(others.iter().take(1))
            .copied()
            .collect();
        let (mut tried, mut found, mut where_expected) = (0, 0, 0);
        for (number, package) in chosen.iter().enumerate() {
            println!("TRIAL package {}: {}", number + 1, package.display());
            let beside = fs::read_dir(package).ok().and_then(|entries| {
                entries
                    .flatten()
                    .find(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                    .map(|entry| (entry.path(), 0))
            });
            for (file, expected) in beside.into_iter().chain(a_file_below(package, 0)) {
                let shown = file
                    .strip_prefix(package)
                    .unwrap_or(&file)
                    .display()
                    .to_string();
                let open = match File::open(&file) {
                    Ok(open) => open,
                    Err(error) => {
                        println!("TRIAL    {shown}: not opened by its path: {error}");
                        continue;
                    }
                };
                tried += 1;
                let mut told = Vec::new();
                let way = the_way_to_a_package(&windows, &open, &mut |line| told.push(line));
                println!(
                    "TRIAL    {shown}: {way:?}; by its path the two files are {expected} above \
                     its folder"
                );
                for line in &told {
                    println!("TRIAL       {line}");
                }
                if matches!(way, Way::Package(_)) {
                    found += 1;
                }
                if way == Way::Package(expected) {
                    where_expected += 1;
                }
            }
        }
        println!(
            "TRIAL RESULT, as whoever runs the tests: of {tried} files in {} packages, {} of \
             them in the folder of the Store's apps, the way came to a package for {found}, \
             and for {where_expected} to the folder that the path says",
            chosen.len(),
            apps.len().min(3)
        );
    }
}
