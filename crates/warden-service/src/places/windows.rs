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

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::ptr;

use windows_sys::Wdk::Storage::FileSystem::{
    FileFsDeviceInformation, NtQueryVolumeInformationFile,
};
use windows_sys::Wdk::System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE,
    HANDLE, RtlNtStatusToDosError,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, INHERIT_ONLY_ACE,
    LookupAccountSidW, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    WinAuthenticatedUserSid, WinBuiltinAdministratorsSid, WinBuiltinUsersSid,
    WinCreatorOwnerRightsSid, WinCreatorOwnerSid, WinInteractiveSid, WinLocalSystemSid,
    WinWorldSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, BusType1394, BusTypeMmc, BusTypeSd, BusTypeUsb, FILE_ADD_FILE,
    FILE_ADD_SUBDIRECTORY, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_REMOTE_PROTOCOL_INFO, FileIdInfo,
    FileRemoteProtocolInfo, GetDriveTypeW, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetVolumeInformationByHandleW,
    GetVolumePathNamesForVolumeNameW, READ_CONTROL, VOLUME_NAME_GUID, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::{
    FILE_DEVICE_NETWORK_FILE_SYSTEM, FILE_OBJECTID_BUFFER, FSCTL_CREATE_OR_GET_OBJECT_ID,
    FSCTL_GET_OBJECT_ID, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
    STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_UserProfiles, FOLDERID_Windows};

use super::{Listed, Named, NotOpened, Place, Places, System};
use crate::win::{Local, is_well_known, known_folder, sid_text, wide};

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

/// The path that leads to `place`, by the name of its volume.
fn path_of(place: &Place) -> io::Result<PathBuf> {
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
    Ok(PathBuf::from(path))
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

/// Opens what is at `path` as what it is: a link at the end is not
/// followed, and a folder can be opened at all only when that is asked
/// for. With the right to read who may do what with it, which the look
/// at its access rights takes.
fn as_it_is(path: &std::path::Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

impl Windows {
    /// One look at what is at `place`: see [`System::open`].
    fn open_once(&self, place: &Place) -> Result<File, NotOpened> {
        let path = path_of(place).map_err(NotOpened::Failed)?;
        let open = as_it_is(&path).map_err(|error| {
            // A drive that was taken out is another thing than a
            // folder that is gone: the folder may be on it still.
            if !is_there(&place.volume) {
                return NotOpened::NoVolume;
            }
            if error.kind() != io::ErrorKind::NotFound {
                return NotOpened::Failed(error);
            }
            // "Nothing is there" is an answer only from a volume that
            // answers: one whose top opens. For the top itself, and
            // for a volume that Windows knows of and cannot read,
            // there is none.
            if place.names.is_empty() {
                return NotOpened::NoVolume;
            }
            match as_it_is(std::path::Path::new(&place.volume)) {
                Ok(_) => NotOpened::NotThere,
                Err(top) if top.kind() == io::ErrorKind::NotFound => NotOpened::NoVolume,
                Err(top) => NotOpened::Failed(top),
            }
        })?;
        // A link is what Windows marks as standing for another place: a
        // junction, a symbolic link. A folder can carry a mark of
        // another kind, as one that a cloud service fills in does, and
        // is a folder all the same: the listing of a scan goes into it,
        // so it can be left out.
        let kind = open.metadata().map_err(NotOpened::Failed)?.file_type();
        if kind.is_symlink() {
            return Err(NotOpened::NoFolder("a link"));
        }
        if !kind.is_dir() {
            return Err(NotOpened::NoFolder("a file"));
        }
        Ok(open)
    }
}

impl System for Windows {
    fn open(&self, place: &Place) -> Result<File, NotOpened> {
        super::twice(|| self.open_once(place))
    }

    fn is_the_volume_of(&self, place: &Place, number: &str) -> io::Result<bool> {
        // The top of the volume that is there now has a number like
        // every folder, and that number begins with the volume's own.
        let top = as_it_is(std::path::Path::new(&place.volume))?;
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
            return Err(io::Error::last_os_error());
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
        let mut listed = Listed::default();
        for entry in fs::read_dir(path_of(place)?)? {
            let entry = entry?;
            // What the entry is, as the listing has it: a link to a
            // folder is a link.
            let kind = entry.file_type()?;
            if !kind.is_dir() || kind.is_symlink() {
                continue;
            }
            match entry.file_name().into_string() {
                Ok(name) => listed.folders.push(name),
                Err(_) => listed.without_a_place += 1,
            }
        }
        listed.folders.sort();
        Ok(listed)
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

    use std::path::Path;
    use std::process::Command;

    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_TRACKING_INFORMATION, FileTrackingInformation, NtSetInformationFile,
    };
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, GENERIC_READ};
    use windows_sys::Win32::Security::{PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW};
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_OBJECT_ID;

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

    #[test]
    fn a_name_of_windows_is_read_as_a_volume_and_names() {
        let units = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        let volume = r"\\?\Volume{0f4b2e1c-0000-0000-0000-100000000000}\";
        let place = as_a_place(&units(&format!(r"{volume}Users\a\Games"))).unwrap();
        assert_eq!(place.volume, volume);
        assert_eq!(place.names, ["Users", "a", "Games"]);
        // The top of a volume has no names.
        assert_eq!(as_a_place(&units(volume)).unwrap().names, [""; 0]);
        // And the way back.
        assert_eq!(
            path_of(&place).unwrap(),
            PathBuf::from(format!(r"{volume}Users\a\Games"))
        );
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
        ] {
            assert!(path_of(&bad).is_err(), "{bad:?}");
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
}
