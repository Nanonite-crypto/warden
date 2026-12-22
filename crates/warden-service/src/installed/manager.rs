//! Windows' service manager, as the installer and the command line ask
//! it: whether the service is registered and how it is, to register it
//! and to take it off, to start it and to stop it.
//!
//! The service's own side of the manager, what it does when the manager
//! has started it, is in `control`.

#![allow(unsafe_code)]

use std::io;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_SPECIFIC_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfig2W, QueryServiceConfigW, QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONTROL_STOP,
    SERVICE_DESCRIPTIONW, SERVICE_DISABLED, SERVICE_ERROR_NORMAL, SERVICE_NO_CHANGE,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};

use super::{DESCRIPTION, DISPLAY_NAME, PRIVILEGES, SERVICE_NAME};
use crate::win::{text_at, wide};

/// How often the manager is asked while a start or a stop is waited
/// for.
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// Room for what the manager says about how a service is registered.
/// Windows documents that it never needs more.
const RECORD_BYTES: usize = 8 * 1024;

/// A handle of the service manager's, closed when this is dropped.
struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from the service manager, is open,
        // and is closed once: here.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn code(error: &io::Error) -> Option<u32> {
    error.raw_os_error().map(i32::cast_unsigned)
}

/// The service manager of this computer, opened for `access`.
fn manager(access: u32) -> io::Result<Handle> {
    // SAFETY: no computer and no database are named, which means this
    // computer's own.
    let handle = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(Handle(handle))
}

/// The service's registration, opened for `access`. None if the service
/// is not registered.
fn service(manager: &Handle, access: u32) -> io::Result<Option<Handle>> {
    let name = wide(SERVICE_NAME);
    // SAFETY: the manager's handle is open, and `name` ends in a zero
    // and lives through the call.
    let handle = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
    if !handle.is_null() {
        return Ok(Some(Handle(handle)));
    }
    let error = io::Error::last_os_error();
    if code(&error) == Some(ERROR_SERVICE_DOES_NOT_EXIST) {
        Ok(None)
    } else {
        Err(error)
    }
}

/// The registration, opened for `access`, or an error that says that
/// there is none.
fn the_service(access: u32) -> io::Result<Handle> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    service(&manager, access)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "Warden's service is not installed on this computer",
        )
    })
}

/// How a service is, as its manager says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// It does not run.
    Stopped,
    /// It was started and has not said yet that it runs.
    Starting,
    /// It runs.
    Running,
    /// It was asked to stop and has not said yet that it has.
    Stopping,
    /// The manager knows the service and does not tell this caller how
    /// it is, or says something that a service of this kind is never
    /// in.
    Unknown,
}

/// The service as it is registered with Windows, and how it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Registered {
    /// How it is.
    pub state: State,
    /// With which number of its own it stopped: see
    /// [`exit`](super::exit). None if it did not stop with one.
    pub stopped_with: Option<u32>,
    /// The error of Windows' that it stopped with, zero for none. That
    /// is what the manager has when the program ended without a word.
    pub windows_error: u32,
    /// The number of its process, zero if it does not run.
    pub process: u32,
}

impl Registered {
    const UNKNOWN: Self = Self {
        state: State::Unknown,
        stopped_with: None,
        windows_error: 0,
        process: 0,
    };
}

fn status(service: &Handle) -> io::Result<Registered> {
    let mut status = SERVICE_STATUS_PROCESS {
        dwServiceType: 0,
        dwCurrentState: 0,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
        dwProcessId: 0,
        dwServiceFlags: 0,
    };
    let mut needed = 0_u32;
    // SAFETY: the handle is open. `status` is writable for the size that
    // is given with it, and is the structure that this question is
    // answered with. `needed` is a place for one number.
    let asked = unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast::<u8>(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &raw mut needed,
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    let own_number = status.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR;
    Ok(Registered {
        state: match status.dwCurrentState {
            SERVICE_STOPPED => State::Stopped,
            SERVICE_START_PENDING => State::Starting,
            SERVICE_RUNNING => State::Running,
            SERVICE_STOP_PENDING => State::Stopping,
            _ => State::Unknown,
        },
        stopped_with: own_number.then_some(status.dwServiceSpecificExitCode),
        windows_error: if own_number {
            0
        } else {
            status.dwWin32ExitCode
        },
        process: status.dwProcessId,
    })
}

/// Whether Warden's service is registered with Windows on this
/// computer, and how it is. Every user may ask.
///
/// # Errors
///
/// If the service manager cannot be asked.
pub fn registered() -> io::Result<Option<Registered>> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    match service(&manager, SERVICE_QUERY_STATUS) {
        Ok(Some(service)) => status(&service).map(Some),
        Ok(None) => Ok(None),
        // It is there, and this caller is not told more.
        Err(error) if code(&error) == Some(ERROR_ACCESS_DENIED) => Ok(Some(Registered::UNKNOWN)),
        Err(error) => Err(error),
    }
}

/// What the service manager has on record about the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The command that Windows starts it with.
    pub command: String,
    /// The account that it runs as. `LocalSystem` is the system.
    pub account: String,
    /// Whether Windows starts it by itself when the computer starts.
    pub starts_with_windows: bool,
    /// The privileges that it is to keep. An empty list means that
    /// nothing was said, and it keeps all that its account has.
    pub privileges: Vec<String>,
}

/// What the service manager has on record about Warden's service, or
/// None if it is not registered.
///
/// # Errors
///
/// If the service manager cannot be asked.
pub fn record() -> io::Result<Option<Record>> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    let Some(service) = service(&manager, SERVICE_QUERY_CONFIG)? else {
        return Ok(None);
    };

    // In 64-bit pieces: the answer begins with a structure that has
    // pointers in it, which point further into the same memory.
    let mut answer = vec![0_u64; RECORD_BYTES / 8];
    let mut needed = 0_u32;
    // SAFETY: the handle is open. `answer` is writable for the size that
    // is given with it and aligned for the structure, and `needed` is a
    // place for one number.
    let asked = unsafe {
        QueryServiceConfigW(
            service.0,
            answer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
            RECORD_BYTES as u32,
            &raw mut needed,
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    let config = answer.as_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: the call succeeded, so `answer` begins with the structure,
    // and its two texts are pointers into `answer` to 16-bit units that
    // end in a zero. `answer` lives to the end of this function.
    let (command, account, start) = unsafe {
        (
            text_at((*config).lpBinaryPathName),
            text_at((*config).lpServiceStartName),
            (*config).dwStartType,
        )
    };

    let mut answer = vec![0_u64; RECORD_BYTES / 8];
    // SAFETY: as above, for the question about the privileges.
    let asked = unsafe {
        QueryServiceConfig2W(
            service.0,
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
            answer.as_mut_ptr().cast::<u8>(),
            RECORD_BYTES as u32,
            &raw mut needed,
        )
    };
    if asked == 0 {
        return Err(io::Error::last_os_error());
    }
    let info = answer.as_ptr().cast::<SERVICE_REQUIRED_PRIVILEGES_INFOW>();
    // SAFETY: the call succeeded, so `answer` begins with the structure,
    // which is one pointer: null, or into `answer` to a list of texts,
    // each ending in a zero, with one more zero after the last.
    let mut next = unsafe { (*info).pmszRequiredPrivileges }.cast_const();
    let mut privileges = Vec::new();
    while !next.is_null() {
        // SAFETY: `next` is at the beginning of a text of that list, or
        // at the zero that ends the list, which reads as an empty text.
        let name = unsafe { text_at(next) };
        if name.is_empty() {
            break;
        }
        // SAFETY: the text and its zero lie in the list, so the unit
        // after them does too: the next text, or the zero at the end.
        next = unsafe { next.add(name.encode_utf16().count() + 1) };
        privileges.push(name);
    }

    Ok(Some(Record {
        command,
        account,
        starts_with_windows: start == SERVICE_AUTO_START,
        privileges,
    }))
}

/// Registers the service: Windows starts `command` as the system when
/// the computer starts, and takes every privilege off it but those in
/// [`PRIVILEGES`]. It is not started by this.
///
/// In three steps, so that no step that is cut off leaves a service
/// which Windows would start with everything that the system has: it
/// is registered switched off, then told what it keeps, and only then
/// set to start with the computer.
pub(super) fn create(command: &str) -> io::Result<()> {
    let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let name = wide(SERVICE_NAME);
    let shown = wide(DISPLAY_NAME);
    let command = wide(command);
    // SAFETY: the manager's handle is open. The three texts end in a
    // zero and live through the call. The pointers that are null ask
    // for nothing: no group, no tag, nothing that it depends on, and no
    // account with a password, which makes the account the system.
    let handle = unsafe {
        CreateServiceW(
            manager.0,
            name.as_ptr(),
            shown.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DISABLED,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let service = Handle(handle);

    let described = describe(&service).and_then(|()| switch_on(&service));
    if described.is_err() {
        // A service without the list of what it keeps would run with
        // everything that the system has. Better none.
        // SAFETY: the handle is open and was opened for everything.
        unsafe {
            DeleteService(service.0);
        }
    }
    described
}

/// Sets a service that was registered switched off to start with the
/// computer. Everything else about it is left as it is.
fn switch_on(service: &Handle) -> io::Result<()> {
    // SAFETY: the handle is open and was opened for everything. Only
    // the kind of start is named; "no change" and null leave the rest.
    let changed = unsafe {
        ChangeServiceConfigW(
            service.0,
            SERVICE_NO_CHANGE,
            SERVICE_AUTO_START,
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    };
    if changed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Writes into the registration what the service keeps of the system's
/// privileges, and what Windows shows about it.
fn describe(service: &Handle) -> io::Result<()> {
    // Each name ends in a zero, and the list in one more.
    let mut kept: Vec<u16> = PRIVILEGES
        .iter()
        .flat_map(|name| name.encode_utf16().chain(std::iter::once(0)))
        .chain(std::iter::once(0))
        .collect();
    let privileges = SERVICE_REQUIRED_PRIVILEGES_INFOW {
        pmszRequiredPrivileges: kept.as_mut_ptr(),
    };
    // SAFETY: the handle is open. `privileges` is the structure that
    // goes with this kind of change, and points to a list that lives
    // through the call; the function copies what it is given.
    let changed = unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
            (&raw const privileges).cast(),
        )
    };
    if changed == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut text = wide(DESCRIPTION);
    let description = SERVICE_DESCRIPTIONW {
        lpDescription: text.as_mut_ptr(),
    };
    // SAFETY: as above, for the description.
    let changed = unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&raw const description).cast(),
        )
    };
    if changed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Takes the service off the manager's list. It has to be stopped
/// first. False if it was not registered.
pub(super) fn delete() -> io::Result<bool> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    let Some(service) = service(&manager, DELETE)? else {
        return Ok(false);
    };
    // SAFETY: the handle is open, and was opened for this.
    if unsafe { DeleteService(service.0) } == 0 {
        let error = io::Error::last_os_error();
        // Somebody was quicker: it goes when its last handle is closed.
        if code(&error) != Some(ERROR_SERVICE_MARKED_FOR_DELETE) {
            return Err(error);
        }
    }
    Ok(true)
}

/// Asks the manager until the service is in one of `wanted`, or until
/// `patience` is over. What comes back is how it was at the last look.
fn wait_for(service: &Handle, wanted: &[State], patience: Duration) -> io::Result<Registered> {
    let started = Instant::now();
    loop {
        let now = status(service)?;
        if wanted.contains(&now.state) || started.elapsed() >= patience {
            return Ok(now);
        }
        thread::sleep(LOOK_EVERY);
    }
}

/// Has Windows start the service, and waits up to `patience` for it to
/// say that it runs. What comes back is how it was at the last look: a
/// service that could not start is stopped, with the number that says
/// why. That takes an administrator's rights.
///
/// # Errors
///
/// If the service is not installed, or the manager refuses.
pub fn start(patience: Duration) -> io::Result<Registered> {
    let service = the_service(SERVICE_START | SERVICE_QUERY_STATUS)?;
    // SAFETY: the handle is open, and was opened for this. No arguments
    // are handed to the service.
    if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
        let error = io::Error::last_os_error();
        if code(&error) != Some(ERROR_SERVICE_ALREADY_RUNNING) {
            return Err(error);
        }
    }
    wait_for(&service, &[State::Running, State::Stopped], patience)
}

/// Has Windows ask the service to stop, and waits up to `patience` for
/// it to say that it has. What comes back is how it was at the last
/// look. That takes an administrator's rights.
///
/// # Errors
///
/// If the service is not installed, or the manager refuses.
pub fn stop(patience: Duration) -> io::Result<Registered> {
    let service = the_service(SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    let mut last = SERVICE_STATUS {
        dwServiceType: 0,
        dwCurrentState: 0,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let started = Instant::now();
    loop {
        // SAFETY: the handle is open, and was opened for this. `last` is
        // a place for the structure that the function fills in.
        if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &raw mut last) } != 0 {
            break;
        }
        let error = io::Error::last_os_error();
        match code(&error) {
            Some(ERROR_SERVICE_NOT_ACTIVE) => break,
            // It is still starting, or stopping already, and takes no
            // word at the moment.
            Some(ERROR_SERVICE_CANNOT_ACCEPT_CTRL) if started.elapsed() < patience => {
                thread::sleep(LOOK_EVERY);
            }
            _ => return Err(error),
        }
    }
    wait_for(&service, &[State::Stopped], patience)
}
