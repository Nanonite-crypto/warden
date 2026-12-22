//! The service's own side of Windows' service manager.
//!
//! A service is a program that the manager starts, and that owes the
//! manager three things: to connect to it at once, to say how far it
//! is, and to stop when it is asked to. [`dispatch`] is all three
//! around the service's own code:
//!
//! 1. It connects to the manager, which then calls [`service_main`] on
//!    a thread of its own.
//! 2. That says "starting", runs the service's code, and says "stopped"
//!    when the code has come back, with the number that the code came
//!    back with.
//! 3. The code says "running" by calling [`Running::started`], and
//!    hands over what is to be done when the manager asks the service
//!    to stop. The manager asks through [`handler`], on another thread.
//!
//! With each "starting" and "stopping" the service says how long that
//! may take. The manager takes a service that is not through by then
//! for one that hangs, and tells whoever asked. When the computer
//! shuts down, Windows waits a few seconds for a service and no longer.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};

use super::{SERVICE_NAME, exit};
use crate::win::wide;

/// How long the service may take to start, as it tells the manager:
/// the rules of a bundle have to be compiled.
const STARTING: Duration = Duration::from_secs(60);

/// How long it may take to stop: the scans that run are waited for,
/// for ten seconds, and then it ends without them.
const STOPPING: Duration = Duration::from_secs(20);

/// The service's code: what runs between "starting" and "stopped". It
/// comes back with `Ok`, or with the number that says why not.
type Main = Box<dyn FnOnce(&Running) -> Result<(), u32> + Send>;

/// What the service's code wants done when the manager asks the service
/// to stop.
type OnStop = Box<dyn Fn(Why) + Send + Sync>;

/// The service's code, from [`dispatch`] to [`service_main`]. Windows
/// calls that function with nothing of the program's own, so this is
/// where it finds what to run.
static MAIN: Mutex<Option<Main>> = Mutex::new(None);

/// The manager's handle for what the service says about itself.
struct Status(SERVICE_STATUS_HANDLE);

// SAFETY: the handle is a number that the manager gave out for this
// service. It is not memory of this program's, and the one function
// that takes it may be called from any thread.
unsafe impl Send for Status {}
// SAFETY: as above.
unsafe impl Sync for Status {}

/// What the thread that runs the service and the thread that the
/// manager asks on have in common.
#[derive(Default)]
struct Shared {
    status: OnceLock<Status>,
    /// What was reported so far. The lock also keeps two reports from
    /// crossing.
    reported: Mutex<Reported>,
    /// What is to be done when the manager asks the service to stop.
    on_stop: Mutex<Option<OnStop>>,
    /// Whether it has asked.
    stopping: AtomicBool,
}

#[derive(Default)]
struct Reported {
    /// The number that goes up with every "starting" and "stopping",
    /// by which the manager sees that the service is still at it.
    step: u32,
    /// Whether "stopped" was said. Nothing is said after that: the
    /// service's own code can end by itself while the manager asks it
    /// to stop, and "stopping" after "stopped" would be a service that
    /// came back.
    stopped: bool,
}

/// Why the manager asks the service to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Why {
    /// Somebody asked for it.
    Asked,
    /// The computer shuts down, and there is little time.
    ShuttingDown,
}

impl Shared {
    /// Tells the manager how the service is.
    fn report(&self, state: u32, number: u32, may_take: Duration) {
        let Some(status) = self.status.get() else {
            return;
        };
        let mut reported = self.reported.lock().unwrap_or_else(PoisonError::into_inner);
        if reported.stopped {
            return;
        }
        reported.stopped = state == SERVICE_STOPPED;
        let on_the_way = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
        reported.step = if on_the_way { reported.step + 1 } else { 0 };
        let report = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            // It takes a word only while it runs.
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: if number == 0 {
                NO_ERROR
            } else {
                ERROR_SERVICE_SPECIFIC_ERROR
            },
            dwServiceSpecificExitCode: number,
            dwCheckPoint: reported.step,
            dwWaitHint: u32::try_from(may_take.as_millis()).unwrap_or(u32::MAX),
        };
        // SAFETY: the handle is the one that the manager gave out for
        // this service, and `report` lives through the call. If the
        // manager does not take the report there is nobody to tell.
        unsafe {
            SetServiceStatus(status.0, &raw const report);
        }
    }

    /// The manager has asked the service to stop.
    fn stop(&self, why: Why) {
        if self.stopping.swap(true, Ordering::SeqCst) {
            return;
        }
        self.report(SERVICE_STOP_PENDING, 0, STOPPING);
        let on_stop = self.on_stop.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(stop) = on_stop.as_ref() {
            stop(why);
        }
    }
}

/// What the service's code has of the manager while it runs.
pub(super) struct Running {
    shared: &'static Shared,
}

impl Running {
    /// Tells the manager that the service runs, and takes callers. From
    /// now on the manager may ask it to stop, and `stop` is what is done
    /// then: it has to come back at once, and the service's code is to
    /// come back soon after.
    pub(super) fn started(&self, stop: impl Fn(Why) + Send + Sync + 'static) {
        *self
            .shared
            .on_stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(stop));
        self.shared.report(SERVICE_RUNNING, 0, Duration::ZERO);
    }
}

/// Connects to the service manager and runs `main` as the service. It
/// comes back when the service has stopped.
///
/// # Errors
///
/// If the manager did not start this program: then there is nothing to
/// connect to.
pub(super) fn dispatch(
    main: impl FnOnce(&Running) -> Result<(), u32> + Send + 'static,
) -> io::Result<()> {
    *MAIN.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(main));
    let mut name = wide(SERVICE_NAME);
    let services = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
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
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What the manager calls to run the service, on a thread that it made
/// for that.
extern "system" fn service_main(_count: u32, _arguments: *mut *mut u16) {
    // Never freed: the manager may ask for as long as the program
    // lives, and the program has one service.
    let shared: &'static Shared = Box::leak(Box::default());
    let name = wide(SERVICE_NAME);
    // SAFETY: `name` ends in a zero and lives through the call. The
    // function that is registered is one of the kind the manager calls,
    // and what it is handed is a pointer to `shared`, which is never
    // freed.
    let status = unsafe {
        RegisterServiceCtrlHandlerExW(
            name.as_ptr(),
            Some(handler),
            ptr::from_ref(shared).cast::<c_void>(),
        )
    };
    if status.is_null() {
        // Without it nothing can be said to the manager, not even this.
        return;
    }
    let _ = shared.status.set(Status(status));
    shared.report(SERVICE_START_PENDING, 0, STARTING);

    let main = MAIN.lock().unwrap_or_else(PoisonError::into_inner).take();
    let outcome = match main {
        // A fault in the service's code must not take the thread out
        // from under Windows: the manager is told, and the program
        // ends.
        Some(main) => panic::catch_unwind(AssertUnwindSafe(|| main(&Running { shared })))
            .unwrap_or(Err(exit::FAULT)),
        None => Err(exit::FAULT),
    };
    shared.report(SERVICE_STOPPED, outcome.err().unwrap_or(0), Duration::ZERO);
}

/// What the manager calls when it has a word for the service.
extern "system" fn handler(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    context: *mut c_void,
) -> u32 {
    // SAFETY: `context` is the pointer that this function was
    // registered with: to a `Shared` that is never freed and that is
    // only ever looked at through shared references.
    let shared = unsafe { &*context.cast::<Shared>() };
    let why = match control {
        SERVICE_CONTROL_STOP => Some(Why::Asked),
        SERVICE_CONTROL_SHUTDOWN => Some(Why::ShuttingDown),
        _ => None,
    };
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(why) = why {
                let _ = panic::catch_unwind(AssertUnwindSafe(|| shared.stop(why)));
            }
            NO_ERROR
        }
        // "How are you?" The answer is what was reported last.
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}
