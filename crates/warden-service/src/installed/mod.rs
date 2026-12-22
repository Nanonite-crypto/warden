//! The service as it is installed on a computer.
//!
//! In a terminal the service is somebody's own program: it has that
//! user's rights and serves that user. Installed, Windows starts it
//! with the system's rights for every user of the computer. This module
//! is everything that is particular to that:
//!
//! - what it is called and where its files are;
//! - `run`, which is the service from the moment that Windows' service
//!   manager has started it to the moment that it has told the manager
//!   that it stopped;
//! - `install` and `uninstall`, which put it on a computer and take it
//!   off;
//! - `registered`, which asks the manager how the service is.
//!
//! All of it is Windows'. On other systems the service runs in a
//! terminal, and this module has only the names. (That is also why
//! the four are not links here: this text is built on those systems
//! too.)
//!
//! # What an installed service must not be
//!
//! A program with the system's rights that takes orders from everybody
//! is where an antivirus turns into the hole in a computer. Four things
//! are decided here, and none of them by an option, a file or the
//! environment:
//!
//! - **It reads with the caller's rights**, and holds every user to a
//!   share of its places and its scans: [`Config::installed`].
//! - **It listens where no user can.** Its pipe is in the part of the
//!   pipe names that Windows keeps for administrators and the system,
//!   and it writes itself in as the owner, which only the system can.
//! - **It reads signatures and rules from its own folder only**, and
//!   only if nobody but the system and the administrators can write
//!   there. A rule bundle is a file that a parser with the system's
//!   rights reads.
//! - **It keeps few of the system's privileges.** The manager is told
//!   the two that the service needs, and takes the others off before
//!   the program starts.
//!
//! It asks nothing of the network either. The one thing a scan uses the
//! network for is the question whether a certificate was revoked, and
//! the address for that comes out of the file that is being scanned.
//! The installed service goes by what Windows has stored: a certificate
//! that Windows has nothing stored about counts as not checked, and its
//! file is not trusted.
//!
//! [`Config::installed`]: crate::Config::installed

#[cfg(windows)]
mod control;
#[cfg(windows)]
mod folders;
#[cfg(windows)]
mod install;
#[cfg(windows)]
mod manager;
#[cfg(windows)]
mod own;

#[cfg(windows)]
pub use folders::Layout;
#[cfg(windows)]
pub use install::{InstallError, Installed, Removed, Source, install, uninstall};
#[cfg(windows)]
pub use manager::{Record, Registered, State, record, registered, start, stop};

/// The name that Windows' service manager knows the service by.
pub const SERVICE_NAME: &str = "WardenService";

/// The name that Windows shows for it.
pub const DISPLAY_NAME: &str = "Warden";

/// What Windows shows as its description.
pub const DESCRIPTION: &str = "Scans files for the users of this computer when they ask it to, each with the rights of the user who asked.";

/// The word after the program's name that Windows starts the service
/// with: `warden-service service`.
pub const SERVICE_ARGUMENT: &str = "service";

/// The file name of the service's program.
pub const SERVICE_PROGRAM: &str = "warden-service.exe";

/// The file name of the command line.
pub const COMMAND_LINE_PROGRAM: &str = "warden.exe";

/// The file name of a rule bundle in the folder of the programs. If one
/// is there, the service uses it instead of only the built-in rules.
pub const RULES_FILE: &str = "rules.wrb";

/// The file name of a signature database in the folder of the programs.
/// If one is there, the service uses it on top of the built-in
/// signatures.
pub const SIGDB_FILE: &str = "signatures.wdb";

/// The file name of the log in the folder of the service's state. The
/// file before it has `.1` at its end.
pub const LOG_FILE: &str = "service.log";

/// How large the log may get. With the file before it, twice that is
/// the most there is on the disk.
pub const LOG_BYTES: u64 = 1024 * 1024;

/// The privileges of the system that the installed service keeps: to
/// pass through folders on the way to a file, which every program has,
/// and to act as a caller that has let it. The service manager takes
/// all others off the program before it starts.
pub const PRIVILEGES: [&str; 2] = ["SeChangeNotifyPrivilege", "SeImpersonatePrivilege"];

/// Why the service stopped, as the number that it tells Windows and
/// that Windows shows: `sc query WardenService` has it as
/// `SERVICE_EXIT_CODE`.
pub mod exit {
    /// The folder for its state is not one that only the system and
    /// the administrators can write to, or its log cannot be written.
    pub const STATE: u32 = 1;
    /// The scanner could not be put together: a rule bundle or a
    /// signature database in the folder of the programs is not what it
    /// should be.
    pub const SCANNER: u32 = 2;
    /// It could not listen: the name of its pipe was taken.
    pub const ENDPOINT: u32 = 3;
    /// Taking callers failed again and again.
    pub const SERVING: u32 = 4;
    /// A fault in the program.
    pub const FAULT: u32 = 5;

    /// What a number means, in words.
    #[must_use]
    pub fn meaning(code: u32) -> &'static str {
        match code {
            0 => "it was stopped",
            STATE => {
                "the folder for its state is not closed to the users of this computer, or its log cannot be written"
            }
            SCANNER => {
                "the rule bundle or the signature database in the folder of its programs cannot be used"
            }
            ENDPOINT => "the name of its pipe was taken by another program",
            SERVING => "taking callers failed again and again",
            FAULT => "a fault in the program",
            _ => "a number that this version does not give",
        }
    }
}

/// Runs the service under Windows' service manager, from the manager's
/// start to its stop. This is what `warden-service service` does, and
/// only the manager can start it that way.
///
/// It takes nothing: where it listens, what it reads and what it lets
/// its callers do are fixed. See the [module](self).
///
/// # Errors
///
/// If the program was not started by the service manager, or the
/// manager cannot be reached.
#[cfg(windows)]
pub fn run() -> std::io::Result<()> {
    control::dispatch(as_the_manager_runs_it)
}

/// The service between the manager's start and its stop. What comes
/// back is `Ok`, or the number from [`exit`] that says why not.
#[cfg(windows)]
fn as_the_manager_runs_it(running: &control::Running) -> Result<(), u32> {
    use std::sync::Arc;

    use warden_ipc::Endpoint;
    use warden_layers::Layers;

    use crate::log::FileLog;
    use crate::{Callers, Config, Listener, SERVICE_VERSION, Server, Stopper, serve};

    // The state first: without its log the service cannot say anything
    // else.
    let layout = Layout::of_this_program().map_err(|_| exit::STATE)?;
    folders::make_closed(&layout.state, folders::Kind::State).map_err(|_| exit::STATE)?;
    let log = Arc::new(FileLog::open(&layout.log(), LOG_BYTES).map_err(|_| exit::STATE)?);
    let say = {
        let log = Arc::clone(&log);
        move |line: &str| log.line(line)
    };

    say(&format!(
        "Warden's service {SERVICE_VERSION} starts as {}, with the privileges {}",
        own::user().unwrap_or_else(|error| format!("a user that could not be read ({error})")),
        match own::privileges() {
            Ok(held) if held.is_empty() => "none".to_owned(),
            Ok(held) => held.join(", "),
            Err(error) => format!("that could not be read ({error})"),
        }
    ));

    // Signatures and rules from the folder of the programs, and from
    // nowhere else: if a file of the name is there and nobody but the
    // system and the administrators can write to the folder.
    let mut layers = Layers {
        network: false,
        ..Layers::default()
    };
    match folders::examine(&layout.programs, folders::Kind::Programs) {
        Ok(Ok(())) => {
            let rules = layout.rules();
            if rules.is_file() {
                say(&format!("rules from {}", rules.display()));
                layers.rules = Some(rules);
            }
            let sigdb = layout.sigdb();
            if sigdb.is_file() {
                say(&format!("signatures from {}", sigdb.display()));
                layers.sigdb = Some(sigdb);
            }
        }
        Ok(Err(why)) => say(&format!(
            "the folder of the programs, {}, is not closed to the users of this computer ({why}): \
             no rules and no signatures are read from it, and the service goes by what is built in",
            layout.programs.display()
        )),
        Err(error) => say(&format!(
            "the folder of the programs, {}, could not be looked at ({error}): no rules and no \
             signatures are read from it, and the service goes by what is built in",
            layout.programs.display()
        )),
    }
    let scanner = warden_layers::scanner(&layers, 0, Vec::new()).map_err(|error| {
        say(&format!("cannot start: {error}"));
        exit::SCANNER
    })?;

    let endpoint = Endpoint::installed();
    let server = Arc::new(Server::new(
        scanner,
        Config::installed(),
        Box::new(say.clone()),
    ));
    let listener = Listener::bind_for(&endpoint, Callers::Users).map_err(|error| {
        say(&format!("cannot listen at {endpoint}: {error}"));
        exit::ENDPOINT
    })?;

    let stopper = Stopper::new(&server, &endpoint);
    let asked = say.clone();
    running.started(move || {
        asked("Windows asks the service to stop: scans that run are told to end");
        stopper.stop();
    });
    say(&format!("listening at {endpoint}"));

    let served = serve(&server, &listener);
    match served {
        Ok(()) => {
            say("stopped");
            Ok(())
        }
        Err(error) => {
            say(&format!("stopped taking callers: {error}"));
            Err(exit::SERVING)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_number_that_the_service_stops_with_says_what_it_means() {
        let numbers = [
            0,
            exit::STATE,
            exit::SCANNER,
            exit::ENDPOINT,
            exit::SERVING,
            exit::FAULT,
        ];
        let meanings: std::collections::HashSet<&str> = numbers
            .iter()
            .map(|&number| exit::meaning(number))
            .collect();
        // One meaning each, and none of them the one for a number that
        // is not given.
        assert_eq!(meanings.len(), numbers.len());
        assert!(!meanings.contains(exit::meaning(99)));
    }

    #[test]
    fn the_names_are_names_that_a_command_line_takes_without_quotes() {
        // The service's name goes into commands as it is, and the
        // argument is one word.
        for name in [SERVICE_NAME, SERVICE_ARGUMENT] {
            assert!(name.chars().all(|c| c.is_ascii_alphanumeric()), "{name}");
        }
    }
}
