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
//!   only if nobody but the system and the administrators can change
//!   the folder or the file. A rule bundle is a file that a parser with
//!   the system's rights reads. If one is there that a user could have
//!   written, the service does not start.
//! - **It keeps few of the system's privileges.** The manager is told
//!   the two that the service needs, and takes the others off before
//!   the program starts. A service that finds more on itself does not
//!   run. That narrows what a fault in it can reach, and is no wall: a
//!   program that runs as the system can get privileges back in other
//!   ways.
//!
//! And Windows asks nothing of the network for it. The one thing a
//! scan uses the network for is the question whether a certificate was
//! revoked, and the address that Windows would call for that comes out
//! of the file that is being scanned. So Windows checks a signature for
//! the installed service with what it has stored, and a certificate
//! that it has nothing stored about counts as not checked. Where that
//! is the certificate of a publisher on the trust list, in a signature
//! that holds, the service can find out itself: it has a second check
//! beside its scanner's own, which fetches the issuer's list of revoked
//! certificates from a computer that the trust list names and has
//! Windows judge it. A setting, for administrators, says whether a
//! scan asks that check or the one that asks nobody.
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

/// How long the installed service waits for its scans when the computer
/// shuts down. Windows gives a service about five seconds then.
#[cfg(windows)]
const SHUTDOWN_PATIENCE: std::time::Duration = std::time::Duration::from_secs(2);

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
    /// the administrators can write to, or its log cannot be written:
    /// a file can be in the log's place that the service can neither
    /// use nor move away nor replace.
    pub const STATE: u32 = 1;
    /// The scanner could not be put together: a rule bundle or a
    /// signature database in the folder of the programs is not what it
    /// should be, or is one that a user could have written.
    pub const SCANNER: u32 = 2;
    /// It could not listen: the name of its pipe was taken.
    pub const ENDPOINT: u32 = 3;
    /// Taking callers failed again and again.
    pub const SERVING: u32 = 4;
    /// A fault in the program.
    pub const FAULT: u32 = 5;
    /// It holds more of the system's privileges than it is to have, or
    /// cannot find out what it holds: it was not registered the way
    /// `warden service install` registers it.
    pub const PRIVILEGES: u32 = 6;

    /// What a number means, in words.
    #[must_use]
    pub fn meaning(code: u32) -> &'static str {
        match code {
            0 => "it was stopped",
            STATE => {
                "the folder for its state is not closed to the users of this computer, or its log cannot be written: a file may be in its place that the service can neither use nor replace"
            }
            SCANNER => {
                "the rule bundle or the signature database in the folder of its programs cannot be used: it is not what it should be, or a user could have written it"
            }
            ENDPOINT => "the name of its pipe was taken by another program",
            SERVING => "taking callers failed again and again",
            FAULT => "a fault in the program",
            PRIVILEGES => {
                "it holds more of the system's privileges than it is to have: it was not registered by `warden service install`"
            }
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

    use crate::{Callers, Config, Listener, SERVICE_VERSION, Server, Stopper, serve};

    // The state first: without its log the service cannot say anything
    // else.
    let layout = Layout::of_this_program().map_err(|_| exit::STATE)?;
    folders::make_closed(&layout.state, folders::Kind::State).map_err(|_| exit::STATE)?;
    // The folder is closed, and that says nothing of a file in it: a
    // file has access rights of its own, and one that an administrator
    // moved there brought them along. So every file of the state is
    // looked at before it is read or added to, the log first. One that
    // a user could have changed is put aside, and a new one is begun
    // that says so.
    // A file there that the service itself is refused is not one that
    // the service made either. On CI's Windows such a file could be
    // neither looked at nor moved away, and a new file could be put in
    // its place. So a log like that is replaced, and what the old one
    // held is gone. The service starts, and says so first. The log
    // before it is left where it is until this one is full and takes
    // its place.
    let closed = |file: &std::path::Path| folders::examine_file(file, folders::Kind::State);
    let (log, logs_cleared) = crate::state::open_lines(
        &layout.log(),
        LOG_BYTES,
        false,
        Some(&closed),
        crate::state::PAUSE,
    )
    .map_err(|_| exit::STATE)?;
    let log = Arc::new(log);
    let say = {
        let log = Arc::clone(&log);
        move |line: &str| log.line(line)
    };
    for cleared in &logs_cleared {
        use crate::state::Cleared;
        say(&match cleared {
            Cleared::PutAside { name, why } => {
                format!("a log that was here was put aside as {name} and is not added to: {why}")
            }
            Cleared::Replaced { why } => format!(
                "a log that was here could be neither used nor put aside, and this one was \
                 put in its place. What it held is gone: {why}"
            ),
            Cleared::LeftAlone { name, why } => format!(
                "{name}, the log before this one, is left as it is until this one is full \
                 and takes its place: {why}"
            ),
        });
    }

    let held = own::privileges();
    say(&format!(
        "Warden's service {SERVICE_VERSION} starts as {}, with the privileges {}",
        own::user().unwrap_or_else(|error| format!("a user that could not be read ({error})")),
        match &held {
            Ok(held) if held.is_empty() => "none".to_owned(),
            Ok(held) => held.join(", "),
            Err(error) => format!("that could not be read ({error})"),
        }
    ));
    // The service manager was told which privileges the service keeps,
    // and took the others off. A service that holds more was registered
    // some other way, and does not run: what it holds is not left to
    // how it happened to be registered.
    let too_many: Vec<&str> = match &held {
        Ok(held) => held
            .iter()
            .map(String::as_str)
            .filter(|held| !PRIVILEGES.contains(held))
            .collect(),
        Err(_) => vec!["what could not be read"],
    };
    if !too_many.is_empty() {
        say(&format!(
            "cannot start: the service is to hold {} and nothing else of the system's \
             privileges, and holds {} as well. `warden service install` registers it so that \
             Windows takes the others off",
            PRIVILEGES.join(" and "),
            too_many.join(", ")
        ));
        return Err(exit::PRIVILEGES);
    }

    let layers = own_layers(&layout, &say)?;
    // A scan on a schedule reads with the service's own rights and
    // goes by no name, so the check of who signed a file is given the
    // way to a file's package that goes by where the open file is: see
    // `packages`. No scan of a caller asks it. What it writes names
    // places, and goes to the service's log, which is closed to the
    // users of the computer.
    let way = Arc::new(
        crate::packages::ByWhereItIs::new(crate::places::of_this_computer())
            .telling(Arc::new(say.clone())),
    );
    let scanner =
        warden_layers::scanner_with_packages_by_place(&layers, 0, Vec::new(), way.clone())
            .map_err(|error| {
                say(&format!("cannot start: {error}"));
                exit::SCANNER
            })?;
    // The second way to ask about a signature, beside the scanner's
    // own, which asks nobody: a check that fetches the lists of revoked
    // certificates of listed publishers itself, see `docs/TRUST.md`.
    // The settings say which way a scan goes, when it starts. Nothing
    // is asked and no thread is started by having this check: it asks
    // when a scan asks it, and no scan does while the setting is off.
    let fetching = warden_layers::trust_check(
        warden_layers::Network::AboutListed,
        Some(way.clone() as Arc<dyn warden_trust::package::ByPlace>),
    )
    .map_err(|error| {
        say(&format!("cannot start: {error}"));
        exit::SCANNER
    })?;

    let endpoint = Endpoint::installed();
    // What the service keeps is in the folder that was looked at above:
    // nobody but the system and the administrators can write there, so
    // what is read from it is what one of them put there. The service
    // keeps the look at a file: its notes on its schedules are read
    // again while it runs, if they could not be read now.
    let server = Arc::new(
        Server::new(scanner, Config::installed(), Box::new(say.clone()))
            .fetching_lists_with(fetching)
            .counting_on(way)
            .keeping_closed_state_in(&layout.state, Arc::new(closed)),
    );
    let listener = Listener::bind_for(&endpoint, Callers::Users).map_err(|error| {
        say(&format!("cannot listen at {endpoint}: {error}"));
        exit::ENDPOINT
    })?;

    let stopper = Stopper::new(&server, &endpoint);
    let asked = say.clone();
    running.started(move |why| match why {
        control::Why::Asked => {
            asked("Windows asks the service to stop: scans that run are told to end");
            stopper.stop();
        }
        // Windows gives a service a few seconds when the computer shuts
        // down, and ends it then. The scans are waited for no longer
        // than that leaves room for the last line of the log.
        control::Why::ShuttingDown => {
            asked("the computer shuts down: scans that run are told to end");
            stopper.stop_within(SHUTDOWN_PATIENCE);
        }
    });
    say(&format!("listening at {endpoint}"));

    // Only now, when Windows has been told that the service runs and
    // callers are taken: a disk that is slow to answer about a folder
    // of the list must not make a service that does not start.
    server.look_at_the_list_beside_the_callers();
    // And the looks at the clock that the schedules go by.
    server.look_at_the_clock_beside_the_callers();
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

/// The layers of the installed service: what is built in, and a rule
/// bundle and a signature database from the folder of its programs if
/// they are there.
///
/// A file of that kind is read by a parser that has the system's
/// rights, so it has to be one that no user can have written: nobody
/// but the system and the administrators may be able to change the
/// folder, or the file. If a file is there and is not like that, the
/// service does not start. Going on without it would be a service that
/// says "nothing found" with fewer rules than whoever installed it
/// believes it has.
#[cfg(windows)]
fn own_layers(layout: &Layout, say: &dyn Fn(&str)) -> Result<warden_layers::Layers, u32> {
    use folders::Kind;

    // The scanner's own check asks nobody. The check that fetches
    // lists is a second one beside it: see where the service is put
    // together.
    let mut layers = warden_layers::Layers {
        network: warden_layers::Network::Never,
        ..warden_layers::Layers::default()
    };
    let named = [("rules", layout.rules()), ("signatures", layout.sigdb())];
    let mut folder_looked_at = false;
    for (what, file) in named {
        if !file.exists() {
            continue;
        }
        // The folder once, and before the first file in it.
        if !folder_looked_at {
            closed(
                folders::examine(&layout.programs, Kind::Programs),
                &layout.programs,
                say,
            )?;
            folder_looked_at = true;
        }
        closed(folders::examine_file(&file, Kind::Programs), &file, say)?;
        say(&format!("{what} from {}", file.display()));
        if what == "rules" {
            layers.rules = Some(file);
        } else {
            layers.sigdb = Some(file);
        }
    }
    Ok(layers)
}

/// Whether a look at `path` found it closed to everybody but the system
/// and the administrators. If not, the log says why and the service is
/// to stop with the number for it.
#[cfg(windows)]
fn closed(
    looked: std::io::Result<Result<(), String>>,
    path: &std::path::Path,
    say: &dyn Fn(&str),
) -> Result<(), u32> {
    let why = match looked {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(why)) => why,
        Err(error) => format!("it could not be looked at ({error})"),
    };
    say(&format!(
        "cannot start: {} is not closed to the users of this computer ({why}), and the service \
         reads no rules and no signatures that a user could have written",
        path.display()
    ));
    Err(exit::SCANNER)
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
            exit::PRIVILEGES,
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
