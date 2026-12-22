//! Putting the service on a computer, and taking it off.
//!
//! To install is to copy the programs into a folder that only
//! administrators can write to, to make the folder for what the service
//! keeps, to register the service with Windows, and to start it. A
//! service that does not come to run is taken off Windows' list again,
//! so that Windows is not left with one that cannot. The programs stay
//! where they were copied to, and an uninstall removes them.
//!
//! To uninstall is to stop the service, to take it off Windows' list,
//! and to remove the programs. What the service kept stays, unless it
//! is asked for as well.
//!
//! Nothing is removed that this program did not put there. The files
//! that it knows are removed by their names, and a folder only when it
//! is empty after that. A folder is never removed with whatever is in
//! it: what a path leads to is not always what its name says.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use super::folders::{self, Kind, Layout};
use super::manager::{self, Registered, State};
use super::{SERVICE_ARGUMENT, exit};

/// How long the service is given to say that it runs, or that it has
/// stopped.
const PATIENCE: Duration = Duration::from_secs(60);

/// How long a program's file is tried to be removed. A program that has
/// just stopped holds its file for a moment longer.
const RELEASE: Duration = Duration::from_secs(10);

/// What is installed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Source {
    /// The service's program.
    pub service: PathBuf,
    /// The command line, if it is to be installed next to the service.
    pub command_line: Option<PathBuf>,
    /// A rule bundle for the service to use instead of only the
    /// built-in rules.
    pub rules: Option<PathBuf>,
    /// A signature database for the service to use on top of the
    /// built-in signatures.
    pub sigdb: Option<PathBuf>,
}

/// An installation that was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// Where its files are.
    pub layout: Layout,
    /// How the service was when it had been started.
    pub service: Registered,
}

/// What an uninstall did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    /// Whether the service was registered with Windows.
    pub was_registered: bool,
    /// Where the files were.
    pub layout: Layout,
    /// What is still there, and why. A program cannot remove its own
    /// file while it runs, and what this program did not put into a
    /// folder is left in it.
    pub left: Vec<(PathBuf, String)>,
    /// Whether what the service kept was left where it is.
    pub state_kept: bool,
}

/// Why an installation could not be made or removed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InstallError {
    /// The program does not run with an administrator's rights.
    #[error(
        "this takes an administrator's rights: start the terminal with \"Run as administrator\""
    )]
    NotAnAdministrator,
    /// The service is registered with Windows already.
    #[error(
        "Warden's service is installed on this computer already. To install another version, uninstall this one first"
    )]
    AlreadyInstalled,
    /// A file that was to be installed is not there.
    #[error("{} is not there", .0.display())]
    Missing(PathBuf),
    /// The service was registered and did not come to run. The
    /// registration was undone.
    #[error(
        "the service was installed and did not start: {why}. Nothing is left registered; its log is {}", .log.display()
    )]
    DidNotStart {
        /// What the manager said about it.
        why: String,
        /// Where the service wrote what it did.
        log: PathBuf,
    },
    /// Something that Windows refused or could not do.
    #[error("{doing}: {source}")]
    Windows {
        /// What was being done.
        doing: String,
        /// What Windows said.
        source: io::Error,
    },
}

/// For `.map_err`: an error of Windows' with what was being done.
fn doing(what: impl Into<String>) -> impl FnOnce(io::Error) -> InstallError {
    let doing = what.into();
    move |source| InstallError::Windows { doing, source }
}

fn must_be_an_administrator() -> Result<(), InstallError> {
    match crate::listen::asks_as_an_administrator() {
        Ok(true) => Ok(()),
        Ok(false) => Err(InstallError::NotAnAdministrator),
        Err(error) => Err(doing("cannot find out with whose rights this program runs")(error)),
    }
}

/// Installs the service on this computer and starts it.
///
/// # Errors
///
/// If the program does not run with an administrator's rights, the
/// service is installed already, a folder of the installation's name
/// is there and is somebody else's, or Windows refuses a step.
pub fn install(from: &Source) -> Result<Installed, InstallError> {
    must_be_an_administrator()?;
    if manager::registered()
        .map_err(doing("cannot ask Windows' service manager"))?
        .is_some()
    {
        return Err(InstallError::AlreadyInstalled);
    }
    for file in [
        Some(&from.service),
        from.command_line.as_ref(),
        from.rules.as_ref(),
        from.sigdb.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if !file.is_file() {
            return Err(InstallError::Missing(file.clone()));
        }
    }
    let layout =
        Layout::of_this_computer().map_err(doing("cannot find the folders of this computer"))?;

    folders::make_closed(&layout.programs, Kind::Programs)
        .map_err(doing(format!("cannot make {}", layout.programs.display())))?;
    put(&from.service, &layout.service_program())?;
    if let Some(command_line) = &from.command_line {
        put(command_line, &layout.command_line())?;
    }
    // What an earlier installation left of these two must not be read
    // by this one: with nothing named, the service goes by what is
    // built in.
    for (named, place) in [(&from.rules, layout.rules()), (&from.sigdb, layout.sigdb())] {
        match named {
            Some(file) => put(file, &place)?,
            None => remove_file(&place).map_err(doing(format!(
                "cannot remove {}, which an earlier installation left",
                place.display()
            )))?,
        }
    }
    folders::make_closed(&layout.state, Kind::State)
        .map_err(doing(format!("cannot make {}", layout.state.display())))?;

    // The path in quotes: without them, Windows tries every stretch of
    // a path with a space in it as a program, from the left.
    let program = layout.service_program();
    let Some(program) = program.to_str() else {
        return Err(doing("cannot register the service")(io::Error::other(
            "the folder for programs has a name that is not valid Unicode",
        )));
    };
    manager::create(&format!("\"{program}\" {SERVICE_ARGUMENT}"))
        .map_err(doing("cannot register the service with Windows"))?;

    let started = manager::start(PATIENCE);
    let service = match started {
        Ok(service) if service.state == State::Running => service,
        other => {
            let why = match other {
                Ok(service) => how(&service),
                Err(error) => error.to_string(),
            };
            let _ = manager::stop(PATIENCE);
            let _ = manager::delete();
            return Err(InstallError::DidNotStart {
                why,
                log: layout.log(),
            });
        }
    };
    Ok(Installed { layout, service })
}

/// How a service is that did not come to run, in words.
fn how(service: &Registered) -> String {
    match (service.state, service.stopped_with, service.windows_error) {
        (State::Stopped, Some(number), _) => {
            format!(
                "it stopped with its number {number}: {}",
                exit::meaning(number)
            )
        }
        (State::Stopped, None, error) if error != 0 => format!(
            "it ended with Windows' error {error}: {}",
            io::Error::from_raw_os_error(error.cast_signed())
        ),
        (State::Stopped, None, _) => "it stopped at once".to_owned(),
        (State::Starting, _, _) => "it did not say in time that it runs".to_owned(),
        (state, _, _) => format!("Windows' service manager says that it is {state:?}"),
    }
}

/// Copies `from` to `to`, in place of what is there.
fn put(from: &Path, to: &Path) -> Result<(), InstallError> {
    // A program that is installed from where it is installed to: there
    // is nothing to copy, and copying a file onto itself empties it.
    if let (Ok(a), Ok(b)) = (fs::canonicalize(from), fs::canonicalize(to))
        && a == b
    {
        return Ok(());
    }
    fs::copy(from, to).map(drop).map_err(doing(format!(
        "cannot copy {} to {}",
        from.display(),
        to.display()
    )))
}

/// Removes a file. One that is not there is removed already.
fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Removes a file of a program that may have stopped a moment ago and
/// still hold it.
fn remove_released(path: &Path) -> io::Result<()> {
    let started = Instant::now();
    loop {
        match remove_file(path) {
            // "Access is denied" and "used by another process": what
            // Windows says about the file of a program that runs.
            Err(error)
                if matches!(error.raw_os_error(), Some(5 | 32)) && started.elapsed() < RELEASE =>
            {
                thread::sleep(Duration::from_millis(100));
            }
            done => return done,
        }
    }
}

/// Removes the files in `folder` that are named, and the folder if it
/// is empty then. What could not be removed, and what else is in the
/// folder, is added to `left`.
fn clear(folder: &Path, files: &[PathBuf], left: &mut Vec<(PathBuf, String)>) {
    if !folder.exists() {
        return;
    }
    let itself = std::env::current_exe()
        .ok()
        .and_then(|program| fs::canonicalize(program).ok());
    for file in files {
        if itself.is_some() && fs::canonicalize(file).ok() == itself {
            left.push((
                file.clone(),
                "it is the program that is running, which cannot remove its own file".to_owned(),
            ));
            continue;
        }
        if let Err(error) = remove_released(file) {
            left.push((file.clone(), error.to_string()));
        }
    }
    // Fails if anything is left in it, which is the point.
    if fs::remove_dir(folder).is_err() {
        left.push((
            folder.to_path_buf(),
            "something is still in it, and a folder is removed only when it is empty".to_owned(),
        ));
    }
}

/// Stops the service, takes it off Windows' list and removes its
/// programs. With `state_too`, what the service kept is removed as
/// well.
///
/// A service that is not installed is no error: whatever of an
/// installation is found is removed.
///
/// # Errors
///
/// If the program does not run with an administrator's rights, the
/// service does not stop, or Windows refuses a step.
pub fn uninstall(state_too: bool) -> Result<Removed, InstallError> {
    must_be_an_administrator()?;
    let was_registered = manager::registered()
        .map_err(doing("cannot ask Windows' service manager"))?
        .is_some();
    if was_registered {
        let stopped = manager::stop(PATIENCE).map_err(doing("cannot stop the service"))?;
        if stopped.state != State::Stopped {
            return Err(doing("cannot stop the service")(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "it did not say in {} s that it has stopped",
                    PATIENCE.as_secs()
                ),
            )));
        }
        manager::delete().map_err(doing("cannot take the service off Windows' list"))?;
    }

    let layout =
        Layout::of_this_computer().map_err(doing("cannot find the folders of this computer"))?;
    let mut left = Vec::new();
    // Only a folder that is the installation's own is emptied. One that
    // somebody else put there under that name is left as it is found.
    for (folder, kind, files, wanted) in [
        (
            &layout.programs,
            Kind::Programs,
            vec![
                layout.service_program(),
                layout.command_line(),
                layout.rules(),
                layout.sigdb(),
            ],
            true,
        ),
        (
            &layout.state,
            Kind::State,
            vec![layout.log(), layout.log_before()],
            state_too,
        ),
    ] {
        if !wanted || !folder.exists() {
            continue;
        }
        match folders::examine(folder, kind) {
            Ok(Ok(())) => clear(folder, &files, &mut left),
            Ok(Err(why)) => left.push((
                folder.clone(),
                format!("it is not Warden's to remove: {why}"),
            )),
            Err(error) => left.push((folder.clone(), error.to_string())),
        }
    }
    let state_kept = !state_too && layout.state.exists();
    Ok(Removed {
        was_registered,
        layout,
        left,
        state_kept,
    })
}
