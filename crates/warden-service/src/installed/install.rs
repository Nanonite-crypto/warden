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
    /// The service was registered and did not come to run. It was
    /// taken off Windows' list again, if that could be done.
    #[error(
        "the service was installed and did not start: {why}. {left} Its log is {}", .log.display()
    )]
    DidNotStart {
        /// What the manager said about it.
        why: String,
        /// What is left of the registration, as the manager said when
        /// it was asked afterwards.
        left: String,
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
            // A short patience here: a service that has not said in a
            // minute that it runs is not waited for another minute.
            let _ = manager::stop(RELEASE);
            let _ = manager::delete();
            return Err(InstallError::DidNotStart {
                why,
                left: what_is_left(),
                log: layout.log(),
            });
        }
    };
    Ok(Installed { layout, service })
}

/// What Windows has of the service after it was to be taken off again:
/// asked, and not assumed. A service that still starts cannot be told
/// to stop, and one that is taken off the list while its program runs
/// is only marked to go.
fn what_is_left() -> String {
    match manager::registered() {
        Ok(None) => {
            "It was taken off Windows' list again, and nothing is left registered.".to_owned()
        }
        Ok(Some(service)) if service.process != 0 => format!(
            "It could not be taken off again: Windows still has it, and its program runs as \
             process {}. `warden service uninstall` stops and removes it.",
            service.process
        ),
        Ok(Some(_)) => "Windows still has it on its list, to go when the last program lets go \
                        of it. `warden service uninstall` removes what is left."
            .to_owned(),
        Err(error) => format!(
            "Whether Windows still has it on its list could not be asked ({error}): `warden \
             service uninstall` removes what is left."
        ),
    }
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

/// Copies `from` to `to`, in place of what is there, into a folder of
/// the installation's.
///
/// What is there is removed first, and not written over. A file that is
/// written over keeps the access rights and the owner that it had, and
/// a file can have got into the folder with rights of its own: moved
/// there, it brought them along. Written over, such a file would be the
/// service's program with a user's right to change it. A file that is
/// made new takes its rights from the folder. And what was made is
/// looked at before it counts.
fn put(from: &Path, to: &Path) -> Result<(), InstallError> {
    // A program that is installed from where it is installed to: there
    // is nothing to copy, and removing it first would leave nothing.
    let in_place = matches!(
        (fs::canonicalize(from), fs::canonicalize(to)),
        (Ok(a), Ok(b)) if a == b
    );
    if !in_place {
        remove_file(to).map_err(doing(format!(
            "cannot remove {}, which is in the way of the new one",
            to.display()
        )))?;
        fs::copy(from, to).map(drop).map_err(doing(format!(
            "cannot copy {} to {}",
            from.display(),
            to.display()
        )))?;
    }
    match folders::examine_file(to, Kind::Programs) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(why)) => Err(doing(format!("cannot install {}", to.display()))(
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("others than the system and the administrators could change it: {why}"),
            ),
        )),
        Err(error) => Err(doing(format!("cannot look at {}", to.display()))(error)),
    }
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
            {
                // Everything that the service can have left there, with
                // what it put aside: a folder is removed only when it
                // is empty.
                let mut files = Vec::new();
                for log in [super::LOG_FILE.to_owned(), format!("{}.1", super::LOG_FILE)] {
                    files.extend(crate::state::with_those_put_aside(&layout.state, &log));
                }
                // A log that was to take the place of one in the way,
                // and that the end of the program kept from getting
                // its name.
                files.push(layout.state.join(format!("{}.new", super::LOG_FILE)));
                files.extend(crate::kept_files(&layout.state));
                files
            },
            state_too,
        ),
    ] {
        if !wanted || !folder.exists() {
            continue;
        }
        match folders::examine(folder, kind) {
            Ok(Ok(())) => {
                // The quarantine goes with the state if it holds
                // nothing. One that holds entries stays, and so does
                // the folder around it: what is in it are people's
                // files.
                if matches!(kind, Kind::State) {
                    let store = folder.join(crate::quarantine::FOLDER);
                    match crate::quarantine::remove_if_empty(&store) {
                        Ok(true) => {}
                        Ok(false) => left.push((
                            store,
                            "the quarantine holds entries, and files that were taken are not \
                             removed with the service"
                                .to_owned(),
                        )),
                        Err(error) => left.push((store, error.to_string())),
                    }
                }
                clear(folder, &files, &mut left);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `icacls` on `path`.
    fn icacls(path: &Path, arguments: &[&str]) {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(arguments)
            .output()
            .expect("icacls, which every Windows has");
        assert!(
            output.status.success(),
            "icacls {arguments:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[test]
    fn a_file_that_is_in_the_way_is_replaced_and_not_written_over() {
        // In a temporary folder: nothing of the computer's is touched.
        // A folder that belongs to the administrators takes an
        // administrator's rights to make, so without them there is
        // nothing here to show.
        if !crate::listen::asks_as_an_administrator().expect("this program's own rights") {
            println!("not run: it takes an administrator's rights to make the folder");
            return;
        }
        let dir = tempfile::tempdir().expect("a temporary folder");
        let programs = dir.path().join("programs");
        folders::make_closed(&programs, Kind::Programs).expect("a folder for programs");
        let source = dir.path().join("new.bin");
        fs::write(&source, b"new").expect("a file");

        // A file in the folder with rights of its own, which let the
        // users of the computer change it: as one has that was moved
        // there from a user's folder. The folder's rights say nothing
        // of it, and the look at the file does.
        let in_the_way = programs.join("warden-service.exe");
        fs::write(&in_the_way, b"old").expect("a file");
        assert_eq!(
            folders::examine_file(&in_the_way, Kind::Programs).expect("a look at it"),
            Ok(())
        );
        icacls(&in_the_way, &["/grant", "*S-1-5-32-545:(M)"]);
        assert_eq!(
            folders::examine(&programs, Kind::Programs).expect("a look at the folder"),
            Ok(())
        );
        let why = folders::examine_file(&in_the_way, Kind::Programs)
            .expect("a look at it")
            .expect_err("the users may change it");
        println!("a file that users may change: {why}");
        assert!(why.contains("S-1-5-32-545"), "{why}");

        // Written over, it would keep those rights with the new
        // content. It is removed and made new, from a file that is in a
        // user's folder itself, and has the folder's rights after that.
        put(&source, &in_the_way).expect("the new file in its place");
        assert_eq!(fs::read(&in_the_way).expect("the file"), b"new");
        assert_eq!(
            folders::examine_file(&in_the_way, Kind::Programs).expect("a look at it"),
            Ok(())
        );

        // A folder is not a file, and the other way round.
        assert!(
            folders::examine_file(&programs, Kind::Programs)
                .expect("a look at it")
                .is_err()
        );
        assert!(
            folders::examine(&in_the_way, Kind::Programs)
                .expect("a look at it")
                .is_err()
        );
    }
}
