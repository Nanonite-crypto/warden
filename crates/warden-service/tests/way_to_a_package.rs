//! A trial for the layout of the scheduled scans: whether the installed
//! service, with the rights that it keeps, comes to the folders of the
//! packages of the Store one name at a time. It was written before the
//! way to a package was, and it does not go that way: no scan of the
//! installed service does yet.
//!
//! A scheduled scan finds a file's package by where the open file is:
//! the folders above the file are opened from the top of the volume,
//! each by its name from the one before it. The layout said what was
//! not known about that, and one of those things is whether the
//! installed service may open those folders at all. It runs as the system and
//! keeps two of the system's privileges, so an administrator who tries
//! the way in a terminal has not tried it for the service.
//!
//! The service has one place at which it looks at a folder of a
//! caller's choosing with its own rights: the list of the folders that
//! scans leave out. A folder that is named to the list is opened by its
//! path with the caller's rights, to learn where it really is, and from
//! there on by the service itself, from the top of the volume and one
//! name at a time, with the right that is asked for on the way and no
//! more. That is the way that this trial is about, gone by the program
//! that is to go it, with the rights that it will have. So the trial
//! names a folder below a package to the list, prints what the service
//! says of it, and takes it back.
//!
//! Naming a folder to the list is not only a look. A folder that has no
//! mark of its file system is given one, by which the service knows it
//! again. So this trial leaves a mark on one folder below each of at
//! most three packages, and on a folder of its own. It installs the
//! service besides. Both are done only where `installed.rs` installs
//! it: on a machine that says that it may be changed, which is CI's
//! runner. The kit for the virtual machine does not carry this file.
//!
//! The other half, as whoever runs the tests, was a trial too, with a
//! copy of the way of its own. Since the way is built, it is the way
//! itself that is run on the packages of this Windows:
//! `the_way_on_the_packages_of_the_store_that_this_windows_has`, in
//! `tests/packages.rs`.
//!
//! It asserts what it needs to stand on: that the service is installed
//! and runs, and that it says of a folder of the test's own that it is
//! left out, which shows that the list answers as the trial reads it.
//! About the packages it asserts nothing. What Windows answers there is
//! what the trial is run to learn, and that this Windows has no package
//! at all is an answer of its own.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use warden_ipc::{Client, Endpoint, Stands, Stream};
use warden_service::installed::{self, Source, State};

use common::{folder, second, text};

/// The two files that describe a package of the Store.
const OF_A_PACKAGE: [&str; 2] = ["AppxBlockMap.xml", "AppxSignature.p7x"];

/// Whether a service may be installed on this machine for a test.
fn the_service_may_be_installed() -> bool {
    std::env::var("WARDEN_SERVICE_INSTALL_TESTS").is_ok_and(|value| value == second::MAY_BE_CHANGED)
}

/// Takes the service off the machine when it goes, with what it kept:
/// also when the trial has failed.
struct Uninstalls;

impl Drop for Uninstalls {
    fn drop(&mut self) {
        if let Err(error) = installed::uninstall(true) {
            println!("the service could not be uninstalled at the end: {error}");
        }
    }
}

/// The folders of the packages of the Store that this Windows has, as
/// Windows' own command tells them, and what the command said besides.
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

/// The first folder in `folder`, if the test can list it and it has
/// one.
fn a_folder_in(folder: &Path) -> Option<PathBuf> {
    fs::read_dir(folder)
        .ok()?
        .flatten()
        .find(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
}

/// Has the installed service say how `folder` stands, and prints it
/// next to what the test itself sees of the folder by its path.
///
/// The folder is named to the list of what scans leave out, and taken
/// back. If the service refuses it, what it says is the answer: a
/// folder that the service itself cannot open is refused with what
/// Windows said.
fn as_the_service_sees(
    administrator: &mut Client<Stream>,
    folder: &Path,
) -> Option<(Stands, Vec<String>)> {
    let by_its_path = match fs::read_dir(folder) {
        Ok(entries) => format!("listed, {} names", entries.count()),
        Err(error) => format!("not listed: {error}"),
    };
    println!("TRIAL    {}", folder.display());
    println!("TRIAL       as the test, by its path: {by_its_path}");
    match administrator.exclude(text(folder)) {
        Err(error) => {
            println!(
                "TRIAL       as the installed service, one name at a time: it was not taken \
                 into the list: {error}"
            );
            None
        }
        Ok(list) => {
            let number = list.added.unwrap();
            let entry = list
                .folders
                .into_iter()
                .find(|entry| entry.id == number)
                .unwrap();
            println!(
                "TRIAL       as the installed service, one name at a time: {:?}, at {}; {:?}",
                entry.stands, entry.place, entry.notes
            );
            administrator.include(number).unwrap();
            Some((entry.stands, entry.notes))
        }
    }
}

#[test]
fn a_trial_of_the_way_to_a_package_with_the_rights_of_the_installed_service() {
    if !the_service_may_be_installed() {
        println!(
            "not run: this trial installs a service on the computer, and does so only where \
             WARDEN_SERVICE_INSTALL_TESTS says {}",
            second::MAY_BE_CHANGED
        );
        return;
    }
    assert_eq!(
        installed::registered().unwrap(),
        None,
        "Warden's service is installed on this machine already. This trial installs it and \
         removes it again, and is not for such a machine"
    );
    let _uninstalls = Uninstalls;

    // Installed as `installed.rs` installs it.
    let (_keep, from) = folder();
    let database = from.join("throwaway.wdb");
    fs::write(&database, common::database_bytes()).unwrap();
    let service = PathBuf::from(env!("CARGO_BIN_EXE_warden-service"));
    let command_line = service.with_file_name(installed::COMMAND_LINE_PROGRAM);
    for program in [&service, &command_line] {
        assert!(
            program.is_file(),
            "{} is not there: this trial installs both programs, and is run with the tests of \
             the whole workspace (cargo test --workspace)",
            program.display()
        );
    }
    let source = Source {
        service,
        command_line: Some(command_line),
        rules: None,
        sigdb: Some(database),
    };
    let made = installed::install(&source).unwrap();
    assert_eq!(made.service.state, State::Running);
    let record = installed::record().unwrap().unwrap();
    println!(
        "TRIAL way to a package, with the rights of the installed service: it runs as {}, and \
         keeps {:?}",
        record.account, record.privileges
    );
    let mut administrator =
        Client::connect(Endpoint::installed().connect().unwrap(), "test").unwrap();

    // What the trial stands on: of a folder of the test's own, the
    // service says that it is left out. So a folder that is named to
    // the list is looked at by the service, and the answer is read
    // here as it is meant.
    let (_keep, own) = folder();
    let of_the_tests_own = own.join("trial");
    fs::create_dir(&of_the_tests_own).unwrap();
    println!("TRIAL a folder of the test's own:");
    let stands = as_the_service_sees(&mut administrator, &of_the_tests_own);
    assert_eq!(
        stands.as_ref().map(|(stands, _)| *stands),
        Some(Stands::LeftOut),
        "{stands:?}"
    );

    // The packages that this Windows has.
    let (named, said) = folders_of_packages();
    let with_both: Vec<&PathBuf> = named
        .iter()
        .filter(|folder| OF_A_PACKAGE.iter().all(|name| folder.join(name).is_file()))
        .collect();
    println!(
        "TRIAL Windows names {} folders of packages ({said}); {} of them have both files as \
         the test sees them by their paths",
        named.len(),
        with_both.len()
    );
    if with_both.is_empty() {
        println!(
            "TRIAL RESULT, with the rights of the installed service: NO PACKAGE OF THE STORE \
             with both files on this Windows. Nothing was tried about a real package, which \
             says nothing for the way and nothing against it"
        );
        return;
    }
    // The folder in which Windows keeps the apps of the Store is the one
    // that is closed in a way of its own, so its packages come first.
    // That it has none is an answer as well.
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
    match apps.first().and_then(|package| package.parent()) {
        Some(of_the_apps) => println!(
            "TRIAL    the folder of the Store's apps itself, as the test, by its path: {}",
            match fs::read_dir(of_the_apps) {
                Ok(entries) => format!("listed, {} names", entries.count()),
                Err(error) => format!("not listed: {error}"),
            }
        ),
        None => println!(
            "TRIAL RESULT, with the rights of the installed service: NO PACKAGE IN THE FOLDER \
             OF THE STORE'S APPS on this Windows. What follows was tried on packages \
             elsewhere, and says nothing about that folder"
        ),
    }
    let chosen: Vec<&PathBuf> = apps
        .iter()
        .take(2)
        .chain(others.iter().take(1))
        .copied()
        .collect();
    let (mut tried, mut reached) = (0, 0);
    for (number, package) in chosen.iter().enumerate() {
        // A folder below the package if it has one, so that the
        // package's own folder is one that is passed on the way.
        let below = a_folder_in(package);
        let asked_about = below.as_deref().unwrap_or(package.as_path());
        println!(
            "TRIAL package {}: {}",
            number + 1,
            if below.is_some() {
                "a folder below its own"
            } else {
                "its own folder, which has no folder in it that the test sees"
            }
        );
        tried += 1;
        if let Some((Stands::LeftOut, _)) = as_the_service_sees(&mut administrator, asked_about) {
            reached += 1;
        }
    }
    println!(
        "TRIAL RESULT, with the rights of the installed service: of {tried} folders in or \
         below a package, {} of them in the folder of the Store's apps, the service came to \
         {reached} one name at a time from the top of the volume",
        apps.len().min(2)
    );
}
