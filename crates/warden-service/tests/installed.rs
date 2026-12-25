//! The service as it is installed: registered with Windows, started by
//! Windows' service manager, with the system's rights, for every user
//! of the computer.
//!
//! This test changes the machine that it runs on. It copies the
//! service's program into the folder that Windows has for programs,
//! registers a service with Windows, starts and stops it, and takes all
//! of it off again, also when it fails on the way. So it runs only
//! where the variable `WARDEN_SERVICE_INSTALL_TESTS` says
//! `this-machine-may-be-changed`: on the machines of the continuous
//! integration, which are thrown away after each run, and in a virtual
//! machine. Never on a developer's own machine: `scripts\win\check.ps1`
//! takes the variable away before it runs the tests.
//!
//! It is one test and not several. There is one service of this name on
//! a computer, and the tests of a file run side by side.
//!
//! This is also where the phase's second criterion is gone through
//! clause by clause, as far as it can be on one computer and without a
//! restart. Where a second user of the computer may be made, the
//! caller without an administrator's rights is that user, twice: as a
//! thread of this test that acts as the user while it connects, and as
//! a program that Windows starts for the user, which is the command
//! line as it was installed.
//!
//! It is also where the first thing that the service keeps is tried with
//! two real users: a setting that an administrator changes, that a user
//! reads and is refused the change of, that a scan goes by, and that is
//! still there when Windows has stopped the service and started it
//! again.
//!
//! And the second: the history of scans. What an administrator and a
//! user are each told of, with the two real users; that the scans of a
//! run are there after Windows has stopped the service and started it
//! again; that a scan which was running when the service was stopped in
//! good order is there as stopped; and that one which was running when
//! the service's process was ended from outside is there as one that
//! did not finish.
//!
//! Nothing here is malware. A "threat" is a few harmless bytes whose hash
//! a throwaway signature database names. The test installs that database
//! next to the service's program, which is also how it sees that the
//! service reads its signatures from its own folder.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use warden_engine::{ScanReport, SkipReason};
use warden_ipc::transport::nobody_listens;
use warden_ipc::{
    By, Client, Ending, Endpoint, ErrorCode, PastScan, ScanEvent, Setting, Settings, Stands, Stream,
};
use warden_service::history::{ADMINISTRATORS_FILE, USERS_FILE};
use warden_service::installed::{self, InstallError, Source, State, exit};
use warden_service::{Callers, Config, Listener, RECORD_FILE, Stopper, serve};

use common::second::{self, ADMINISTRATORS, THE_SYSTEM, USERS, icacls};
use common::{folder, text, threat, tree};

/// How long the service is given to say that it runs or has stopped.
const PATIENCE: Duration = Duration::from_secs(60);

/// Privileges of the system's that a service which scans files for
/// users has no use for, and that make a fault in it worse: to read
/// and write any file whatever its access rights say, to take any file
/// for its own, to look into and change any program that runs, to load
/// a driver, and to act as part of Windows itself.
const NOT_KEPT: [&str; 6] = [
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeDebugPrivilege",
    "SeLoadDriverPrivilege",
    "SeTcbPrivilege",
];

/// Whether a service may be installed on this machine for a test.
fn the_service_may_be_installed() -> bool {
    std::env::var("WARDEN_SERVICE_INSTALL_TESTS").is_ok_and(|value| value == second::MAY_BE_CHANGED)
}

/// Takes the service off the machine when it goes, with what it kept:
/// also when the test has failed.
struct Uninstalls;

impl Drop for Uninstalls {
    fn drop(&mut self) {
        if let Err(error) = installed::uninstall(true) {
            println!("the service could not be uninstalled at the end: {error}");
        }
    }
}

fn report_of(client: &mut Client<Stream>, root: &Path) -> ScanReport {
    let result = client.scan(vec![text(root)], &mut |_| {}).unwrap();
    serde_json::from_value(result.report).unwrap()
}

/// Asks for a scan over a connection of its own, on a thread, and comes
/// back when the service has taken it: with the number of its job, and
/// with the thread, which ends when the scan does.
fn lasting_scan(
    stream: Stream,
    root: &str,
) -> (
    u64,
    thread::JoinHandle<Result<warden_ipc::ScanResult, warden_ipc::ClientError>>,
) {
    let (job_known, job) = mpsc::channel();
    let root = root.to_owned();
    let scan = thread::spawn(move || {
        let mut client = Client::connect(stream, "test").unwrap();
        client.scan(vec![root], &mut |event| {
            if let ScanEvent::Accepted { job } = event {
                job_known.send(job).unwrap();
            }
        })
    });
    let job = job
        .recv_timeout(PATIENCE)
        .expect("the service did not take the scan that lasts");
    (job, scan)
}

/// What Windows said to an opening of the pipe that must not work.
fn turned_away(opening: std::io::Result<Stream>, who: &str) -> std::io::Error {
    match opening {
        Ok(_) => panic!("{who} opened the installed service's pipe"),
        Err(error) => error,
    }
}

/// What the service has written into its log so far.
fn log_of(layout: &installed::Layout) -> String {
    fs::read_to_string(layout.log()).unwrap()
}

#[test]
fn the_installed_service_runs_as_the_system_and_scans_with_each_callers_rights() {
    if !the_service_may_be_installed() {
        println!(
            "not run: this test installs a service on the computer, and does so only where \
             WARDEN_SERVICE_INSTALL_TESTS says {}",
            second::MAY_BE_CHANGED
        );
        return;
    }
    // A machine that has the service is not a machine for this test,
    // which takes it off at its end.
    assert_eq!(
        installed::registered().unwrap(),
        None,
        "Warden's service is installed on this machine already. This test installs it and \
         removes it again, and is not for such a machine"
    );
    let _uninstalls = Uninstalls;

    // Installed with a database of its own, so that there is something
    // harmless to find.
    let (_keep, from) = folder();
    let database = from.join("throwaway.wdb");
    fs::write(&database, common::database_bytes()).unwrap();
    // The command line is installed with it. It is another package's
    // program and is next to the service's when the tests of the whole
    // workspace were built, which is how this test is run. A kit that
    // carries this test to a machine without a build, the virtual
    // machine, names the folder that it has the two programs in.
    let service = match std::env::var_os("WARDEN_KIT_PROGRAMS").filter(|folder| !folder.is_empty())
    {
        Some(folder) => PathBuf::from(folder).join(installed::SERVICE_PROGRAM),
        None => PathBuf::from(env!("CARGO_BIN_EXE_warden-service")),
    };
    let command_line = service.with_file_name(installed::COMMAND_LINE_PROGRAM);
    for program in [&service, &command_line] {
        assert!(
            program.is_file(),
            "{} is not there: this test installs both programs. It is run with the tests of \
             the whole workspace (cargo test --workspace), or from a kit that says in \
             WARDEN_KIT_PROGRAMS where it has them",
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
    let layout = made.layout.clone();
    println!(
        "installed: the programs in {}, the state in {}; the service is {:?}, process {}",
        layout.programs.display(),
        layout.state.display(),
        made.service.state,
        made.service.process
    );
    assert_eq!(made.service.state, State::Running);
    assert_ne!(made.service.process, 0);

    // What Windows has on record: the path in quotes, the system as the
    // account, a start with the computer, and the two privileges.
    let record = installed::record().unwrap().unwrap();
    println!("the service manager's record: {record:?}");
    assert_eq!(
        record.command,
        format!("\"{}\" service", layout.service_program().display())
    );
    assert_eq!(record.account, "LocalSystem");
    assert!(record.starts_with_windows);
    assert_eq!(record.privileges, installed::PRIVILEGES);

    // A second installation on top of the first is refused.
    assert!(matches!(
        installed::install(&source),
        Err(InstallError::AlreadyInstalled)
    ));

    // The caller's side, as the command line does it: two looks at the
    // pipe, and the second only because the system owns it. This is the
    // first pipe in these tests that the system owns: every other
    // service of the tests is an administrator's program.
    let endpoint = Endpoint::installed();
    let stream = endpoint.connect().unwrap();
    let owner = stream.owner().unwrap();
    println!("the installed service's pipe, {endpoint}, belongs to {owner}");
    assert_eq!(owner, warden_ipc::SYSTEM);
    let mut administrator = Client::connect(stream, "test").unwrap();
    let caller = administrator.status().unwrap().caller.unwrap();
    println!(
        "it takes the test for {}, with administrator rights: {}",
        caller.user, caller.administrator
    );
    assert!(caller.administrator);

    // A program at the low level does not get as far as being asked
    // who it is. This test has the administrators' group, and a copy of
    // its identity at the low level still has it; the service takes a
    // caller for an administrator by that group. Windows turns such a
    // caller away at the opening, because the pipe counts as medium
    // and nothing writes upwards.
    let low = turned_away(
        second::itself_at_the_low_level().act(|| endpoint.connect()),
        "the test at the low level",
    );
    println!("the test at the low level, at the installed service's pipe: {low}");
    assert_eq!(low.raw_os_error(), Some(5));
    // That was the opening of a caller that wants something: to read
    // and to write. Windows' rule is about writing. Opened to read
    // only, the pipe may let such a program in, and then it is the
    // service that lets it go: at once, with no place and no name, and
    // not after the ten seconds that a caller has for its first word.
    match second::itself_at_the_low_level().act(|| common::open_to_read(&endpoint)) {
        Err(error) => {
            println!("the same, opening to read only: Windows said {error}");
            assert_eq!(error.raw_os_error(), Some(5));
        }
        Ok(opened) => {
            let (said, took) = common::read_to_the_end(opened, Duration::from_secs(5))
                .expect("the installed service kept a caller from below the ordinary level");
            println!(
                "the same, opening to read only: Windows let it in, and the service let it \
                 go after {took:?}"
            );
            assert!(
                said.contains("below the level of an ordinary program"),
                "{said:?}"
            );
            assert!(
                log_of(&layout).contains(
                    "a caller was let go: it runs below the level of an ordinary program; \
                     that makes 1 since the service started"
                ),
                "{}",
                log_of(&layout)
            );
        }
    }

    // What it writes about itself when it starts: who it runs as, and
    // what it holds of the system's privileges.
    let log = log_of(&layout);
    println!("its log after the start:\n{log}");
    let start = log
        .lines()
        .find(|line| line.contains(" starts as "))
        .expect("a line about the start");
    assert!(start.contains(" starts as S-1-5-18, with the privileges "));
    for kept in installed::PRIVILEGES {
        assert!(start.contains(kept), "{start}");
    }
    for taken_off in NOT_KEPT {
        assert!(!start.contains(taken_off), "{start}");
    }
    assert!(log.contains(&format!("signatures from {}", layout.sigdb().display())));
    assert!(log.contains(&format!("listening at {endpoint}")));

    // A folder that the users of the computer may read, with one folder
    // in it that only administrators and the system may. A threat in
    // each.
    let (_keep_scanned, dir) = folder();
    icacls(&dir, &["/grant", &format!("{USERS}:(OI)(CI)RX")]);
    tree(&dir.join("open"), 6, 1);
    let closed = dir.join("closed");
    fs::create_dir(&closed).unwrap();
    icacls(
        &closed,
        &[
            "/inheritance:r",
            "/grant",
            &format!("{ADMINISTRATORS}:(OI)(CI)F"),
            "/grant",
            &format!("{THE_SYSTEM}:(OI)(CI)F"),
        ],
    );
    fs::write(closed.join("kept-from-users.bin"), threat(7)).unwrap();

    // The test itself is an administrator, and may read both.
    let report = report_of(&mut administrator, &dir);
    println!(
        "a scan for the test: {} files, {} detected, {} folders skipped",
        report.stats.files_scanned, report.stats.detections, report.stats.folders_skipped
    );
    assert_eq!(report.stats.files_scanned, 8);
    assert_eq!(report.stats.detections, 2);
    assert_eq!(report.stats.folders_skipped, 0);

    // A user without an administrator's rights. Its scan stops at the
    // closed folder, although the service itself is the system and may
    // read everything. The user is there to the end of the test, and so
    // is a folder that it can write to, for what its programs print.
    let second = second::may_be_made().then(|| {
        let user = second::User::make();
        let logged_on = user.log_on();
        (user, logged_on)
    });
    let (_keep_printed, printed) = folder();
    icacls(&printed, &["/grant", &format!("{USERS}:(OI)(CI)M")]);
    let installed_command_line = layout.command_line();
    if let Some((user, logged_on)) = &second {
        println!("the second user is {}", user.sid);

        let stream = logged_on.act(|| endpoint.connect()).unwrap();
        let mut second_user = Client::connect(stream, "test").unwrap();
        let caller = second_user.status().unwrap().caller.unwrap();
        println!(
            "the service takes this caller for {}, with administrator rights: {}",
            caller.user, caller.administrator
        );
        assert_eq!(caller.user, user.sid);
        assert!(!caller.administrator);

        // And not at the low level, where the part of a browser runs
        // that reads web pages.
        let low = turned_away(
            logged_on.at_the_low_level().act(|| endpoint.connect()),
            "the second user at the low level",
        );
        println!("the second user at the low level, at the pipe: {low}");
        assert_eq!(low.raw_os_error(), Some(5));

        let report = report_of(&mut second_user, &dir);
        println!(
            "its scan: {} files, {} detected, {} folders skipped: {:?}",
            report.stats.files_scanned,
            report.stats.detections,
            report.stats.folders_skipped,
            report.skipped
        );
        assert_eq!(report.stats.files_scanned, 7);
        assert_eq!(report.stats.detections, 1);
        assert_eq!(report.stats.folders_skipped, 1);
        assert_eq!(report.skipped.len(), 1);
        assert!(report.skipped[0].folder);
        assert_eq!(report.skipped[0].reason, SkipReason::AccessDenied);
        assert_eq!(report.skipped[0].path, closed);
        let told = serde_json::to_string(&report).unwrap();
        assert!(!told.contains("kept-from-users"), "{told}");

        let refused = second_user
            .scan(vec![text(&closed.join("kept-from-users.bin"))], &mut |_| {})
            .unwrap_err();
        println!("asked for the file in the closed folder: {refused}");
        assert_eq!(refused.code(), Some(ErrorCode::NotFound));

        // What the service keeps is closed to the user, and its
        // programs can be read and not changed. A user who could put a
        // file next to the service's program would have the system
        // read it.
        let listed = logged_on.act(|| fs::read_dir(&layout.state).map(drop));
        let read = logged_on.act(|| fs::read(layout.log()).map(drop));
        println!(
            "the second user tried to list the folder of the state: {listed:?}; and to read \
             the log: {read:?}"
        );
        assert_eq!(
            listed.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            read.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        logged_on
            .act(|| fs::metadata(layout.service_program()))
            .unwrap();
        let planted = logged_on.act(|| fs::write(layout.rules(), b"not rules"));
        let replaced = logged_on.act(|| fs::write(layout.service_program(), b"not a program"));
        println!(
            "the second user tried to put a rule bundle next to the service: {planted:?}; and \
             to write over its program: {replaced:?}"
        );
        assert_eq!(
            planted.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(replaced.is_err());
        assert!(!layout.rules().exists());

        // And the user cannot stop the service.
        let stopped = logged_on.act(|| installed::stop(Duration::from_secs(1)));
        println!("the second user tried to stop the service: {stopped:?}");
        assert_eq!(
            stopped.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            installed::registered().unwrap().unwrap().state,
            State::Running
        );

        // Whose scans a caller is told of, and whose it can stop. A
        // scan is its caller's, and an administrator's to see and to
        // stop. That is the one thing so far that the service does for
        // a caller with an administrator's rights and not for one
        // without, so it is gone through here with the two real users.
        // Everything else of that kind comes with later pieces: the
        // history, the settings, the quarantine.
        //
        // The test, with an administrator's rights, asks for a scan
        // that lasts: of the folder in which Windows keeps its own
        // programs. The second user is not told that it runs. Asked to
        // stop it by its number, which the user could have guessed
        // because the numbers count up, the service answers as for a
        // scan that is not there, and the scan goes on.
        let lasting = text(&PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32"));
        let mut administrator_again = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
        let (job, scan) = lasting_scan(endpoint.connect().unwrap(), &lasting);
        let told = second_user.status().unwrap().jobs;
        let told_as_administrator = administrator_again.status().unwrap().jobs;
        println!(
            "the test asked for a scan that lasts, scan {job}; of scans that run, the second \
             user is told {told:?} and an administrator {told_as_administrator:?}"
        );
        assert!(told.is_empty());
        assert_eq!(told_as_administrator, [job]);
        let stopped = second_user.cancel(job).unwrap();
        thread::sleep(Duration::from_millis(300));
        let still = administrator_again.status().unwrap().jobs;
        println!(
            "the second user asked to stop scan {job}: the answer says stopped: {stopped}; \
             after it, of scans that run an administrator is told {still:?}"
        );
        assert!(!stopped);
        assert_eq!(still, [job], "the scan did not go on");
        // The service's log has the request of nobody who may not make
        // it, and has the test's own a moment later.
        let asked = format!("scan {job}: asked to stop");
        assert!(!log_of(&layout).contains(&asked));
        assert!(administrator_again.cancel(job).unwrap());
        assert!(log_of(&layout).contains(&asked));
        let report: ScanReport =
            serde_json::from_value(scan.join().unwrap().unwrap().report).unwrap();
        println!(
            "the test stopped it itself, from a second connection: its report says cancelled: {}",
            report.cancelled
        );
        assert!(report.cancelled);

        // The other way round. The second user asks for the scan that
        // lasts and is told of it, as its own. So is the test, because
        // it asks with an administrator's rights, and it can stop it.
        let stream = logged_on.act(|| endpoint.connect()).unwrap();
        let (job, scan) = lasting_scan(stream, &lasting);
        let told = second_user.status().unwrap().jobs;
        let told_as_administrator = administrator_again.status().unwrap().jobs;
        assert_eq!(told, [job]);
        assert_eq!(told_as_administrator, [job]);
        assert!(administrator_again.cancel(job).unwrap());
        let report: ScanReport =
            serde_json::from_value(scan.join().unwrap().unwrap().report).unwrap();
        println!(
            "the second user asked for a scan that lasts, scan {job}: the user and an \
             administrator are told of it, and the test stopped it: its report says \
             cancelled: {}",
            report.cancelled
        );
        assert!(report.cancelled);

        // What has ended is counted the same way: for the user the
        // user's own scans, for an administrator everybody's.
        let own = second_user.status().unwrap().scans_finished;
        let everybodys = administrator_again.status().unwrap().scans_finished;
        println!(
            "of scans that have ended, the second user is told {own} and an administrator \
             {everybodys}"
        );
        assert!(own >= 2, "the user's own scans are not counted");
        assert!(
            everybodys >= own + 2,
            "an administrator is not told of everybody's"
        );
        drop((second_user, administrator_again));

        // The same from a program that the second user starts. Until
        // here the second user was a thread of this test that acted as
        // the user while it connected. Now Windows starts a program
        // for the user, with the user's own logon, environment and
        // rights, and that program is the command line as it was
        // installed.
        //
        // First what such a program is, asked of Windows' own tool from
        // inside one: logged on as somebody at the keyboard is, which is
        // what lets it in at the service's pipe; of medium integrity,
        // which is a program without an administrator's rights; and not
        // in the administrators' group at all.
        let windows = PathBuf::from(std::env::var("SystemRoot").unwrap());
        let groups = user
            .run(
                &windows.join("System32").join("whoami.exe"),
                &["/groups", "/fo", "csv", "/nh"],
                &printed,
            )
            .unwrap();
        println!(
            "the groups of a program that the second user started:\n{}",
            groups.stdout
        );
        assert_eq!(groups.code, 0, "{}", groups.stderr);
        assert!(
            groups.stdout.contains("\"S-1-5-4\""),
            "not logged on interactively"
        );
        assert!(
            groups.stdout.contains("\"S-1-16-8192\""),
            "not of medium integrity"
        );
        assert!(
            !groups.stdout.contains("\"S-1-5-32-544\""),
            "an administrator"
        );

        let status = user
            .run(&installed_command_line, &["service", "status"], &printed)
            .unwrap();
        println!(
            "`warden service status`, started by the second user (exit code {}):\n{}{}",
            status.code, status.stdout, status.stderr
        );
        assert_eq!(status.code, 0);
        assert!(
            status
                .stdout
                .contains(&format!("Calling as      {}\n", user.sid)),
            "{}",
            status.stdout
        );
        assert!(status.stdout.contains("Installed       for all users"));

        let scan = user
            .run(
                &installed_command_line,
                &["service", "scan", &text(&dir), "--json", "--no-progress"],
                &printed,
            )
            .unwrap();
        println!(
            "`warden service scan` of the folder, started by the second user: exit code {}; {}",
            scan.code,
            scan.stderr.trim()
        );
        // 1 is the exit code that says something was found.
        assert_eq!(scan.code, 1, "{}", scan.stderr);
        let report: ScanReport = serde_json::from_str(&scan.stdout).unwrap();
        println!(
            "its report: {} files, {} detected, {} folders skipped",
            report.stats.files_scanned, report.stats.detections, report.stats.folders_skipped
        );
        assert_eq!(report.stats.files_scanned, 7);
        assert_eq!(report.stats.detections, 1);
        assert_eq!(report.stats.folders_skipped, 1);
        assert_eq!(report.skipped[0].path, closed);
        assert!(!scan.stdout.contains("kept-from-users"), "{}", scan.stdout);

        let refused = user
            .run(
                &installed_command_line,
                &[
                    "service",
                    "scan",
                    &text(&closed.join("kept-from-users.bin")),
                    "--no-progress",
                ],
                &printed,
            )
            .unwrap();
        println!(
            "`warden service scan` of the file in the closed folder: exit code {}; {}",
            refused.code,
            refused.stderr.trim()
        );
        assert_eq!(refused.code, 2);
        assert!(refused.stdout.is_empty(), "{}", refused.stdout);
        assert!(
            refused.stderr.contains("Access is denied"),
            "{}",
            refused.stderr
        );
    } else {
        println!(
            "the part with a second user was not run: WARDEN_SECOND_USER_TESTS does not say {}",
            second::MAY_BE_CHANGED
        );
    }

    // The settings. They are the first thing that the service keeps
    // from one run to the next, and changing one is the first request
    // that takes an administrator's rights: it changes what the service
    // does for everybody. The setting that is tried here is whether
    // scans look inside archives, so there is a folder whose one threat
    // is inside one. Users may read the folder.
    let (_keep_packed, packed) = folder();
    icacls(&packed, &["/grant", &format!("{USERS}:(OI)(CI)RX")]);
    tree(&packed, 2, 0);
    fs::write(
        packed.join("packed.zip"),
        common::zip_of(&[("inside/payload.bin", &threat(9))]),
    )
    .unwrap();
    let settings_file = layout.state.join("settings.json");
    let on = Settings {
        archives: true,
        ..Settings::default()
    };
    let off = Settings {
        archives: false,
        ..Settings::default()
    };
    // The settings while a file of them cannot be used, and after a
    // change that did not name the lists of revoked certificates: the
    // lists are off. Somebody may have switched them off in the file
    // that cannot be used, and what it held is not known. And the two
    // sentences that the installed service has for it, which has two
    // ways to ask about a signature: one for as long as the file is
    // said to be put aside or in the way, and one in the answer to the
    // change that ends that.
    let lists_off = |settings: Settings| Settings {
        revocation_lists: false,
        ..settings
    };
    let lists_held = "the lists of revoked certificates are switched off until an administrator \
                      switches them on: what the file held is not known, and it may have said \
                      that none is to be fetched";
    let lists_stay_off = "the lists of revoked certificates stay switched off, as they have \
                          been since a file of the settings could not be used. Switching them \
                          on is a change of its own, of the setting revocation_lists";
    // The test's own account, as `icacls` takes one.
    let own_account = format!("*{}", caller.user);

    // As installed: archives are unpacked, there is nothing to say
    // about the state, and `status` has what the service scans with.
    let status = administrator.status().unwrap();
    println!(
        "what the service says it scans with: {}",
        serde_json::to_string(&status.runs_with).unwrap()
    );
    println!(
        "what it is set to as installed: {:?}; what it has to say about its state: {:?}",
        status.settings, status.notes
    );
    assert_eq!(status.settings, Some(on));
    assert!(status.notes.is_empty(), "{:?}", status.notes);
    let runs_with = status.runs_with.expect("what the service scans with");
    assert!(
        runs_with["detectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|detector| detector["id"] == "hash"
                && detector["details"]["database_signatures"] == u64::from(common::THREATS)),
        "{runs_with}"
    );
    assert_eq!(runs_with["trust_check"]["available"], true, "{runs_with}");
    let found = report_of(&mut administrator, &packed);
    println!(
        "a scan of a folder whose one threat is inside an archive: {} files, {} detected; \
         archives unpacked: {}",
        found.stats.files_scanned, found.stats.detections, found.archives
    );
    assert!(found.archives);
    assert_eq!(found.stats.detections, 1);

    // The second user reads the settings and is refused the change, and
    // is not told who changed what: as a thread of this test that acts
    // as the user, and as a program that Windows starts for the user.
    if let Some((user, logged_on)) = &second {
        let stream = logged_on.act(|| endpoint.connect()).unwrap();
        let mut second_user = Client::connect(stream, "test").unwrap();
        let read = second_user.settings().unwrap();
        let refused = second_user.set(Setting::Archives(false)).unwrap_err();
        let not_told = second_user.changes(0).unwrap_err();
        println!(
            "the second user reads the settings: {read:?}; asked to switch archives off: \
             {refused}; asked who changed what: {not_told}"
        );
        assert_eq!(read, (on, vec![]));
        assert_eq!(refused.code(), Some(ErrorCode::NeedsAdministrator));
        assert_eq!(not_told.code(), Some(ErrorCode::NeedsAdministrator));
        // The refusal ended nothing: the same connection goes on.
        assert_eq!(second_user.settings().unwrap().0, on);
        drop(second_user);

        let shown = user
            .run(&installed_command_line, &["service", "settings"], &printed)
            .unwrap();
        println!(
            "`warden service settings`, started by the second user (exit code {}):\n{}{}",
            shown.code, shown.stdout, shown.stderr
        );
        assert_eq!(shown.code, 0);
        assert!(
            shown.stdout.contains("Archives        on: "),
            "{}",
            shown.stdout
        );
        for words in [
            &["service", "set", "archives", "off"][..],
            &["service", "changes"][..],
        ] {
            let refused = user.run(&installed_command_line, words, &printed).unwrap();
            println!(
                "`warden {}`, started by the second user: exit code {}; {}",
                words.join(" "),
                refused.code,
                refused.stderr.trim()
            );
            assert_eq!(refused.code, 2);
            assert!(refused.stdout.is_empty(), "{}", refused.stdout);
            assert!(
                refused.stderr.contains(
                    "takes administrator rights at the service that is installed on this \
                     computer"
                ),
                "{}",
                refused.stderr
            );
        }
    }
    // Nothing was changed by any of that, and nothing was written.
    assert_eq!(administrator.settings().unwrap(), (on, vec![]));
    assert!(!settings_file.exists());
    assert_eq!(administrator.changes(0).unwrap().changes, []);

    // The test, with an administrator's rights, switches archives off.
    let answered = administrator.set(Setting::Archives(false)).unwrap();
    println!("the test switched archives off, and the service answers: {answered:?}");
    assert_eq!(answered, (off, vec![]));
    let on_disk = fs::read_to_string(&settings_file).unwrap();
    println!("{} now holds:\n{on_disk}", settings_file.display());
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&on_disk).unwrap(),
        serde_json::json!({"archives": false, "revocation_lists": true, "layout": 2})
    );
    let record = administrator.changes(0).unwrap();
    println!("the record of who changed what: {:?}", record.changes);
    assert!(record.notes.is_empty(), "{:?}", record.notes);
    assert_eq!(record.changes.len(), 1);
    assert_eq!(record.changes[0].who, caller.user);
    assert_eq!(record.changes[0].what, "settings.archives");
    assert!(
        log_of(&layout).contains(&format!(
            "settings.archives changed from true to false by {}",
            caller.user
        )),
        "{}",
        log_of(&layout)
    );

    // The same scan finds nothing now, and its report says that nobody
    // looked into the archive.
    let missed = report_of(&mut administrator, &packed);
    println!(
        "the same scan with archives switched off: {} files, {} detected; archives unpacked: {}",
        missed.stats.files_scanned, missed.stats.detections, missed.archives
    );
    assert!(!missed.archives);
    assert_eq!(missed.stats.detections, 0);
    assert_eq!(missed.stats.files_scanned, found.stats.files_scanned);

    if let Some((user, logged_on)) = &second {
        // The file is the service's own. A user who could write it
        // would have set the service for everybody.
        let read = logged_on.act(|| fs::read(&settings_file).map(drop));
        let written = logged_on.act(|| fs::write(&settings_file, b"{}"));
        println!(
            "the second user tried to read the file of the settings: {read:?}; and to write \
             it: {written:?}"
        );
        assert_eq!(
            read.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            written.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );

        // What the user's program is told now, and what its scan says.
        let shown = user
            .run(&installed_command_line, &["service", "settings"], &printed)
            .unwrap();
        println!(
            "`warden service settings`, started by the second user (exit code {}):\n{}{}",
            shown.code, shown.stdout, shown.stderr
        );
        assert_eq!(shown.code, 0);
        assert!(
            shown.stdout.contains("Archives        off: "),
            "{}",
            shown.stdout
        );
        let scan = user
            .run(
                &installed_command_line,
                &["service", "scan", &text(&packed), "--no-progress"],
                &printed,
            )
            .unwrap();
        println!(
            "`warden service scan` of the folder with the archive, started by the second \
             user: exit code {}; {}\n{}",
            scan.code,
            scan.stderr.trim(),
            scan.stdout
        );
        // 0 is the exit code of a scan that found nothing. That it
        // looked into no archive is in what it prints.
        assert_eq!(scan.code, 0, "{}", scan.stderr);
        assert!(
            scan.stdout
                .contains("Archives    not unpacked: that was switched off for this scan"),
            "{}",
            scan.stdout
        );
    }

    // The folders that scans leave out. Naming one takes an
    // administrator's rights, and so does reading the list: a list of
    // what is not scanned is where a program goes that does not want to
    // be found. A folder is left out as that folder and for where it
    // really is, which Windows says of what is open, whatever path a
    // scan comes by.
    //
    // A folder that the users of the computer may write into, as a
    // second drive often is, with a folder of games in it that an
    // administrator wants left out, a vault, and a folder that is
    // scanned. A threat in each.
    let (_keep_left, left) = folder();
    icacls(&left, &["/grant", &format!("{USERS}:(OI)(CI)M")]);
    let games = left.join("Games");
    let vault = left.join("vault");
    for (folder, number) in [(&games, 11), (&vault, 12), (&left.join("scanned"), 13)] {
        fs::create_dir(folder).unwrap();
        fs::write(folder.join("threat.bin"), threat(number)).unwrap();
    }
    assert_eq!(report_of(&mut administrator, &left).stats.detections, 3);
    assert_eq!(administrator.status().unwrap().exclusions, Some(0));

    if let Some((user, logged_on)) = &second {
        // The second user is refused the list and every change of it,
        // as a thread of this test and as a program of the user's own.
        let stream = logged_on.act(|| endpoint.connect()).unwrap();
        let mut second_user = Client::connect(stream, "test").unwrap();
        let not_told = second_user.exclusions().unwrap_err();
        let not_named = second_user.exclude(text(&games)).unwrap_err();
        let not_taken_back = second_user.include(1).unwrap_err();
        println!(
            "the second user asked which folders scans leave out: {not_told}; asked to have one \
             left out: {not_named}; asked to take one back: {not_taken_back}"
        );
        for refused in [&not_told, &not_named, &not_taken_back] {
            assert_eq!(refused.code(), Some(ErrorCode::NeedsAdministrator));
        }
        let refused = user
            .run(
                &installed_command_line,
                &["service", "exclusions", "add", &text(&games)],
                &printed,
            )
            .unwrap();
        println!(
            "`warden service exclusions add`, started by the second user (exit code {}): {}{}",
            refused.code,
            refused.stdout,
            refused.stderr.trim()
        );
        assert_eq!(refused.code, 2);
        assert!(
            refused
                .stderr
                .contains("takes administrator rights at the service that is installed"),
            "{}",
            refused.stderr
        );
    }
    assert!(!layout.state.join("exclusions.json").exists());

    // The test, with an administrator's rights, names the folder of
    // games. The answer says what the service sees about it: every user
    // can put files into it, because the folder above gives them that.
    let named = administrator.exclude(text(&games)).unwrap();
    println!(
        "the test asked to have a folder left out, and the service answered: {}",
        serde_json::to_string_pretty(&named).unwrap()
    );
    assert_eq!(named.added, Some(1));
    let entry = &named.folders[0];
    assert_eq!(entry.stands, Stands::LeftOut);
    assert_eq!(entry.by, caller.user);
    assert!(entry.place.ends_with("\\Games"), "{}", entry.place);
    assert!(
        entry
            .notes
            .contains(&"every user of this computer can put files into it".to_owned()),
        "{:?}",
        entry.notes
    );
    assert!(
        entry
            .notes
            .contains(&"when it was named, there was no folder below it".to_owned()),
        "{:?}",
        entry.notes
    );
    // What the service wrote down: where the folder really is, by the
    // volume's own name, and the folder's own number.
    let file: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(layout.state.join("exclusions.json")).unwrap())
            .unwrap();
    println!("the file of the list: {file}");
    assert!(
        file["folders"][0]["volume"]
            .as_str()
            .unwrap()
            .starts_with("\\\\?\\Volume{"),
        "{file}"
    );
    assert_eq!(
        file["folders"][0]["names"]
            .as_array()
            .unwrap()
            .last()
            .unwrap(),
        "Games"
    );
    // And who owns the folder, and the mark that the service gave it
    // when it was named: a folder is known by its number, by its owner
    // and by its mark.
    assert!(
        file["folders"][0]["owner"]
            .as_str()
            .unwrap()
            .starts_with("S-1-"),
        "{file}"
    );
    let mark = file["folders"][0]["mark"].as_str().unwrap().to_owned();
    assert_eq!(mark.len(), 32, "{file}");
    assert!(mark.bytes().all(|byte| byte.is_ascii_hexdigit()), "{file}");
    // Windows' own tool shows the same mark on the folder: the one
    // thing that the service wrote to it.
    let asked = Command::new("fsutil")
        .args(["objectid", "query"])
        .arg(&games)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&asked.stdout);
    println!(
        "the mark in the list: {mark}; `fsutil objectid query` of the folder (exit code {:?}):\n\
         {said}{}",
        asked.status.code(),
        String::from_utf8_lossy(&asked.stderr)
    );
    assert!(asked.status.success());
    assert!(
        said.lines()
            .any(|line| line.starts_with("Object ID") && line.trim_end().ends_with(&mark)),
        "{said}"
    );
    // How the list stands, as an administrator is told of it: its one
    // folder is left out, and whether others can write into it.
    let status = administrator.status().unwrap();
    println!(
        "the status says of the list, to an administrator: {:?} folders, {:?} resting, {:?} \
         that others can write into",
        status.exclusions, status.exclusions_resting, status.exclusions_open
    );
    assert_eq!(
        (status.exclusions, status.exclusions_resting),
        (Some(1), Some(0))
    );
    assert!(status.exclusions_open.is_some());
    // The command line of the installed service shows the list to the
    // test, which is an administrator.
    let shown = Command::new(&installed_command_line)
        .args(["service", "exclusions"])
        .output()
        .unwrap();
    println!(
        "`warden service exclusions`, started by the test (exit code {:?}):\n{}{}",
        shown.status.code(),
        String::from_utf8_lossy(&shown.stdout),
        String::from_utf8_lossy(&shown.stderr)
    );
    assert!(shown.status.success());
    assert!(String::from_utf8_lossy(&shown.stdout).contains("     scans leave it out\n"));
    // The test's own scan leaves it out too.
    let own = report_of(&mut administrator, &left);
    assert_eq!(own.stats.detections, 2);
    assert_eq!(own.stats.folders_left_out + own.stats.files_left_out, 1);

    if let Some((user, logged_on)) = &second {
        let stream = logged_on.act(|| endpoint.connect()).unwrap();
        let mut second_user = Client::connect(stream, "test").unwrap();
        // The second user is told how many folders there are, and not
        // how they stand. Its scan leaves the folder out and says so.
        let status = second_user.status().unwrap();
        assert_eq!(
            (
                status.exclusions,
                status.exclusions_resting,
                status.exclusions_open
            ),
            (Some(1), None, None)
        );
        let report = report_of(&mut second_user, &left);
        println!(
            "the second user's scan of the folder above: {} files, {} detected; left out: {} \
             folders and {} files: {:?}; the system did not say where {} files or folders are{}",
            report.stats.files_scanned,
            report.stats.detections,
            report.stats.folders_left_out,
            report.stats.files_left_out,
            report.left_out,
            report.stats.places_not_told,
            report
                .place_not_told_because
                .as_deref()
                .map(|why| format!(" ({why})"))
                .unwrap_or_default()
        );
        assert_eq!(report.stats.files_scanned, 2);
        assert_eq!(report.stats.detections, 2);
        assert!(
            report
                .detections
                .iter()
                .all(|detection| !detection.path.starts_with(&games)),
            "{:?}",
            report.detections
        );
        // The folder is passed over as a folder if Windows tells the
        // thread that lists, which acts as the second user, where the
        // folder is. If it does not, the folder is walked and its one
        // file is left out by its own answer. Either is the rule, and
        // which of the two it was is printed above.
        assert_eq!(
            report.stats.folders_left_out + report.stats.files_left_out,
            1
        );
        assert!(report.left_out[0].path.starts_with(&games));
        // Asked for by name: nothing is scanned, and neither the words
        // nor the exit code are those of a scan that found nothing.
        let scan = user
            .run(
                &installed_command_line,
                &["service", "scan", &text(&games), "--no-progress"],
                &printed,
            )
            .unwrap();
        println!(
            "`warden service scan` of the folder that is left out, started by the second user: \
             exit code {}; {}\n{}",
            scan.code,
            scan.stderr.trim(),
            scan.stdout
        );
        assert_eq!(scan.code, 3, "{}", scan.stderr);
        assert!(
            scan.stdout.contains("Nothing was scanned: "),
            "{}",
            scan.stdout
        );
        assert!(!scan.stdout.contains("No threats found"), "{}", scan.stdout);
        let status = user
            .run(&installed_command_line, &["service", "status"], &printed)
            .unwrap();
        assert!(
            status.stdout.contains(
                "Left out        1 folder in the list of what scans through the service leave \
                 out. Which, and whether each is left out at this moment, is told to \
                 administrators."
            ),
            "{}",
            status.stdout
        );

        // A drive letter that the second user makes up for the folder
        // above changes nothing: the folder is left out for where it
        // is, and a letter is not part of that.
        let letter = second::free_letter();
        let lettered = {
            let _drive = logged_on.act(|| second::Drive::define(letter, &left));
            report_of(&mut second_user, Path::new(&format!("{letter}:\\")))
        };
        println!(
            "the same through a drive letter of the second user's own, {letter}: {} files, {} \
             detected; left out: {:?}",
            lettered.stats.files_scanned, lettered.stats.detections, lettered.left_out
        );
        assert_eq!(lettered.stats.detections, 2);
        assert_eq!(
            lettered.stats.folders_left_out + lettered.stats.files_left_out,
            1
        );

        // A file in the folder that has a second name outside it, which
        // the second user gives it. It is read by that other name, and
        // asked for by its name in the folder it is scanned too: a file
        // with more than one name is never left out.
        let second_name = left.join("scanned").join("also-in-games.bin");
        logged_on
            .act(|| fs::hard_link(games.join("threat.bin"), &second_name))
            .unwrap();
        let report = report_of(&mut second_user, &left);
        let by_its_name_there = report_of(&mut second_user, &games.join("threat.bin"));
        println!(
            "with a second name for the file in it, outside it: a scan of the folder above \
             detects {}; a scan of the file by its name in the folder: {} files, {} detected, \
             {} scanned for their second name",
            report.stats.detections,
            by_its_name_there.stats.files_scanned,
            by_its_name_there.stats.detections,
            by_its_name_there.stats.scanned_with_more_names
        );
        // Three, and one more if the folder was walked and its file was
        // asked by itself: then that file is read by both its names.
        assert_eq!(
            report.stats.detections,
            3 + report.stats.scanned_with_more_names
        );
        assert!(
            report
                .detections
                .iter()
                .any(|detection| detection.path == second_name),
            "{:?}",
            report.detections
        );
        assert_eq!(by_its_name_there.stats.detections, 1);
        assert_eq!(by_its_name_there.stats.scanned_with_more_names, 1);
        logged_on.act(|| fs::remove_file(&second_name)).unwrap();

        // The folder goes, and the second user makes a folder under its
        // name, with a threat in it. It is another folder, and the list
        // says so to the administrator. Reading the list changes
        // nothing.
        fs::remove_dir_all(&games).unwrap();
        logged_on
            .act(|| {
                fs::create_dir(&games)?;
                fs::write(games.join("threat.bin"), threat(15))
            })
            .unwrap();
        let entry = administrator.exclusions().unwrap().folders.remove(0);
        println!(
            "with a folder of the user's under its name: {:?}: {:?}",
            entry.stands, entry.notes
        );
        assert_eq!(entry.stands, Stands::AnotherFolder);
        assert!(
            entry.notes[0].starts_with("there is another folder at its place now"),
            "{:?}",
            entry.notes
        );
        // In its place the user then puts a link, to a folder of its
        // own with a threat in it. The link is of the kind that every
        // user may make. A script of the test's makes it, started by
        // the user: the command interpreter has the one command for it.
        let users_own = left.join("users-own");
        logged_on
            .act(|| {
                fs::remove_file(games.join("threat.bin"))?;
                fs::remove_dir(&games)?;
                fs::create_dir(&users_own)?;
                fs::write(users_own.join("threat.bin"), threat(14))
            })
            .unwrap();
        let link = printed.join("link.cmd");
        fs::write(&link, "@mklink /J %1 %2\r\n").unwrap();
        let linked = user
            .run(&link, &[&text(&games), &text(&users_own)], &printed)
            .unwrap();
        println!(
            "the second user puts a link where the folder was (exit code {}): {}{}",
            linked.code,
            linked.stdout.trim(),
            linked.stderr.trim()
        );
        assert_eq!(linked.code, 0, "{}", linked.stderr);
        let entry = administrator.exclusions().unwrap().folders.remove(0);
        println!("the entry then: {:?}: {:?}", entry.stands, entry.notes);
        assert_eq!(entry.stands, Stands::AnotherFolder);
        assert!(
            entry.notes[0].starts_with("there is a link at its place now, which is scanned"),
            "{:?}",
            entry.notes
        );
        // The list has its folder still, and nothing is left out for
        // it: the status says so to an administrator.
        let status = administrator.status().unwrap();
        assert_eq!(
            (status.exclusions, status.exclusions_resting),
            (Some(1), Some(1))
        );

        // The user's own scan sees it. It says that a folder of the
        // list was not left out, and that the service took it out of
        // the list: a folder that is made there later is another
        // folder, whatever it is made to look like.
        let scan = user
            .run(
                &installed_command_line,
                &["service", "scan", &text(&left), "--no-progress"],
                &printed,
            )
            .unwrap();
        println!(
            "`warden service scan` of the folder above, started by the second user, with a \
             link where the folder of the list was: exit code {}; {}",
            scan.code,
            scan.stderr.trim()
        );
        assert_eq!(scan.code, 1, "{}", scan.stderr);
        assert!(
            scan.stderr.contains(
                "note: 1 folder of the list of what scans leave out was not left out by this \
                 scan: it was not there, was not the folder that was named, or could not be \
                 looked at. The service has taken 1 folder out of that list: "
            ),
            "{}",
            scan.stderr
        );
        assert_eq!(administrator.exclusions().unwrap().folders, []);
        let status = administrator.status().unwrap();
        assert_eq!(
            (status.exclusions, status.exclusions_resting),
            (Some(0), Some(0))
        );
        // The record of changes has it as the service's own, with what
        // an administrator needs to name the folder again.
        let ended = administrator.changes(0).unwrap().changes.pop().unwrap();
        println!(
            "the record of changes, about the folder that was taken out: {} by {:?} {:?}: {} -> \
             {}: {:?}",
            ended.what, ended.by, ended.who, ended.from, ended.to, ended.reason
        );
        assert_eq!(ended.what, "exclusions.ended");
        assert_eq!(ended.by, By::Service);
        assert_eq!(ended.from["id"], serde_json::json!(1));
        assert_eq!(ended.from["named_by"], serde_json::json!(caller.user));
        assert!(
            ended
                .reason
                .as_deref()
                .unwrap()
                .contains(" started, there was a link at its place. "),
            "{:?}",
            ended.reason
        );

        // From above, the link is a link and is not followed, and the
        // user's folder is scanned where it is. Asked for by the name
        // that the folder had, what the link leads to is scanned.
        let from_above = report_of(&mut second_user, &left);
        let by_the_old_name = report_of(&mut second_user, &games);
        println!(
            "a scan of the folder above: {} detected, {} links not followed, left out: {:?}; a \
             scan by the name that the folder had: {} files, {} detected, left out: {:?}",
            from_above.stats.detections,
            from_above.stats.links_not_followed,
            from_above.left_out,
            by_the_old_name.stats.files_scanned,
            by_the_old_name.stats.detections,
            by_the_old_name.left_out
        );
        assert_eq!(from_above.stats.detections, 3);
        assert_eq!(from_above.stats.links_not_followed, 1);
        assert!(from_above.left_out.is_empty());
        assert_eq!(by_the_old_name.stats.detections, 1);
        assert!(by_the_old_name.left_out.is_empty());
    }

    // A second folder, which stays in the list to the end. Its name is
    // then written in other letters: Windows opens it by the old ones,
    // it is the same folder, and it is left out where it is now.
    assert_eq!(administrator.exclude(text(&vault)).unwrap().added, Some(2));
    fs::rename(&vault, left.join("VAULT")).unwrap();
    let listed = administrator.exclusions().unwrap();
    let entry = listed.folders.last().unwrap();
    println!(
        "a folder whose name was written in other letters after it was named: {:?}, at {}",
        entry.stands, entry.place
    );
    assert_eq!(entry.stands, Stands::LeftOut);
    assert!(entry.place.ends_with("\\VAULT"), "{}", entry.place);
    // With a second user, the folder of games was replaced above, and
    // its entry was taken out of the list. Without one it is still the
    // folder that was named, and in the list.
    let left_out_now = if second.is_some() { 1 } else { 2 };
    let report = report_of(&mut administrator, &left);
    assert_eq!(
        report.stats.folders_left_out + report.stats.files_left_out,
        left_out_now
    );
    assert!(
        report
            .left_out
            .iter()
            .any(|left_out| left_out.path.starts_with(left.join("VAULT"))),
        "{:?}",
        report.left_out
    );
    let exclusions_before_the_stop = administrator.exclusions().unwrap();
    let record = administrator.changes(0).unwrap();
    println!(
        "the record of changes has, about the list: {:?}",
        record
            .changes
            .iter()
            .filter(|change| change.what.starts_with("exclusions"))
            .map(|change| format!("{} {} -> {}", change.what, change.from, change.to))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        record
            .changes
            .iter()
            .filter(|change| change.what == "exclusions.added" && change.who == caller.user)
            .count(),
        2
    );

    // The history of scans, the second thing that the service keeps.
    // Every scan that got a number since the service was installed is
    // in it. An administrator is told of all of them, in the order in
    // which they ran, and that order is across two files: the scans
    // that were asked for with an administrator's rights are in one,
    // the others in another.
    let users_file = layout.state.join(USERS_FILE);
    let administrators_file = layout.state.join(ADMINISTRATORS_FILE);
    let all = administrator.history(0).unwrap();
    println!(
        "the history of scans, as an administrator is told of it: {} scans, {} left out; the \
         service says about it: {:?}",
        all.scans.len(),
        all.omitted,
        all.notes
    );
    for scan in &all.scans {
        println!(
            "  {}  {:?}  {}{}  {}",
            scan.started,
            scan.ending,
            scan.who,
            if scan.administrator {
                ", with administrator rights"
            } else {
                ""
            },
            scan.scan
        );
    }
    assert!(all.of_everybody);
    assert_eq!(all.omitted, 0);
    assert!(all.notes.is_empty(), "{:?}", all.notes);
    // As many as the service counts as ended since it started: none is
    // missing from the history, and none is in it twice.
    let status = administrator.status().unwrap();
    assert!(status.jobs.is_empty());
    assert_eq!(all.scans.len() as u64, status.scans_finished);
    let numbers: Vec<u64> = all
        .scans
        .iter()
        .map(|scan| scan.scan.rsplit_once('-').unwrap().1.parse().unwrap())
        .collect();
    assert!(
        numbers.windows(2).all(|pair| pair[0] < pair[1]),
        "{numbers:?}"
    );
    // Each has its start and its end. Some were stopped, and one, of a
    // file that its caller may not read, failed.
    for scan in &all.scans {
        assert!(scan.start.is_some() && scan.end.is_some(), "{scan:?}");
        assert!(
            matches!(
                scan.ending,
                Ending::Finished | Ending::Stopped | Ending::Failed
            ),
            "{scan:?}"
        );
    }
    assert!(
        all.scans
            .iter()
            .any(|scan| scan.who == caller.user && scan.administrator)
    );
    println!(
        "{} has {} lines",
        administrators_file.display(),
        fs::read_to_string(&administrators_file)
            .unwrap()
            .lines()
            .count()
    );

    if let Some((user, logged_on)) = &second {
        // The second user is told of the scans that the same user asked
        // for, to the letter as the administrator is told of them, but
        // for their names: the numbers in those count up for everybody.
        let stream = logged_on.act(|| endpoint.connect()).unwrap();
        let mut second_user = Client::connect(stream, "test").unwrap();
        let own = second_user.history(0).unwrap();
        let counted = second_user.status().unwrap().scans_finished;
        println!(
            "the second user is told of {} scans, {} left out; the service says about it: \
             {:?}; and of scans that have ended, the user is told {counted}",
            own.scans.len(),
            own.omitted,
            own.notes
        );
        assert!(!own.of_everybody);
        assert_eq!(own.omitted, 0);
        assert!(own.notes.is_empty(), "{:?}", own.notes);
        assert_eq!(own.scans.len() as u64, counted);
        assert!(!own.scans.is_empty());
        assert!(own.scans.len() < all.scans.len());
        let as_the_administrator_is_told: Vec<PastScan> = all
            .scans
            .iter()
            .filter(|scan| scan.who == user.sid && !scan.administrator)
            .map(|scan| PastScan {
                scan: String::new(),
                ..scan.clone()
            })
            .collect();
        assert_eq!(own.scans, as_the_administrator_is_told);
        drop(second_user);

        // The same from the command line that the user starts.
        let shown = user
            .run(
                &installed_command_line,
                &["service", "history", "--limit", "0"],
                &printed,
            )
            .unwrap();
        println!(
            "`warden service history --limit 0`, started by the second user (exit code \
             {}):\n{}{}",
            shown.code, shown.stdout, shown.stderr
        );
        assert_eq!(shown.code, 0);
        assert!(
            shown.stdout.ends_with(
                "These are the scans that this user asked for without administrator rights. \
                 Others are shown to administrators.\n"
            ),
            "{}",
            shown.stdout
        );
        // A line for each scan that begins at the margin, and nobody
        // is named: not the user, and not the test's own account.
        assert_eq!(
            shown
                .stdout
                .lines()
                .filter(|line| !line.starts_with(' ') && !line.starts_with("These are"))
                .count(),
            own.scans.len(),
            "{}",
            shown.stdout
        );
        assert!(!shown.stdout.contains("    by "), "{}", shown.stdout);
        assert!(!shown.stdout.contains(&caller.user), "{}", shown.stdout);
        assert!(
            shown.stdout.contains(&format!("    {}\n", text(&dir))),
            "{}",
            shown.stdout
        );
        assert!(shown.stdout.contains("  failed: "), "{}", shown.stdout);

        // The files of the history are in the folder that is closed to
        // the users of the computer: what the service does not tell a
        // user, the user does not read there either.
        println!(
            "{} has {} lines",
            users_file.display(),
            fs::read_to_string(&users_file).unwrap().lines().count()
        );
        for file in [&users_file, &administrators_file] {
            let read = logged_on.act(|| fs::read(file).map(drop));
            println!("the second user tried to read {}: {read:?}", file.display());
            assert_eq!(
                read.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
    } else {
        // Without a second user, nobody asked without the rights, and
        // the file for such scans was never made.
        assert!(!users_file.exists());
    }
    drop(administrator);

    // Windows stops it, and it says that it stopped because it was
    // asked to.
    let first_process = made.service.process;
    let stopped = installed::stop(PATIENCE).unwrap();
    println!("stopped through the service manager: {stopped:?}");
    assert_eq!(stopped.state, State::Stopped);
    assert_eq!(stopped.stopped_with, None);
    assert_eq!(stopped.windows_error, 0);
    let log = log_of(&layout);
    assert!(log.contains("Windows asks the service to stop"), "{log}");
    assert!(log.trim_end().ends_with(" stopped"), "{log}");
    let nobody = endpoint.connect().unwrap_err();
    println!("a caller while it is stopped: {nobody}");
    assert!(nobody_listens(&nobody));

    // And starts it again, as it does when the computer starts. The log
    // goes on where it was.
    let again = installed::start(PATIENCE).unwrap();
    println!("started again through the service manager: {again:?}");
    assert_eq!(again.state, State::Running);
    assert_ne!(again.process, first_process);
    let second_process = again.process;
    assert_eq!(
        log_of(&layout)
            .lines()
            .filter(|line| line.contains(" starts as "))
            .count(),
        2
    );
    let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    assert!(caller.status().unwrap().jobs.is_empty());

    // The history is still there, to the letter: the service that
    // Windows started just now has it from its files, and has counted
    // no scan of its own yet.
    let kept = caller.history(0).unwrap();
    println!(
        "after the stop and the start, the history has {} scans, and the service has counted \
         {} since it started",
        kept.scans.len(),
        caller.status().unwrap().scans_finished
    );
    assert_eq!(kept, all);
    assert_eq!(caller.status().unwrap().scans_finished, 0);

    // The list of folders that scans leave out is still there, and
    // holds: the service that Windows started just now has it from its
    // file, has looked at each folder again, and leaves the one out
    // that is still the folder that was named.
    let kept = caller.exclusions().unwrap();
    println!(
        "after the stop and the start, the list of folders that scans leave out: {:?}",
        kept.folders
            .iter()
            .map(|folder| (folder.id, folder.stands, folder.place.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(kept, exclusions_before_the_stop);
    assert_eq!(caller.status().unwrap().exclusions, Some(left_out_now));
    assert!(
        log_of(&layout).contains(if left_out_now == 1 {
            " exclusions: the list has 1 folder"
        } else {
            " exclusions: the list has 2 folders"
        }),
        "{}",
        log_of(&layout)
    );
    let report = report_of(&mut caller, &left);
    assert_eq!(
        report.stats.folders_left_out + report.stats.files_left_out,
        left_out_now
    );
    assert!(
        report
            .left_out
            .iter()
            .any(|left_out| left_out.path.starts_with(left.join("VAULT"))),
        "{:?}",
        report.left_out
    );

    // What was set is still there. The service that Windows started
    // just now is another process than the one that was told, and has
    // the setting from its file.
    let kept = caller.settings().unwrap();
    println!("after the stop and the start, the service says its settings are: {kept:?}");
    assert_eq!(kept, (off, vec![]));
    assert!(
        log_of(&layout).contains(" settings: archives are not unpacked"),
        "{}",
        log_of(&layout)
    );
    let still = report_of(&mut caller, &packed);
    assert!(!still.archives);
    assert_eq!(still.stats.detections, 0);
    // Switched on again, a scan finds what is in the archive, and the
    // record has both changes, the one from before the stop first.
    assert_eq!(caller.set(Setting::Archives(true)).unwrap(), (on, vec![]));
    let again = report_of(&mut caller, &packed);
    assert!(again.archives);
    assert_eq!(again.stats.detections, 1);
    let record = caller.changes(0).unwrap();
    println!("the record of who changed what, after that:");
    for change in &record.changes {
        println!(
            "  {}  {}  {}: {} -> {}",
            change.at, change.who, change.what, change.from, change.to
        );
    }
    // Between the two, the record has the folders that were named to
    // be left out.
    assert_eq!(
        record
            .changes
            .iter()
            .map(|change| (change.what.as_str(), change.to.clone()))
            .filter(|(what, _)| what.starts_with("settings"))
            .collect::<Vec<_>>(),
        [
            ("settings.archives", serde_json::json!(false)),
            ("settings.archives", serde_json::json!(true))
        ]
    );
    // And, where a second user replaced the first of them, that the
    // service took that one out of the list.
    let mut expected = vec!["settings.archives", "exclusions.added"];
    if second.is_some() {
        expected.push("exclusions.ended");
    }
    expected.extend(["exclusions.added", "settings.archives"]);
    assert_eq!(
        record
            .changes
            .iter()
            .map(|change| change.what.as_str())
            .collect::<Vec<_>>(),
        expected
    );

    // A scan of this run has a name of this run: the moment at which
    // the service started is in it, and the numbers begin again. Three
    // scans so far: one of the folder with the folder that is left
    // out, and two of the folder with the archive.
    let before = caller.history(0).unwrap();
    assert_eq!(before.scans[..all.scans.len()], all.scans[..]);
    assert_eq!(before.scans.len(), all.scans.len() + 3);
    let newest = &before.scans[before.scans.len() - 1].scan;
    let (run, number) = newest.rsplit_once('-').unwrap();
    println!("the newest scan of this run is called {newest}");
    assert_eq!(number, "3");
    assert!(
        all.scans
            .iter()
            .all(|scan| !scan.scan.starts_with(&format!("{run}-"))),
        "{newest}"
    );

    // A scan that the end of the service cuts off. The test ends the
    // service's process from outside, in the middle of a scan that
    // lasts, as a fault in the program would end it: nothing is asked
    // of the service, and it writes nothing. Windows' service manager
    // finds its service gone.
    let windows = PathBuf::from(std::env::var("SystemRoot").unwrap());
    let lasting = text(&windows.join("System32"));
    let (job, cut_off) = lasting_scan(endpoint.connect().unwrap(), &lasting);
    assert_eq!(
        caller.history(0).unwrap().scans.len(),
        before.scans.len() + 1
    );
    drop(caller);
    let ended = Command::new(windows.join("System32").join("taskkill.exe"))
        .args(["/F", "/PID", &second_process.to_string()])
        .output()
        .unwrap();
    println!(
        "the service's process {second_process} was ended from outside while scan {job} ran: \
         {}{}",
        String::from_utf8_lossy(&ended.stdout).trim(),
        String::from_utf8_lossy(&ended.stderr).trim()
    );
    assert!(ended.status.success());
    let told = cut_off.join().unwrap();
    println!(
        "the caller of that scan was told: {}",
        match &told {
            Ok(_) => "a report".to_owned(),
            Err(error) => error.to_string(),
        }
    );
    assert!(told.is_err());
    let asked = Instant::now();
    let gone = loop {
        let now = installed::registered().unwrap().unwrap();
        if now.state == State::Stopped {
            break now;
        }
        assert!(asked.elapsed() < PATIENCE, "{now:?}");
        thread::sleep(Duration::from_millis(100));
    };
    println!("what the service manager says of it then: {gone:?}");
    // The next start has the scan as one that did not finish, with what
    // was asked for and nothing about an end, and everything before it
    // as it was.
    assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
    let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    let after = caller.history(0).unwrap();
    assert!(after.notes.is_empty(), "{:?}", after.notes);
    assert_eq!(after.scans[..before.scans.len()], before.scans[..]);
    assert_eq!(after.scans.len(), before.scans.len() + 1);
    let unfinished = &after.scans[before.scans.len()];
    println!("the history has it as: {unfinished:?}");
    assert_eq!(unfinished.ending, Ending::Unfinished);
    assert_eq!(unfinished.scan, format!("{run}-{job}"));
    assert_eq!((unfinished.ended.as_str(), &unfinished.end), ("", &None));
    assert_eq!(
        unfinished.start.clone().unwrap().roots,
        std::slice::from_ref(&lasting)
    );
    let test_sid = own_account.trim_start_matches('*');
    assert_eq!(
        (unfinished.who.as_str(), unfinished.administrator),
        (test_sid, true)
    );
    // And the command line says it in words, to the test, which is an
    // administrator: with who asked, and with the scan's name.
    let shown = Command::new(&installed_command_line)
        .args(["service", "history", "--limit", "1"])
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    println!("`warden service history --limit 1`, started by the test:\n{shown}");
    assert!(
        shown.contains("  not finished: the service ended while it ran\n"),
        "{shown}"
    );
    assert!(
        shown.contains(&format!(
            "    by {test_sid}, with administrator rights; scan {run}-{job}\n"
        )),
        "{shown}"
    );
    assert!(shown.contains(&format!("    {lasting}\n")), "{shown}");

    // A scan that runs when Windows stops the service in good order.
    // The service stops its scans and waits for them, and has written
    // how each one ended before its program ends: the scan is there as
    // stopped, with what it had read, and not as one that was cut off.
    let (job, stopped_scan) = lasting_scan(endpoint.connect().unwrap(), &lasting);
    drop(caller);
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
    println!(
        "the service was stopped while scan {job} ran, and the caller of that scan was told: {}",
        match stopped_scan.join().unwrap() {
            Ok(result) => format!("a report, cancelled: {}", result.report["cancelled"]),
            Err(error) => error.to_string(),
        }
    );
    assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
    let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    let last = caller.history(1).unwrap().scans.remove(0);
    println!("the history has it as: {last:?}");
    assert!(last.scan.ends_with(&format!("-{job}")), "{}", last.scan);
    assert_eq!(last.ending, Ending::Stopped);
    let end = last.end.unwrap();
    assert_eq!(end.why, None);
    assert!(!last.ended.is_empty());
    drop(caller);
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);

    // Stopped the moment it says that it runs, a few times over. A
    // request to stop that came before the service waited for its first
    // caller used to be lost: the service then hung in "stopping" until
    // somebody called, which here would be never.
    for round in 1..=3 {
        assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
        let asked = Instant::now();
        let stopped = installed::stop(Duration::from_secs(20)).unwrap();
        println!(
            "round {round}: stopped the moment it ran, and it had stopped after {:.1?}",
            asked.elapsed()
        );
        assert_eq!(stopped.state, State::Stopped);
        assert_eq!(stopped.stopped_with, None);
    }

    // A signature database that a user could have written. The folder
    // is closed, and that says nothing of a file in it: a file that an
    // administrator moves there brings its access rights along. The
    // service does not read such a file, and does not run without it
    // either, as if nothing had been installed with it.
    icacls(&layout.sigdb(), &["/grant", &format!("{USERS}:(M)")]);
    let unread = installed::start(PATIENCE).unwrap();
    println!("started with a signature database that users may change: {unread:?}");
    assert_eq!(unread.state, State::Stopped);
    assert_eq!(unread.stopped_with, Some(exit::SCANNER));
    println!("which means: {}", exit::meaning(exit::SCANNER));
    let log = log_of(&layout);
    let last = log.lines().last().unwrap();
    println!("the last line of its log: {last}");
    assert!(
        last.contains("is not closed to the users of this computer"),
        "{log}"
    );
    assert!(last.contains("signatures.wdb"), "{log}");
    // With the rights that the folder gives it, the file is read again.
    icacls(&layout.sigdb(), &["/reset"]);
    assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);

    // Settings that a user could have written, by the same reasoning: a
    // file in the closed folder has access rights of its own. Here the
    // file says "do not look inside archives", well formed, and users
    // may change it. The service runs, and does not go by it.
    icacls(&settings_file, &["/grant", &format!("{USERS}:(M)")]);
    let weaker = "{\"archives\": false, \"layout\": 1}\n";
    match &second {
        // Written by the second user, to see that this is a way in and
        // not only a rule: the folder is closed to the user, and the
        // file in it can be written all the same.
        Some((_, logged_on)) => {
            let written = logged_on.act(|| fs::write(&settings_file, weaker));
            println!(
                "the second user wrote the file of the settings, in the folder that is \
                 closed to users, once the file itself let users change it: {written:?}"
            );
            written.expect("the second user could not write a file that users may change");
        }
        None => fs::write(&settings_file, weaker).unwrap(),
    }
    assert_eq!(fs::read_to_string(&settings_file).unwrap(), weaker);
    assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
    let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    let (settings, notes) = caller.settings().unwrap();
    println!(
        "started with a file of settings that users may change: the settings are \
         {settings:?}, and the service says: {notes:?}"
    );
    // Not what the file says, and not quite what the program comes
    // with: the lists of revoked certificates are off, and the service
    // says why after it has said what it did with the file.
    assert_eq!(settings, lists_off(on));
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(
        notes[0].contains("put aside as settings.json.broken-1"),
        "{notes:?}"
    );
    assert_eq!(notes[1], lists_held);
    assert_eq!(
        caller.status().unwrap().runs_with.unwrap_or_default()["trust_check"]["network"],
        "never"
    );
    let log = log_of(&layout);
    let why = log
        .lines()
        .find(|line| line.contains("the settings that were found could not be used"))
        .unwrap_or_else(|| panic!("the log does not say why:\n{log}"));
    println!("its log: {why}");
    assert!(
        why.contains(
            "it is not closed to the users of this computer: its access rights give \
             S-1-5-32-545 the rights"
        ),
        "{why}"
    );
    assert!(layout.state.join("settings.json.broken-1").is_file());
    assert!(!settings_file.exists());
    let record = caller.changes(0).unwrap();
    let last = record.changes.last().expect("a line by the service");
    println!(
        "the last line of the record: {}",
        serde_json::to_string(last).unwrap()
    );
    assert_eq!((last.by, last.what.as_str()), (By::Service, "settings"));
    assert!(
        last.reason
            .as_deref()
            .is_some_and(|reason| reason.ends_with("it was put aside as settings.json.broken-1")),
        "{:?}",
        last.reason
    );
    // An administrator sets them again, and the note is gone. The
    // record has who made it go. The file that the service writes is
    // one of its own making, so the next start reads it without a word.
    // The lists stay off by that change, which did not name them, and
    // its answer says so.
    let answered = caller.set(Setting::Archives(true)).unwrap();
    println!("the test sets the settings again, and the service answers: {answered:?}");
    assert_eq!(answered, (lists_off(on), vec![lists_stay_off.to_owned()]));
    assert!(caller.status().unwrap().notes.is_empty());
    let record = caller.changes(0).unwrap();
    let last = record.changes.last().expect("a line about the seeing to");
    println!(
        "and after the test set the settings again: {}",
        serde_json::to_string(last).unwrap()
    );
    assert_eq!(
        (last.by, last.what.as_str()),
        (By::User, "settings.seen_to")
    );
    assert_eq!(last.from, serde_json::json!(["settings.json.broken-1"]));
    drop(caller);
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
    assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
    let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    assert_eq!(caller.settings().unwrap(), (lists_off(on), vec![]));
    // Switched on again by an administrator, which is a change of its
    // own, and what the rest of this test goes by.
    assert_eq!(
        caller.set(Setting::RevocationLists(true)).unwrap(),
        (on, vec![])
    );
    drop(caller);
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);

    // And a log that a user could change. The service does not add to
    // it: what it wrote would stand among lines that anybody could have
    // written. It puts the file aside and begins a new one, which says
    // so first.
    let before = log_of(&layout);
    icacls(&layout.log(), &["/grant", &format!("{USERS}:(M)")]);
    assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
    let log = log_of(&layout);
    let first = log.lines().next().unwrap();
    println!("started with a log that users may change; the new log begins: {first}");
    assert!(
        first.contains(
            "a log that was here was put aside as service.log.broken-1 and is not added to: \
             it is not closed to the users of this computer"
        ),
        "{log}"
    );
    assert_eq!(
        fs::read_to_string(layout.state.join("service.log.broken-1")).unwrap(),
        before
    );
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);

    // The other side of the same case: a file in the folder that the
    // service itself is refused. Such a file is not one that the
    // service made, and no user can have put it there. The system is
    // left out in two ways.
    //
    // Left out: the file belongs to the test's own account, and its
    // list of access rights names that account and nobody else, and
    // takes nothing from the folder.
    //
    // Refused by name: the same, with an entry before it that denies
    // the system everything.
    //
    // Either way the service can neither look at the file nor move it
    // out of the way, which an earlier run of this test showed. Such a
    // file is in the way, and what the service does about it depends on
    // what the file is:
    //
    // - The settings are not read. What stands in for them holds, which
    //   is the defaults with the lists of revoked certificates off, and
    //   every caller is told why. The service does not replace the
    //   file by itself.
    //   The next change by an administrator puts a new file in its
    //   place, and the record says who did that.
    // - The record of changes is not replaced, and not written: the
    //   changes are made and go to the log, and administrators are told
    //   to remove the file.
    // - The record before the current one is left where it is, and is
    //   named as a file whose changes are missing.
    // - The log is replaced by a new one, which says so first.
    // - The log before the current one is left where it is.
    //
    // Marked read-only besides, such a file cannot be replaced either.
    // Then the settings stay what stands in for them and say what is to
    // be done, and a log like that keeps the service from starting.
    //
    // The owner and the list are written as one, in the notation that
    // Windows has for them. `icacls` was tried first and left the
    // entries that the file has from its folder.
    let own_sid = own_account.trim_start_matches('*').to_owned();
    let left_out = format!("O:{own_sid}D:P(A;;FA;;;{own_sid})");
    let refused_by_name = format!("O:{own_sid}D:P(D;;FA;;;SY)(A;;FA;;;{own_sid})");
    let ways = [
        ("leaves the system out", &left_out),
        ("refuses the system by name", &refused_by_name),
    ];
    let close = |file: &Path, security: &str| {
        let done = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$acl = New-Object System.Security.AccessControl.FileSecurity; \
                 $acl.SetSecurityDescriptorSddlForm($env:WARDEN_TEST_SECURITY); \
                 [System.IO.File]::SetAccessControl($env:WARDEN_TEST_FILE, $acl)",
            ])
            .env("WARDEN_TEST_SECURITY", security)
            .env("WARDEN_TEST_FILE", file)
            .output()
            .unwrap();
        assert!(
            done.status.success(),
            "{}{}",
            String::from_utf8_lossy(&done.stdout),
            String::from_utf8_lossy(&done.stderr)
        );
        let said = std::process::Command::new("icacls")
            .arg(file)
            .output()
            .unwrap();
        println!(
            "the test's own account owns it now, and icacls says: {}",
            String::from_utf8_lossy(&said.stdout)
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with("Successfully"))
                .collect::<Vec<_>>()
                .join(" | ")
        );
    };
    let refused = "the service itself may not open it (Access is denied. (os error 5))";

    // First the case that is likeliest to happen by itself: a file as
    // it is when an administrator has moved one into the folder from a
    // place of that administrator's own. The system has every right to
    // it, and so have the administrators, and it belongs to one
    // account. The look at the file finds that, and the file is put
    // aside: the settings, and the log.
    let somebody_elses = format!("O:{own_sid}D:P(A;;FA;;;SY)(A;;FA;;;BA)");
    fs::write(&settings_file, weaker).unwrap();
    close(&settings_file, &somebody_elses);
    close(&layout.log(), &somebody_elses);
    let started = installed::start(PATIENCE).unwrap();
    println!("started with settings and a log that belong to one account: {started:?}");
    assert_eq!(started.state, State::Running);
    let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    let (settings, notes) = caller.settings().unwrap();
    println!("the settings are {settings:?}, and the service says: {notes:?}");
    assert_eq!(settings, lists_off(on));
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(
        notes[0].contains("put aside as settings.json.broken-2"),
        "{notes:?}"
    );
    assert_eq!(notes[1], lists_held);
    let log = log_of(&layout);
    let first = log.lines().next().unwrap();
    println!("its new log begins: {first}");
    let belongs = format!(
        "it is not closed to the users of this computer: it belongs to {own_sid}, and not to \
         the system or the administrators"
    );
    assert!(
        first.contains(&format!(
            "a log that was here was put aside as service.log.broken-2 and is not added to: \
             {belongs}"
        )),
        "{log}"
    );
    assert!(
        log.contains(&format!(
            "the settings that were found could not be used: {belongs}"
        )),
        "{log}"
    );
    assert_eq!(
        caller.set(Setting::Archives(true)).unwrap(),
        (lists_off(on), vec![lists_stay_off.to_owned()])
    );
    assert_eq!(
        caller.set(Setting::RevocationLists(true)).unwrap(),
        (on, vec![])
    );
    drop(caller);
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);

    let not_moved = "and the file could not be put aside: Access is denied.";
    let mark_read_only = |file: &Path| {
        let mut permissions = fs::metadata(file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(file, permissions).unwrap();
    };
    let theirs = "a line that is not the service's\n";
    for (how, security) in ways {
        // The settings.
        fs::write(&settings_file, weaker).unwrap();
        close(&settings_file, security);
        let started = installed::start(PATIENCE).unwrap();
        println!("started with a file of settings that {how}: {started:?}");
        assert_eq!(started.state, State::Running);
        let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
        let (settings, notes) = caller.settings().unwrap();
        println!("the settings are {settings:?}, and the service says: {notes:?}");
        assert_eq!(settings, lists_off(on));
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(
            notes[0].starts_with(&format!(
                "the file of the settings could not be used ({refused}"
            )) && notes[0].contains(not_moved)
                && notes[0].ends_with(
                    "tries to put a new file in the place of settings.json, and what that \
                     file holds is then gone"
                ),
            "{notes:?}"
        );
        assert_eq!(notes[1], lists_held);
        // The service did nothing to the file by itself.
        assert_eq!(fs::read_to_string(&settings_file).unwrap(), weaker);
        let before = caller.changes(0).unwrap().changes.len();
        // An administrator says what the settings are to be, and the
        // new file takes the place of the one that was in the way.
        let answered = caller.set(Setting::Archives(false));
        println!("the test, with an administrator's rights, switches archives off: {answered:?}");
        assert_eq!(
            answered.unwrap(),
            (lists_off(off), vec![lists_stay_off.to_owned()])
        );
        let on_disk = fs::read_to_string(&settings_file).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&on_disk).unwrap(),
            serde_json::json!({"archives": false, "revocation_lists": false, "layout": 2})
        );
        let record = caller.changes(0).unwrap();
        let added = &record.changes[before.min(record.changes.len())..];
        println!("which adds to the record:");
        for change in added {
            println!("  {}", serde_json::to_string(change).unwrap());
        }
        let [replaced, change] = added else {
            panic!("not two lines: {added:?}");
        };
        assert_eq!(
            (replaced.by, replaced.who.as_str(), replaced.what.as_str()),
            (By::User, own_sid.as_str(), "settings.replaced")
        );
        // All the settings as they are from here on.
        assert_eq!(
            replaced.to,
            serde_json::json!({"archives": false, "revocation_lists": false})
        );
        assert!(
            replaced.reason.as_deref().is_some_and(|reason| {
                reason.starts_with(&format!(
                    "the file of the settings was one that the service could not use \
                     ({refused}"
                )) && reason
                    .ends_with("a new file was put in its place, and what the old one held is gone")
            }),
            "{:?}",
            replaced.reason
        );
        assert_eq!(
            (change.what.as_str(), &change.from, &change.to),
            (
                "settings.archives",
                &serde_json::json!(true),
                &serde_json::json!(false)
            )
        );
        drop(caller);
        assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
        // The file that the service wrote is one of its own making: the
        // next start reads it without a word.
        assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
        let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
        assert_eq!(caller.settings().unwrap(), (lists_off(off), vec![]));
        assert_eq!(
            caller.set(Setting::Archives(true)).unwrap(),
            (lists_off(on), vec![])
        );
        // And the lists on again, for what follows.
        assert_eq!(
            caller.set(Setting::RevocationLists(true)).unwrap(),
            (on, vec![])
        );
        drop(caller);
        assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);

        // The record of changes.
        let record_file = layout.state.join(RECORD_FILE);
        let record_as_it_was = fs::read(&record_file).unwrap();
        close(&record_file, security);
        let started = installed::start(PATIENCE).unwrap();
        println!("started with a record of changes that {how}: {started:?}");
        assert_eq!(started.state, State::Running);
        let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
        assert_eq!(caller.settings().unwrap(), (on, vec![]));
        let notes = caller.status().unwrap().notes;
        println!("an administrator is told: {notes:?}");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with(&format!(
                "the record of who changed what could not be opened ({refused}"
            )) && notes[0].contains(not_moved)
                && notes[0].ends_with(
                    "once an administrator has removed changes.jsonl, the next start of the \
                     service begins a new one"
                ),
            "{notes:?}"
        );
        // A change is made all the same, and the log has it.
        assert_eq!(caller.set(Setting::Archives(false)).unwrap(), (off, vec![]));
        let record = caller.changes(0).unwrap();
        assert_eq!(record.changes, []);
        assert_eq!(record.notes, notes);
        assert_eq!(caller.set(Setting::Archives(true)).unwrap(), (on, vec![]));
        assert!(
            log_of(&layout).contains("settings.archives changed from true to false by "),
            "{}",
            log_of(&layout)
        );
        drop(caller);
        assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
        // The service neither replaced it nor added to it. Its owner
        // removes it, as the note says.
        assert_eq!(fs::read(&record_file).unwrap(), record_as_it_was);
        fs::remove_file(&record_file).unwrap();

        // The record before the current one.
        let record_before = layout.state.join(format!("{RECORD_FILE}.1"));
        fs::write(&record_before, theirs).unwrap();
        close(&record_before, security);
        let started = installed::start(PATIENCE).unwrap();
        println!("started with a record before the current one that {how}: {started:?}");
        assert_eq!(started.state, State::Running);
        let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
        assert!(caller.status().unwrap().notes.is_empty());
        // The record is kept: a new one, with the change that follows.
        assert_eq!(caller.set(Setting::Archives(false)).unwrap(), (off, vec![]));
        let record = caller.changes(0).unwrap();
        println!(
            "the record has {} change(s), and the service says: {:?}",
            record.changes.len(),
            record.notes
        );
        assert_eq!(record.changes.len(), 1, "{:?}", record.changes);
        assert_eq!(record.notes.len(), 1, "{:?}", record.notes);
        assert!(
            record.notes[0].starts_with(&format!(
                "a file of the record could not be read (changes.jsonl.1: {refused}"
            )) && record.notes[0].contains(not_moved)
                && record.notes[0].ends_with("the changes in it are missing here"),
            "{:?}",
            record.notes
        );
        assert_eq!(caller.set(Setting::Archives(true)).unwrap(), (on, vec![]));
        let log = log_of(&layout);
        let left = log
            .lines()
            .find(|line| line.contains("changes.jsonl.1, the record of changes before"))
            .unwrap_or_else(|| panic!("{log}"));
        println!("its log says: {left}");
        assert!(
            left.contains(&format!(
                "changes.jsonl.1, the record of changes before the current one, is left as \
                 it is: {refused}"
            )),
            "{log}"
        );
        drop(caller);
        assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
        assert_eq!(fs::read_to_string(&record_before).unwrap(), theirs);
        fs::remove_file(&record_before).unwrap();

        // The log. The service starts, with a new log in the place of
        // the one that it was refused, and says so first.
        close(&layout.log(), security);
        let started = installed::start(PATIENCE).unwrap();
        println!("started with a log that {how}: {started:?}");
        if let Some(number) = started.stopped_with {
            println!("which means: {}", exit::meaning(number));
        }
        assert_eq!(started.state, State::Running);
        let log = log_of(&layout);
        let first = log.lines().next().unwrap();
        println!("its new log begins: {first}");
        assert!(
            first.contains(&format!(
                "a log that was here could be neither used nor put aside, and this one was \
                 put in its place. What it held is gone: {refused}"
            )) && first.contains(not_moved),
            "{log}"
        );
        let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
        assert!(caller.status().unwrap().notes.is_empty());
        drop(caller);
        assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);

        // The log before the current one.
        let log_before = layout.state.join("service.log.1");
        fs::write(&log_before, theirs).unwrap();
        close(&log_before, security);
        let started = installed::start(PATIENCE).unwrap();
        println!("started with a log before the current one that {how}: {started:?}");
        assert_eq!(started.state, State::Running);
        let log = log_of(&layout);
        let left = log
            .lines()
            .find(|line| line.contains("service.log.1, the log before this one"))
            .unwrap_or_else(|| panic!("{log}"));
        println!("its log says: {left}");
        assert!(
            left.contains(&format!(
                "service.log.1, the log before this one, is left as it is until this one is \
                 full and takes its place: {refused}"
            )) && left.contains(not_moved),
            "{log}"
        );
        assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
        assert_eq!(fs::read_to_string(&log_before).unwrap(), theirs);
        fs::remove_file(&log_before).unwrap();

        // The same two files once more, marked read-only besides.
        // Windows does not put a file in the place of one that is
        // marked so, and the service may not take the mark off a file
        // that gives it nothing. Here its reach ends, and it says so.
        //
        // The settings are in the way as before. An administrator's
        // change is refused, with what is to be done about the file.
        fs::write(&settings_file, weaker).unwrap();
        close(&settings_file, security);
        mark_read_only(&settings_file);
        let started = installed::start(PATIENCE).unwrap();
        println!("started with a file of settings that {how} and is marked read-only: {started:?}");
        assert_eq!(started.state, State::Running);
        let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
        let (settings, notes) = caller.settings().unwrap();
        assert_eq!(settings, lists_off(on));
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(
            notes[0].starts_with(&format!(
                "the file of the settings could not be used ({refused}"
            )),
            "{notes:?}"
        );
        assert_eq!(notes[1], lists_held);
        let unchanged = caller.set(Setting::Archives(false));
        println!("the test, with an administrator's rights, switches archives off: {unchanged:?}");
        let unchanged = unchanged.unwrap_err();
        assert_eq!(unchanged.code(), Some(ErrorCode::Unavailable));
        assert!(
            unchanged.to_string().contains(
                "An administrator has to remove that file, which may be marked read-only"
            ),
            "{unchanged}"
        );
        assert_eq!(caller.settings().unwrap().0, lists_off(on));
        drop(caller);
        assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
        // It is where it was, as it was, and its owner removes it.
        assert_eq!(fs::read_to_string(&settings_file).unwrap(), weaker);
        fs::remove_file(&settings_file).unwrap();

        // The log like that keeps the service from starting, and the
        // number that it ends with says why.
        close(&layout.log(), security);
        mark_read_only(&layout.log());
        let started = installed::start(PATIENCE).unwrap();
        println!("started with a log that {how} and is marked read-only: {started:?}");
        assert_eq!(started.state, State::Stopped);
        assert_eq!(started.stopped_with, Some(exit::STATE));
        println!("which means: {}", exit::meaning(exit::STATE));
        // Its owner removes it, and the service starts, with a log of
        // its own making.
        fs::remove_file(layout.log()).unwrap();
        assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
        let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
        assert!(caller.status().unwrap().notes.is_empty());
        drop(caller);
        assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
    }

    // Files of the service's own that somebody marked read-only. The
    // mark is nothing that keeps the service from a file that is its
    // own: it takes the mark off, from the settings when they are
    // changed and from the log when it is opened, and loses nothing.
    assert_eq!(installed::start(PATIENCE).unwrap().state, State::Running);
    let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    assert_eq!(caller.set(Setting::Archives(false)).unwrap(), (off, vec![]));
    drop(caller);
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
    mark_read_only(&settings_file);
    mark_read_only(&layout.log());
    let log_before_the_start = log_of(&layout);
    let started = installed::start(PATIENCE).unwrap();
    println!("started with its own settings and its own log marked read-only: {started:?}");
    assert_eq!(started.state, State::Running);
    let mut caller = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    assert_eq!(caller.settings().unwrap(), (off, vec![]));
    let answered = caller.set(Setting::Archives(true));
    println!("the test switches archives on: {answered:?}");
    assert_eq!(answered.unwrap(), (on, vec![]));
    assert!(caller.status().unwrap().notes.is_empty());
    drop(caller);
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
    let log = log_of(&layout);
    assert!(
        log.len() > log_before_the_start.len() && log.starts_with(&log_before_the_start),
        "the log was not added to:\n{log}"
    );
    for file in [&settings_file, &layout.log()] {
        assert!(
            !fs::metadata(file).unwrap().permissions().readonly(),
            "{} is still marked read-only",
            file.display()
        );
    }
    println!("both were written, and neither is marked read-only any more");

    // A program that has the name of the pipe first keeps the service
    // from starting. In this part of the pipe names that takes an
    // administrator's rights, which the test has. The service says with
    // its number why it stopped, and a caller does not take the other
    // program for the service: its pipe is not the system's.
    //
    // The other program is a service of the test's own, which takes
    // callers as a service does. One that only held the name and took
    // nobody would be found out by that alone: its one place would be
    // taken by the first caller that looked at it, and the next would
    // be told that the pipe is busy, which is what the first version of
    // this test saw.
    let pretender = common::server(common::scanner(), Config::default());
    let held = Listener::bind_for(&endpoint, Callers::Users).unwrap();
    let stopper = Stopper::new(&pretender, &endpoint);
    let pretending = {
        let pretender = Arc::clone(&pretender);
        thread::spawn(move || serve(&pretender, &held))
    };
    let kept_out = installed::start(PATIENCE).unwrap();
    println!("started while another program has the name of its pipe: {kept_out:?}");
    assert_eq!(kept_out.state, State::Stopped);
    assert_eq!(kept_out.stopped_with, Some(exit::ENDPOINT));
    println!("which means: {}", exit::meaning(exit::ENDPOINT));
    let log = log_of(&layout);
    let last = log.lines().last().unwrap();
    println!("the last line of its log: {last}");
    assert!(last.contains("cannot listen at"), "{log}");
    let stranger = endpoint.connect().unwrap_err();
    println!("a caller of the program that has the name: {stranger}");
    assert_eq!(stranger.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(stranger.to_string().contains("nothing was said to it"));
    // And the command line that the second user starts says the same,
    // and has asked nothing of the program that is not the service.
    if let Some((user, _)) = &second {
        let asked = user
            .run(&installed_command_line, &["service", "status"], &printed)
            .unwrap();
        println!(
            "`warden service status`, started by the second user meanwhile: exit code {}; {}",
            asked.code,
            asked.stderr.trim()
        );
        assert_eq!(asked.code, 2);
        assert!(asked.stdout.is_empty(), "{}", asked.stdout);
        assert!(
            asked.stderr.contains("nothing was said to it"),
            "{}",
            asked.stderr
        );
    }
    stopper.stop();
    pretending.join().unwrap().unwrap();
    drop(second);

    // Uninstalled: nothing is registered and the programs are gone.
    // What the service kept is left, and goes when that is asked for.
    let removed = installed::uninstall(false).unwrap();
    println!("uninstalled: {removed:?}");
    assert!(removed.was_registered);
    assert!(removed.left.is_empty(), "{:?}", removed.left);
    assert!(removed.state_kept);
    assert_eq!(installed::registered().unwrap(), None);
    assert!(!layout.programs.exists());
    assert!(layout.log().is_file());
    assert!(settings_file.is_file());
    assert!(layout.state.join(RECORD_FILE).is_file());
    assert!(administrators_file.is_file());
    let kept: Vec<String> = fs::read_dir(&layout.state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    println!("what the service kept, and what is removed with it when that is asked for: {kept:?}");
    let removed = installed::uninstall(true).unwrap();
    println!("and with what it kept: {removed:?}");
    assert!(!removed.was_registered);
    assert!(removed.left.is_empty(), "{:?}", removed.left);
    assert!(!removed.state_kept);
    assert!(!layout.state.exists());
}
