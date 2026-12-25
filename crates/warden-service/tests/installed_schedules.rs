//! Scans on a schedule, with the service as it is installed and the
//! computer's own clock: the last step of the scheduled scans.
//!
//! Everything else about a schedule is tried with a service that a test
//! puts together, a clock that the test turns and a stand-in for what
//! the system answers. Here nothing stands in for anything. The service
//! is the one that Windows runs, as the system and with the two of the
//! system's privileges that it keeps; the clock is the computer's; the
//! folders are real ones, a package of the Store among them; and the
//! second user is a user of the computer.
//!
//! What it is to show:
//!
//! - A schedule for the minute after next runs when the three minutes
//!   are over for which a service that has just started does nothing
//!   about a schedule. The scan reads with the service's own rights
//!   and is in the history as a scan that a schedule started.
//! - The second user is refused a schedule, and is told when the
//!   schedules run and how they have gone, and not which folders they
//!   name.
//! - A folder that a schedule names and that the second user replaced
//!   by a link is not scanned, and nothing behind the link is read.
//! - A file of a signed package: the service comes to the package by
//!   where the open file is, with its own rights, on a package that
//!   Windows itself has, and going by no name, and Windows is asked
//!   about the package's signature there. That scan runs with the
//!   lists of revoked certificates switched off. Whether it clears the
//!   file is then not this test's to say: such a service asks nothing
//!   of the network, so a signature counts only where Windows has
//!   stored that its certificates were not revoked, for the account
//!   that the service runs as. The service's log says how many files
//!   the check vouched for and why not for the others, and the test
//!   goes by that line. A copy of a file of the package outside the
//!   package is reported either way.
//! - The lists of revoked certificates, fetched by the installed
//!   service: the same package once more, on a schedule, with the
//!   setting switched on. The service is the system then, the lists
//!   are those of Microsoft's own computers, and Windows judges them
//!   in the service's process. The line in the log says for how many
//!   files more the check vouched. And a scan that a caller asks for,
//!   of a copy of a program of Windows, once with the lists off and
//!   once with them on: the service reads for the caller with the
//!   caller's rights, and asks about a certificate with its own.
//! - "Everything": the installed service asks Windows which drives
//!   there are, and starts at each. An administrator stops that scan
//!   once it runs, since a runner's drives are large.
//!
//! This test changes the machine that it runs on, as `installed.rs`
//! does: it installs the service, with a database of signatures and a
//! rule bundle of its own, makes the second user, and takes all of it
//! off again. So it runs only where `WARDEN_SERVICE_INSTALL_TESTS` says
//! that the machine may be changed. And it waits for the computer's
//! clock for some minutes, so it runs only where `WARDEN_SCHEDULE_TESTS`
//! says so as well. Both are said by the test job of the continuous
//! integration, and by the second kit for the virtual machine
//! (`scripts/win/schedule-kit.ps1`), which carries this test as a
//! program and says in `WARDEN_KIT_PROGRAMS` where it has the two
//! programs that the test installs.
//!
//! It is one test, because there is one service of this name on a
//! computer. What is not known before it has run on a Windows is said
//! at its end, all of it together, so that one run tells as much as it
//! can. The same package is then asked about by the test's own
//! process, without the network and with it: that is another account
//! than the service's, and it is printed to be read beside what the
//! service said, and asserts nothing.
//!
//! With the lists switched on, the service asks Microsoft's computers
//! for lists of revoked certificates, over the network of the machine
//! that the test runs on. Whether those computers can be reached is
//! not this project's to say, so the test first tries each of them
//! itself, with a connection that says nothing. What the service made
//! of the lists is held against the scan before only where the test
//! reached them all.
//!
//! Nothing here is malware. A "threat" is a few harmless bytes whose
//! hash a throwaway signature database names, and the rule of the
//! bundle matches every file there is: it stands in for a published
//! rule that is wrong about clean files, which is the kind of finding
//! that gives way to a signature.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use warden_engine::{ByName, NetworkUse, ScanReport, TrustAnswer};
use warden_ipc::{
    Asked, Client, Days, Ending, Endpoint, ErrorCode, LastRun, PastScan, ReadAs, RunEnd, Setting,
    Stream, TimeOfDay, ToScan,
};
use warden_service::installed::{self, Source, State};
use warden_service::packages::ByWhereItIs;
use warden_service::places::of_this_computer;
use warden_trust::package::{ByPlace, Sought};
use warden_trust::{Network, Options, Route, TrustList, Verifier};

use common::second::{self, USERS, icacls};
use common::{folder, text, threat};

/// How long the service is given to say that it has stopped.
const PATIENCE: Duration = Duration::from_secs(60);

/// The switch for the tests that wait for the computer's own clock.
const WAITS_FOR_THE_CLOCK: (&str, &str) = ("WARDEN_SCHEDULE_TESTS", "wait-for-the-clock");

/// The two files that describe a package of the Store, and the one
/// that says what the package is.
const OF_A_PACKAGE: [&str; 2] = ["AppxBlockMap.xml", "AppxSignature.p7x"];
const MANIFEST: &str = "AppxManifest.xml";

/// A package with more files than this is not taken for the scan: what
/// a package is worth is read anew for every file of it, and how long
/// that takes for a large one is what this test is also run to learn,
/// not to wait an hour for.
const FILES_AT_MOST: usize = 200;

/// A rule that matches every file.
const RULES: &str = r#"
rule Test_Every_File
{
    meta:
        description = "matches every file there is"
        score = 90
    condition:
        filesize >= 0
}
"#;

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

/// The folders of the packages of the Store that this Windows has, as
/// Windows' own command tells them.
fn folders_of_packages() -> Vec<PathBuf> {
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
        Ok(said) => String::from_utf8_lossy(&said.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(PathBuf::from)
            .collect(),
        Err(error) => {
            println!("STEP 5 Windows was not asked for its packages: {error}");
            Vec::new()
        }
    }
}

/// How many files are in `folder` and below it, as the test sees them
/// by their paths: counted up to one more than `at_most`. `None` if a
/// folder on the way cannot be listed.
fn files_in(folder: &Path, at_most: usize) -> Option<usize> {
    let mut files = 0;
    let mut to_list = vec![folder.to_path_buf()];
    while let Some(next) = to_list.pop() {
        for entry in fs::read_dir(&next).ok()? {
            let entry = entry.ok()?;
            if entry.file_type().ok()?.is_dir() {
                to_list.push(entry.path());
            } else {
                files += 1;
                if files > at_most {
                    return Some(files);
                }
            }
        }
    }
    Some(files)
}

/// The files in `folder` and below it, as the test sees them by their
/// paths, sorted. Empty if a folder on the way cannot be listed.
fn files_of(folder: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut to_list = vec![folder.to_path_buf()];
    while let Some(next) = to_list.pop() {
        let Ok(entries) = fs::read_dir(&next) else {
            return Vec::new();
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                to_list.push(entry.path());
            } else {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    files
}

/// Whether the file at `path` begins as a Windows executable begins.
/// `None` if the test cannot read it.
fn begins_as_an_executable(path: &Path) -> Option<bool> {
    let mut first = [0_u8; 2];
    let mut file = fs::File::open(path).ok()?;
    match file.read_exact(&mut first) {
        Ok(()) => Some(first == *b"MZ"),
        // Shorter than two bytes.
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Some(false),
        Err(_) => None,
    }
}

/// What the service's log says the check of who signed a file said in
/// one scan: how many files it was asked about, how many it vouched
/// for, and for the files that the scan reports how many it did not
/// vouch for by each reason.
#[derive(Debug)]
struct SignaturesSaid {
    asked: u64,
    vouched: u64,
    why_not: Vec<(&'static str, u64)>,
    line: String,
}

/// The words that the check has for why it does not vouch for a file.
const REASONS: [&str; 7] = [
    "no_signature",
    "invalid",
    "not_listed",
    "revocation_unknown",
    "changed",
    "not_checked",
    "unavailable",
];

impl SignaturesSaid {
    /// The line of `log` about the scan with the number `scan`, if
    /// there is one: a scan that asked about no file has none.
    fn in_the_log(log: &str, scan: &str) -> Option<Self> {
        let begins = format!(" scan {scan}: the check of who signed a file was asked about ");
        let line = log.lines().find(|line| line.contains(&begins))?;
        let after = |words: &str| -> Option<u64> {
            let rest = &line[line.find(words)? + words.len()..];
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        };
        let why_not = REASONS
            .iter()
            .filter_map(|word| {
                // "168 revocation_unknown (the first: ...".
                let at = line.find(&format!(" {word} (the first: "))?;
                let files = line[..at].rsplit(' ').next()?.parse().ok()?;
                Some((*word, files))
            })
            .collect();
        Some(Self {
            asked: after(&begins)?,
            vouched: after(" and vouched for ")?,
            why_not,
            line: line.to_owned(),
        })
    }

    /// For how many of the files that the scan reports the check gave
    /// the reason `word`.
    fn because(&self, word: &str) -> u64 {
        self.why_not
            .iter()
            .find(|(reason, _)| *reason == word)
            .map_or(0, |(_, files)| *files)
    }
}

/// The computers that the trust list names for the lists of revoked
/// certificates, each with whether the test's own process reaches it
/// where such a list is fetched: by a connection that says nothing and
/// is closed again. How long that took, or why not.
fn the_computers_of_the_lists() -> Vec<(String, Result<Duration, String>)> {
    let list = TrustList::builtin().unwrap();
    let mut computers: Vec<String> = list
        .publishers()
        .iter()
        .flat_map(|publisher| publisher.revocation_hosts.iter().cloned())
        .collect();
    computers.sort();
    computers.dedup();
    computers
        .into_iter()
        .map(|computer| {
            let began = Instant::now();
            // An entry names a computer, and a port only where it is
            // not the one that every such list is fetched from.
            let found = if computer.contains(':') {
                computer.to_socket_addrs()
            } else {
                (computer.as_str(), 80).to_socket_addrs()
            };
            let reached = found
                .map_err(|error| format!("its name was not found: {error}"))
                .and_then(|mut addresses| {
                    addresses
                        .next()
                        .ok_or_else(|| "its name leads to no address".to_owned())
                })
                .and_then(|address| {
                    TcpStream::connect_timeout(&address, Duration::from_secs(10))
                        .map(drop)
                        .map_err(|error| format!("no connection: {error}"))
                });
            (computer, reached.map(|()| began.elapsed()))
        })
        .collect()
}

/// A scan of `folder` through the installed service that a caller asks
/// for: the second user where there is one, and the test itself where
/// there is none. Who asked, in words, and the report or why there is
/// none.
fn a_callers_scan(
    second: Option<&(second::User, second::LoggedOn)>,
    administrator: &mut Client<Stream>,
    endpoint: &Endpoint,
    folder: &Path,
) -> (String, Result<ScanReport, String>) {
    let (who, scanned) = match second {
        Some((user, logged_on)) => {
            let stream = logged_on.act(|| endpoint.connect()).unwrap();
            let mut second_user = Client::connect(stream, "test").unwrap();
            (
                format!("the second user, {}", user.sid),
                second_user.scan(vec![text(folder)], &mut |_| {}),
            )
        }
        None => (
            "the test itself, with an administrator's rights".to_owned(),
            administrator.scan(vec![text(folder)], &mut |_| {}),
        ),
    };
    let report = scanned
        .map_err(|error| error.to_string())
        .map(|result| serde_json::from_value(result.report).unwrap());
    (who, report)
}

/// "1 file", "2 files".
fn files_in_words(files: u64) -> String {
    if files == 1 {
        "1 file".to_owned()
    } else {
        format!("{files} files")
    }
}

/// The answers of the check of who signed a file in a report: for each
/// file that it was asked about, the file's path and what it said.
fn answers_in(report: &ScanReport) -> Vec<(&Path, &TrustAnswer)> {
    let recorded = report
        .recorded
        .iter()
        .filter_map(|file| Some((file.path.as_path(), file.trust.as_ref()?)));
    let reported = report
        .detections
        .iter()
        .filter_map(|file| Some((file.path.as_path(), file.trust.as_ref()?)));
    recorded.chain(reported).collect()
}

/// The minute of the day that the clock of the service's computer
/// shows at this moment, as the service itself reads that clock: found
/// through the service's own answers, so that the test needs no local
/// time of its own.
///
/// A schedule that is set counts as served up to the last moment that
/// the clock has reached: today's, if its time of day has come, and
/// yesterday's if it has not. Midnight has always come, so a schedule
/// for midnight tells today's date, and one schedule after the other
/// tells on which side of its time the clock is.
fn the_minute_by_the_services_clock(caller: &mut Client<Stream>, folder: &str) -> u32 {
    let mut date_served = |minute: u32| {
        let set = caller
            .schedule(
                Days::Daily,
                at_minute(minute),
                ToScan::Folders(vec![folder.to_owned()]),
            )
            .unwrap();
        let number = set.added.unwrap();
        let served = set
            .schedules
            .iter()
            .find(|schedule| schedule.id == number)
            .and_then(|schedule| schedule.runs.clone())
            .unwrap()
            .served;
        caller.unschedule(number).unwrap();
        served.split(' ').next().unwrap().to_owned()
    };
    let today = date_served(0);
    // The last minute that has come: between midnight and the end of
    // the day.
    let (mut reached, mut not_reached) = (0, 24 * 60);
    while not_reached - reached > 1 {
        let middle = (reached + not_reached) / 2;
        if date_served(middle) == today {
            reached = middle;
        } else {
            not_reached = middle;
        }
    }
    reached
}

/// The time of day that is `minute` minutes after midnight.
fn at_minute(minute: u32) -> TimeOfDay {
    TimeOfDay::new(
        u8::try_from(minute / 60).unwrap(),
        u8::try_from(minute % 60).unwrap(),
    )
    .unwrap()
}

/// Looks every two seconds until `look` has something, for at most
/// `patience`.
fn until<T>(patience: Duration, what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    let began = Instant::now();
    loop {
        if let Some(found) = look() {
            return found;
        }
        assert!(
            began.elapsed() < patience,
            "waited {patience:?} for {what}, and it did not come"
        );
        thread::sleep(Duration::from_secs(2));
    }
}

/// How the last scan of the schedule `schedule` ended, as the service
/// tells a caller: `None` while it has not ended, or has not started.
fn ended(caller: &mut Client<Stream>, schedule: u64) -> Option<LastRun> {
    caller
        .schedules()
        .unwrap()
        .schedules
        .into_iter()
        .find(|told| told.id == schedule)
        .and_then(|told| told.runs)
        .and_then(|runs| runs.last)
        .filter(|last| last.ended.is_some())
}

/// The scan that the schedule `schedule` started, in what the history
/// tells.
fn scan_of(scans: &[PastScan], schedule: u64) -> Option<&PastScan> {
    scans.iter().find(|scan| {
        scan.start
            .as_ref()
            .is_some_and(|start| start.schedule == Some(schedule))
    })
}

#[test]
fn the_installed_service_runs_its_schedules_by_the_computers_clock() {
    if !the_service_may_be_installed() {
        println!(
            "not run: this test installs a service on the computer, and does so only where \
             WARDEN_SERVICE_INSTALL_TESTS says {}",
            second::MAY_BE_CHANGED
        );
        return;
    }
    let (switch, on) = WAITS_FOR_THE_CLOCK;
    if std::env::var(switch).as_deref() != Ok(on) {
        println!(
            "not run: this test waits for the computer's clock for some minutes. {switch}={on} \
             runs it"
        );
        return;
    }
    assert_eq!(
        installed::registered().unwrap(),
        None,
        "Warden's service is installed on this machine already. This test installs it and \
         removes it again, and is not for such a machine"
    );
    let _uninstalls = Uninstalls;
    // What did not hold of the things that only a run on a Windows can
    // tell. Said as it is found, and all of it once more at the end.
    let mut wrong: Vec<String> = Vec::new();

    // The service, installed as `installed.rs` installs it, and with a
    // rule bundle besides: a finding of a rule is the kind that gives
    // way to a signature. The bundle is built by the command line that
    // is installed with it.
    let (_keep, from) = folder();
    let database = from.join("throwaway.wdb");
    fs::write(&database, common::database_bytes()).unwrap();
    // The two programs, as `installed.rs` finds them: next to each
    // other where the tests of the whole workspace were built, or in
    // the folder that a kit names, on a machine without a build.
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
    let rules = from.join("every-file.yar");
    fs::write(&rules, RULES).unwrap();
    let bundle = from.join("every-file.wrb");
    let built = Command::new(&command_line)
        .args(["rules", "build", "--created", "1800000000", "--out"])
        .arg(&bundle)
        .arg(&rules)
        .env_remove("WARDEN_SIGDB")
        .env_remove("WARDEN_RULES")
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "the rule bundle was not built: {}{}",
        String::from_utf8_lossy(&built.stdout),
        String::from_utf8_lossy(&built.stderr)
    );
    let source = Source {
        service,
        command_line: Some(command_line),
        rules: Some(bundle),
        sigdb: Some(database),
    };
    let installed_at = Instant::now();
    let made = installed::install(&source).unwrap();
    assert_eq!(made.service.state, State::Running);
    let layout = made.layout.clone();
    let record = installed::record().unwrap().unwrap();
    println!(
        "STEP 5 the installed service runs as {}, and keeps {:?}",
        record.account, record.privileges
    );
    let endpoint = Endpoint::installed();
    let mut administrator = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    println!(
        "STEP 5 the installed service scans with {:?}",
        administrator.status().unwrap().runs_with
    );
    // The second setting, as the service comes, and then switched off
    // for the scans that follow: a service that fetches no list of
    // revoked certificates asks nothing of the network, which is what
    // every installed service did before there was the setting. What
    // it does with the lists switched on is tried when those have run.
    let as_it_comes = administrator.settings().unwrap();
    println!("STEP 5 the installed service's settings, as it comes: {as_it_comes:?}");
    let answered = administrator.set(Setting::RevocationLists(false)).unwrap();
    let scans_with = administrator
        .status()
        .unwrap()
        .runs_with
        .unwrap_or_default();
    println!(
        "STEP 5 the test switches the lists of revoked certificates off: {answered:?}. The \
         service's check of who signed a file says of itself: {}",
        scans_with["trust_check"]
    );
    assert!(!answered.0.revocation_lists, "{answered:?}");
    // The installed service has both ways to ask, so what the setting
    // says is what happens, and there is nothing to be said about it.
    assert!(answered.1.is_empty(), "{:?}", answered.1);
    assert_eq!(scans_with["trust_check"]["network"], "never");

    // The folders of the test's own: one that is scanned, one that is
    // replaced by a link before its scan, and one behind that link.
    // The users of the computer may change what is in them.
    let (_keep_places, places) = folder();
    icacls(&places, &["/grant", &format!("{USERS}:(OI)(CI)M")]);
    let plain = places.join("plain");
    let swapped = places.join("swapped");
    let behind = places.join("behind");
    for made in [&plain, &swapped, &behind] {
        fs::create_dir(made).unwrap();
    }
    fs::write(plain.join("threat.bin"), threat(1)).unwrap();
    fs::write(swapped.join("nothing of note.txt"), b"nothing of note").unwrap();
    fs::write(behind.join("threat.bin"), threat(2)).unwrap();
    let mut files_of_plain = 1;

    // A package of the Store that this Windows has, in the folder that
    // Windows keeps such packages in: the largest of those that are
    // not too large. Its manifest is a file that only its package can
    // vouch for, since nobody signs a text.
    let named = folders_of_packages();
    let in_the_folder_of_apps: Vec<(usize, &PathBuf)> = named
        .iter()
        .filter(|folder| {
            folder
                .components()
                .any(|part| part.as_os_str().eq_ignore_ascii_case("WindowsApps"))
        })
        .filter(|folder| {
            OF_A_PACKAGE
                .iter()
                .chain([&MANIFEST])
                .all(|name| folder.join(name).is_file())
        })
        .filter_map(|folder| files_in(folder, FILES_AT_MOST).map(|files| (files, folder)))
        .collect();
    println!(
        "STEP 5 Windows names {} folders of packages; {} are in the folder of the Store's apps \
         and have the two files and a manifest, as the test sees them: {:?}",
        named.len(),
        in_the_folder_of_apps.len(),
        in_the_folder_of_apps
            .iter()
            .map(|(files, folder)| format!(
                "{} ({}{files} files)",
                folder.file_name().unwrap_or_default().to_string_lossy(),
                if *files > FILES_AT_MOST {
                    "more than "
                } else {
                    ""
                }
            ))
            .collect::<Vec<_>>()
    );
    let package: Option<(usize, PathBuf)> = in_the_folder_of_apps
        .iter()
        .filter(|(files, _)| *files <= FILES_AT_MOST)
        .max_by_key(|(files, _)| *files)
        .map(|(files, folder)| (*files, (*folder).clone()));
    let mut manifest_copied = false;
    match &package {
        None => println!(
            "STEP 5 RESULT a file of a package: NOT TRIED. This Windows has no package of the \
             Store that the test could take, which says nothing for the way and nothing \
             against it"
        ),
        Some((files, folder)) => {
            println!(
                "STEP 5 the package that is scanned: {}, {files} files",
                folder.display()
            );
            match fs::copy(folder.join(MANIFEST), plain.join(MANIFEST)) {
                Ok(_) => {
                    manifest_copied = true;
                    files_of_plain += 1;
                }
                Err(error) => println!(
                    "STEP 5 the manifest of the package could not be copied by the test: {error}"
                ),
            }
        }
    }

    // The schedules, all for the minute after next by the service's
    // own clock. They run in turn, by their numbers.
    let now = the_minute_by_the_services_clock(&mut administrator, &text(&plain));
    let at = at_minute((now + 2) % (24 * 60));
    let of_folders = administrator
        .schedule(
            Days::Daily,
            at,
            ToScan::Folders(vec![text(&plain), text(&swapped)]),
        )
        .unwrap()
        .added
        .unwrap();
    let of_the_package = package.as_ref().and_then(|(_, folder)| {
        match administrator.schedule(Days::Daily, at, ToScan::Folders(vec![text(folder)])) {
            Ok(set) => set.added,
            Err(error) => {
                println!("STEP 5 RESULT a file of a package: the schedule was refused: {error}");
                wrong.push(format!(
                    "a schedule that names the folder of a package was refused: {error}"
                ));
                None
            }
        }
    });
    let set = administrator
        .schedule(Days::Daily, at, ToScan::Everything)
        .unwrap();
    let of_everything = set.added.unwrap();
    println!(
        "STEP 5 the service's clock shows minute {now} of the day; set for {at}: schedule \
         {of_folders} of two folders, {} and schedule {of_everything} of everything. As an \
         administrator is told: {:?}; notes: {:?}",
        of_the_package.map_or_else(
            || "none of a package,".to_owned(),
            |number| format!("schedule {number} of the package,")
        ),
        set.schedules,
        set.notes
    );
    let schedules_set = 2 + usize::from(of_the_package.is_some());
    assert_eq!(set.schedules.len(), schedules_set);

    // The second user: refused a schedule and the taking back of one,
    // and told when the schedules run and how much each scans, and
    // not which folders, nor who set them.
    let second = second::may_be_made().then(|| {
        let user = second::User::make();
        let logged_on = user.log_on();
        (user, logged_on)
    });
    let (_keep_printed, printed) = folder();
    icacls(&printed, &["/grant", &format!("{USERS}:(OI)(CI)M")]);
    let installed_command_line = layout.command_line();
    if let Some((user, logged_on)) = &second {
        println!("STEP 5 the second user is {}", user.sid);
        let stream = logged_on.act(|| endpoint.connect()).unwrap();
        let mut second_user = Client::connect(stream, "test").unwrap();
        let refused = second_user
            .schedule(Days::Daily, at, ToScan::Folders(vec![text(&plain)]))
            .unwrap_err();
        let not_taken_back = second_user.unschedule(of_folders).unwrap_err();
        println!(
            "STEP 5 the second user asks for a schedule: {refused}; asks to take one back: \
             {not_taken_back}"
        );
        assert_eq!(refused.code(), Some(ErrorCode::NeedsAdministrator));
        assert_eq!(not_taken_back.code(), Some(ErrorCode::NeedsAdministrator));
        let told = second_user.schedules().unwrap();
        println!(
            "STEP 5 the second user is told of the schedules: {:?}; notes: {:?}",
            told.schedules, told.notes
        );
        assert_eq!(told.schedules.len(), schedules_set);
        for schedule in &told.schedules {
            assert_eq!(schedule.at, at);
            assert!(schedule.named.is_none(), "{schedule:?}");
            assert!(schedule.set.is_none(), "{schedule:?}");
            assert!(schedule.by.is_none(), "{schedule:?}");
            assert_eq!(schedule.everything, schedule.id == of_everything);
        }
        let of_the_folders = told
            .schedules
            .iter()
            .find(|schedule| schedule.id == of_folders)
            .unwrap();
        assert_eq!(of_the_folders.folders, 2);
        assert_eq!(
            second_user.status().unwrap().schedules,
            Some(schedules_set as u64)
        );
        // Nothing was changed by the two requests that were refused.
        assert_eq!(
            administrator.schedules().unwrap().schedules.len(),
            schedules_set
        );
    }

    // One of the two folders is replaced by a link to the third: by
    // the second user where there is one, with the one command that
    // every user has for it.
    let link = printed.join("link.cmd");
    fs::write(&link, "@mklink /J %1 %2\r\n").unwrap();
    match &second {
        Some((user, logged_on)) => {
            logged_on
                .act(|| {
                    fs::remove_file(swapped.join("nothing of note.txt"))?;
                    fs::remove_dir(&swapped)
                })
                .unwrap();
            let linked = user
                .run(&link, &[&text(&swapped), &text(&behind)], &printed)
                .unwrap();
            println!(
                "STEP 5 the second user puts a link where the folder was (exit code {}): {}{}",
                linked.code,
                linked.stdout.trim(),
                linked.stderr.trim()
            );
            assert_eq!(linked.code, 0, "{}", linked.stderr);
        }
        None => {
            fs::remove_dir_all(&swapped).unwrap();
            let linked = Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&swapped)
                .arg(&behind)
                .output()
                .unwrap();
            println!(
                "STEP 5 there is no second user here, and the test itself puts a link where \
                 the folder was: {}",
                String::from_utf8_lossy(&linked.stdout).trim()
            );
            assert!(linked.status.success(), "{linked:?}");
        }
    }
    // The link is there, and leads to the folder with a threat in it.
    assert!(swapped.join("threat.bin").is_file());

    // The scan of the two folders comes when the service has run for
    // three minutes: it is the first of the three.
    let last = until(
        Duration::from_secs(7 * 60),
        "the scan of the schedule of two folders",
        || ended(&mut administrator, of_folders),
    );
    println!(
        "STEP 5 RESULT a schedule for the minute after next: its scan had ended {:.0} s after \
         the service was installed and started; as a caller is told: {last:?}",
        installed_at.elapsed().as_secs_f64()
    );
    assert_eq!(last.how, Some(RunEnd::Finished));
    assert_eq!(last.not_scanned, 1);
    assert!(!last.nothing_scanned);
    let history = administrator.history(0).unwrap();
    let scan = scan_of(&history.scans, of_folders)
        .expect("the scan of the two folders, in the history that an administrator is told");
    println!("STEP 5 that scan in the history: {scan:?}");
    let start = scan.start.as_ref().unwrap();
    assert_eq!(start.asked, Asked::Schedule);
    assert_eq!(start.read_as, ReadAs::Service);
    assert_eq!(start.roots.len(), 2, "{:?}", start.roots);
    assert_eq!(scan.ending, Ending::Finished);
    let end = scan.end.as_ref().unwrap();
    // The place that is a link now was not scanned, and is named with
    // why. Nothing behind it was read: the files that were read are
    // those of the other folder.
    assert_eq!(end.places_not_scanned, 1, "{end:?}");
    assert_eq!(end.not_scanned.len(), 1, "{end:?}");
    assert!(
        end.not_scanned[0].place.ends_with("swapped"),
        "{:?}",
        end.not_scanned
    );
    assert_eq!(
        end.not_scanned[0].why,
        "there is a link at its place, and no folder"
    );
    assert_eq!(end.files, files_of_plain, "{end:?}");
    assert!(
        end.found
            .iter()
            .all(|found| !found.path.contains("behind") && !found.path.contains("swapped")),
        "{:?}",
        end.found
    );
    // Every file of the folder that was scanned has a finding, since
    // the rule matches every file, and none of them is signed by
    // anybody: the threat, and the copy of the package's manifest.
    assert_eq!(end.detected, files_of_plain, "{end:?}");
    assert!(
        end.found
            .iter()
            .any(|found| found.path.ends_with("threat.bin")),
        "{:?}",
        end.found
    );
    if manifest_copied {
        assert!(
            end.found.iter().any(|found| found.path.ends_with(MANIFEST)),
            "{:?}",
            end.found
        );
    }

    // The package. Its files have the same finding, and the service
    // asks who signed each: with its own rights, and by no name. What
    // its package vouches for is not reported. What the check said in
    // this scan, with the lists switched off, is kept to be held
    // against the scan with the lists switched on.
    let mut with_the_lists_off: Option<SignaturesSaid> = None;
    if let (Some(schedule), Some((files, folder))) = (of_the_package, &package) {
        let last = until(
            Duration::from_secs(10 * 60),
            "the scan of the schedule of the package",
            || ended(&mut administrator, schedule),
        );
        let history = administrator.history(0).unwrap();
        let scan = scan_of(&history.scans, schedule)
            .expect("the scan of the package, in the history that an administrator is told");
        println!("STEP 5 the scan of the package in the history: {scan:?}");
        match &scan.end {
            None => wrong.push(format!(
                "the scan of the package has no end in the history: {scan:?}"
            )),
            Some(end) => {
                println!(
                    "STEP 5 RESULT a file of a package, with the rights of the installed \
                     service: {} has {files} files as the test counts them. The scan read {} \
                     files in {} ms and reports {} of them; it names {:?}, and {} more. As a \
                     caller is told: {last:?}",
                    folder.display(),
                    end.files,
                    end.milliseconds,
                    end.detected,
                    end.found
                        .iter()
                        .map(|found| format!("{} ({})", found.path, found.name))
                        .collect::<Vec<_>>(),
                    end.found_more
                );
                if last.how != Some(RunEnd::Finished) || end.places_not_scanned != 0 {
                    wrong.push(format!(
                        "the scan of the package did not run to its end over its one place: \
                         {last:?}, {end:?}"
                    ));
                }
                if end.files == 0 {
                    wrong.push("the scan of the package read no file".to_owned());
                }
                // What the check of who signed a file said, by the
                // line that the service writes about it at the end of
                // a scan on a schedule: nobody is handed that scan's
                // report. The number of the scan is the last part of
                // its name in the history.
                let number = scan.scan.rsplit('-').next().unwrap_or_default();
                let log = fs::read_to_string(layout.log()).unwrap();
                let in_the_package = files_of(folder);
                let executables = in_the_package
                    .iter()
                    .filter(|file| begins_as_an_executable(file) != Some(false))
                    .count() as u64;
                match SignaturesSaid::in_the_log(&log, number) {
                    None => wrong.push(format!(
                        "the service's log has no line about what the check of who signed a \
                         file said in scan {number}, the scan of the package: the check was \
                         asked about no file, though {} are reported",
                        end.detected
                    )),
                    Some(said) => {
                        let unknown = said.because("revocation_unknown");
                        println!(
                            "STEP 5 RESULT the check of who signed a file, in the scan of the \
                             package: asked about {} of {} files, vouched for {}; not vouched \
                             for, of those that are reported: {:?}. Of the {} files of the \
                             package as the test lists them, {executables} begin as a Windows \
                             executable begins or could not be read by the test. The line: {}",
                            said.asked,
                            end.files,
                            said.vouched,
                            said.why_not,
                            in_the_package.len(),
                            said.line
                        );
                        // Every file that the check was asked about is
                        // either vouched for or reported with a reason.
                        // The rule matches every file, so a file that
                        // is not vouched for is reported, and the two
                        // add up. If they do not, the check gave a
                        // reason that this test does not know by name,
                        // and such a reason would go unseen below.
                        let accounted_for =
                            said.vouched + said.why_not.iter().map(|(_, files)| files).sum::<u64>();
                        if accounted_for != said.asked {
                            wrong.push(format!(
                                "the check of who signed a file was asked about {} files, and \
                                 the line about it accounts for {accounted_for}: vouched for, \
                                 or not for a reason that this test knows. The line: {}",
                                said.asked, said.line
                            ));
                        }
                        // The line says whom the scan's check asks,
                        // which with the lists switched off is nobody.
                        if !said.line.contains("; it asks nobody about a certificate, ") {
                            wrong.push(format!(
                                "the lists of revoked certificates were switched off, and \
                                 the line about the scan of the package does not say that \
                                 its check asks nobody: {}",
                                said.line
                            ));
                        }
                        // A file of the package is reported for one of
                        // two reasons: Windows says that the signature
                        // holds and does not know whether a certificate
                        // was revoked, or the package's signature does
                        // not cover the file, as it does not cover
                        // itself. Any other reason says that the check
                        // did not come to the package, or could not ask.
                        let others: Vec<&(&str, u64)> = said
                            .why_not
                            .iter()
                            .filter(|(word, _)| !["revocation_unknown", "invalid"].contains(word))
                            .collect();
                        if !others.is_empty() {
                            wrong.push(format!(
                                "with the rights of the installed service, the check of who \
                                 signed a file did not come to an answer about the package \
                                 for some of its files: {others:?}. The line: {}",
                                said.line
                            ));
                        }
                        // Only a package vouches for a file that is no
                        // executable. So if a signature was found to
                        // hold for more files than can be executables,
                        // the service came to the package by where a
                        // file is, read the package's two files, and
                        // Windows judged the signature in them.
                        if said.vouched + unknown <= executables {
                            wrong.push(format!(
                                "a signature was found to hold for {} files of the package, \
                                 and {executables} of its files may be executables, which can \
                                 be signed themselves: nothing shows that the service came to \
                                 the package's own signature. The line: {}",
                                said.vouched + unknown,
                                said.line
                            ));
                        }
                        if said.vouched == 0 {
                            println!(
                                "STEP 5 RESULT a file that its package clears, with the lists \
                                 switched off: NOT SHOWN. The signature was found to hold for \
                                 {unknown} files, and for none of them Windows knew whether a \
                                 certificate was revoked: the service was set to ask nothing \
                                 of the network, and Windows had nothing stored about these \
                                 certificates for the account that the service runs as. Every \
                                 such file is reported"
                            );
                        } else {
                            println!(
                                "STEP 5 RESULT a file that its package clears, with the lists \
                                 switched off: {} files were vouched for, and {} files are \
                                 reported of {}",
                                said.vouched, end.detected, end.files
                            );
                            // What was vouched for is not reported. The
                            // history names the first few files that a
                            // scan reports; where those are all, the
                            // manifest is not among them, and the
                            // signature file, which nothing vouches
                            // for, is.
                            if end.found_more == 0 {
                                if end.found.iter().any(|found| found.path.ends_with(MANIFEST)) {
                                    wrong.push(
                                        "files of the package were vouched for, and its \
                                         manifest is reported all the same"
                                            .to_owned(),
                                    );
                                }
                                if !end
                                    .found
                                    .iter()
                                    .any(|found| found.path.ends_with(OF_A_PACKAGE[1]))
                                {
                                    wrong.push(format!(
                                        "the signature file of the package, which nothing \
                                         vouches for, is not among what is reported: {:?}",
                                        end.found
                                    ));
                                }
                            }
                        }
                        with_the_lists_off = Some(said);
                    }
                }
            }
        }

        // The same package, asked about by the test's own process: an
        // administrator's, and so another account than the service's,
        // with what Windows has stored for that one. First without the
        // network, as the installed service asks, and then with it,
        // which fetches what is missing. Printed to be read beside
        // what the service said; nothing is asserted of it, since what
        // a Windows has stored is not this project's to say.
        let way = Arc::new(ByWhereItIs::new(of_this_computer()));
        let in_the_package = files_of(folder);
        let no_executable = in_the_package
            .iter()
            .find(|file| {
                begins_as_an_executable(file) == Some(false)
                    && !OF_A_PACKAGE
                        .iter()
                        .chain([&MANIFEST])
                        .any(|name| file.ends_with(name))
            })
            .cloned();
        let asked_about: Vec<PathBuf> = [folder.join(OF_A_PACKAGE[0]), folder.join(MANIFEST)]
            .into_iter()
            .chain(no_executable)
            .collect();
        for (network, in_words) in [
            (Network::Never, "without the network"),
            (Network::AsWindowsSeesFit, "with the network"),
        ] {
            let check = Verifier::new(TrustList::builtin().unwrap(), Options { network })
                .with_packages_by_place(way.clone());
            for file in &asked_about {
                let inside = file.strip_prefix(folder).unwrap_or(file).display();
                let open = match fs::File::open(file) {
                    Ok(open) => open,
                    Err(error) => {
                        println!("STEP 5 AS THE TEST, {in_words}: {inside}: not opened: {error}");
                        continue;
                    }
                };
                let came_to = match way.package_of(&open) {
                    Sought::Package(reached) => {
                        format!("the package at {}, as {}", reached.place, reached.name)
                    }
                    Sought::NoPackage => "no package".to_owned(),
                    Sought::Ended(why) => format!("the search ended: {why}"),
                };
                let examination = check.examine_open(&open, None, true, ByName::Never);
                println!(
                    "STEP 5 AS THE TEST, {in_words}: {inside}: the way comes to {came_to}; the \
                     check says {:?}; the package route found {:?}",
                    examination.trust,
                    examination
                        .routes
                        .iter()
                        .find(|report| report.route == Route::Package)
                        .map(|report| &report.found)
                );
            }
        }
        for name in OF_A_PACKAGE {
            println!(
                "STEP 5 {name} of the package has {:?} bytes",
                fs::metadata(folder.join(name)).map(|file| file.len()).ok()
            );
        }
    }
    for said in &wrong {
        println!("STEP 5 WRONG: {said}");
    }

    // "Everything", the last in turn. The installed service asks
    // Windows which drives there are, and starts at each. A runner's
    // drives are large, so the test stops the scan once it runs, which
    // an administrator may.
    let job = until(
        Duration::from_secs(3 * 60),
        "the scan of everything to start",
        || {
            let history = administrator.history(0).unwrap();
            scan_of(&history.scans, of_everything)?;
            administrator.status().unwrap().jobs.first().copied()
        },
    );
    let stopped = administrator.cancel(job).unwrap();
    println!("STEP 5 the scan of everything runs as scan {job}; the test stops it: {stopped}");
    assert!(stopped);
    let last = until(
        Duration::from_secs(3 * 60),
        "the scan of everything to end",
        || ended(&mut administrator, of_everything),
    );
    let history = administrator.history(0).unwrap();
    let scan = scan_of(&history.scans, of_everything).unwrap();
    let start = scan.start.as_ref().unwrap();
    println!(
        "STEP 5 RESULT everything, as the installed service: Windows named the drives, and the \
         scan started at {:?}{}; it read {:?} files before it was stopped. As a caller is \
         told: {last:?}",
        start.roots,
        match start.roots_more {
            0 => String::new(),
            more => format!(" and {more} more"),
        },
        scan.end.as_ref().map(|end| end.files)
    );
    assert_eq!(start.asked, Asked::Schedule);
    assert_eq!(start.read_as, ReadAs::Service);
    assert!(!start.roots.is_empty());
    // The drive that Windows itself is on is one of them.
    let of_windows = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
    assert!(
        start
            .roots
            .iter()
            .any(|root| root.to_uppercase().starts_with(&of_windows.to_uppercase())),
        "{:?} has no {of_windows}",
        start.roots
    );
    assert_eq!(scan.ending, Ending::Stopped);
    assert_eq!(last.how, Some(RunEnd::Stopped));

    // What the second user is told when the three have run: how each
    // ended and how many places it did not scan. Nothing of the scans
    // is in the history that a user is told, and the command line that
    // the user starts says no folder.
    if let Some((user, logged_on)) = &second {
        let stream = logged_on.act(|| endpoint.connect()).unwrap();
        let mut second_user = Client::connect(stream, "test").unwrap();
        let status = second_user.status().unwrap();
        println!(
            "STEP 5 the second user's status, about the schedules: {:?}; jobs: {:?}; notes: {:?}",
            status.scheduled, status.jobs, status.notes
        );
        assert_eq!(status.scheduled.len(), schedules_set);
        let of = |schedule: u64| {
            status
                .scheduled
                .iter()
                .find(|told| told.id == schedule)
                .and_then(|told| told.runs.last.clone())
                .unwrap()
        };
        assert_eq!(of(of_folders).how, Some(RunEnd::Finished));
        assert_eq!(of(of_folders).not_scanned, 1);
        assert_eq!(of(of_everything).how, Some(RunEnd::Stopped));
        assert!(status.jobs.is_empty());
        let told = second_user.history(0).unwrap();
        assert!(
            told.scans.iter().all(|scan| scan
                .start
                .as_ref()
                .is_none_or(|start| start.schedule.is_none())),
            "{:?}",
            told.scans
        );
        let shown = user
            .run(&installed_command_line, &["service", "schedules"], &printed)
            .unwrap();
        println!(
            "STEP 5 `warden service schedules`, started by the second user (exit code {}):\n{}{}",
            shown.code, shown.stdout, shown.stderr
        );
        assert_eq!(shown.code, 0, "{}", shown.stderr);
        for of_a_place in ["\\plain", "\\swapped", "WindowsApps"] {
            assert!(
                !shown.stdout.contains(of_a_place),
                "the second user is shown {of_a_place}:\n{}",
                shown.stdout
            );
        }
    }

    // The lists of revoked certificates, fetched by the installed
    // service. Whether the computers that the trust list names can be
    // reached from this machine is found out first, by the test's own
    // process: what the service makes of the lists is held against the
    // scan before only where all of them could.
    let said_so_far = wrong.len();
    let computers = the_computers_of_the_lists();
    for (computer, reached) in &computers {
        match reached {
            Ok(took) => println!(
                "STEP 5 the test's own process reaches {computer} in {:.3} s",
                took.as_secs_f64()
            ),
            Err(why) => println!("STEP 5 the test's own process does not reach {computer}: {why}"),
        }
    }
    let all_reached = !computers.is_empty() && computers.iter().all(|(_, reached)| reached.is_ok());

    // A scan that a caller asks for, first with the lists still
    // switched off: of a copy of a program of Windows, in a folder
    // that the users of the computer can read. The rule of the bundle
    // matches it as it matches every file. What the check says of it
    // now is held against what it says with the lists on.
    let signed = places.join("signed");
    fs::create_dir(&signed).unwrap();
    let of_windows =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
            .join("System32")
            .join("cmd.exe");
    let copy = signed.join("a copy of a program of Windows.exe");
    let copied = match fs::copy(&of_windows, &copy) {
        Ok(_) => true,
        Err(error) => {
            println!(
                "STEP 5 RESULT a caller's scan: NOT TRIED. {} could not be copied by the \
                 test: {error}",
                of_windows.display()
            );
            false
        }
    };
    // What the check said of the copy in a report, in the report's own
    // words.
    let of_the_copy = |report: &ScanReport| -> Option<TrustAnswer> {
        answers_in(report)
            .into_iter()
            .find(|(path, _)| path.file_name() == copy.file_name())
            .map(|(_, answer)| answer.clone())
    };
    let with_the_lists_off_for_a_caller = copied
        .then(|| a_callers_scan(second.as_ref(), &mut administrator, &endpoint, &signed))
        .and_then(|(who, report)| match report {
            Ok(report) => {
                let said = of_the_copy(&report);
                println!(
                    "STEP 5 a caller's scan with the lists off, asked for by {who}: the check \
                     says of itself {:?}; it was asked about {} and vouched for {}. Of the \
                     copy of {}: {said:?}",
                    report.trust_check,
                    files_in_words(report.stats.trust_checks),
                    report.stats.files_trusted,
                    of_windows.display()
                );
                if report.trust_check.as_ref().map(|check| check.network) != Some(NetworkUse::Never)
                {
                    wrong.push(format!(
                        "the lists were switched off, and the report of a caller's scan does \
                         not say that its check asked nobody: {:?}",
                        report.trust_check
                    ));
                }
                said
            }
            Err(error) => {
                wrong.push(format!(
                    "a scan that {who} asked for with the lists off was not run: {error}"
                ));
                None
            }
        });

    let answered = administrator.set(Setting::RevocationLists(true)).unwrap();
    let scans_with = administrator
        .status()
        .unwrap()
        .runs_with
        .unwrap_or_default();
    println!(
        "STEP 5 the test switches the lists of revoked certificates on: {answered:?}. The \
         service's check of who signed a file says of itself: {}",
        scans_with["trust_check"]
    );
    assert!(answered.0.revocation_lists, "{answered:?}");
    assert!(answered.1.is_empty(), "{:?}", answered.1);
    assert_eq!(scans_with["trust_check"]["network"], "listed_signers");

    // The package once more, on a schedule for the minute after next:
    // the same files, the same findings, and the check that fetches.
    // The service is the system, and so are its requests and what
    // Windows judges for it.
    if let (Some(off), Some((_, folder))) = (&with_the_lists_off, &package) {
        let now = the_minute_by_the_services_clock(&mut administrator, &text(&plain));
        let at = at_minute((now + 2) % (24 * 60));
        let again = administrator
            .schedule(Days::Daily, at, ToScan::Folders(vec![text(folder)]))
            .unwrap()
            .added
            .unwrap();
        println!(
            "STEP 5 the package once more, with the lists switched on: schedule {again}, set \
             for {at} when the service's clock shows minute {now} of the day"
        );
        let last = until(
            Duration::from_secs(10 * 60),
            "the scan of the package with the lists switched on",
            || ended(&mut administrator, again),
        );
        let history = administrator.history(0).unwrap();
        let scan = scan_of(&history.scans, again)
            .expect("the second scan of the package, in the history that an administrator is told");
        println!(
            "STEP 5 the second scan of the package in the history: {scan:?}; as a caller is \
             told: {last:?}"
        );
        let number = scan.scan.rsplit('-').next().unwrap_or_default();
        let log = fs::read_to_string(layout.log()).unwrap();
        match (SignaturesSaid::in_the_log(&log, number), &scan.end) {
            (Some(on), Some(end)) => {
                println!(
                    "STEP 5 RESULT the lists of revoked certificates, fetched by the installed \
                     service as {}: with the lists off the check vouched for {} of {} files, \
                     and with them on for {} of {}, in a scan of {} ms that reports {} of {} \
                     files. Not vouched for, with the lists on: {:?}. The line: {}",
                    record.account,
                    off.vouched,
                    off.asked,
                    on.vouched,
                    on.asked,
                    end.milliseconds,
                    end.detected,
                    end.files,
                    on.why_not,
                    on.line
                );
                // The line says what the scan's check does. That lists
                // came is what the numbers say, against those of the
                // scan before.
                if !on
                    .line
                    .contains("; it asks for the issuer's list of revoked certificates ")
                {
                    wrong.push(format!(
                        "the lists of revoked certificates were switched on, and the line \
                         about the second scan of the package does not say that its check \
                         asks for them: {}",
                        on.line
                    ));
                }
                let accounted_for =
                    on.vouched + on.why_not.iter().map(|(_, files)| files).sum::<u64>();
                if accounted_for != on.asked {
                    wrong.push(format!(
                        "with the lists on, the check of who signed a file was asked about {} \
                         files, and the line about it accounts for {accounted_for}. The line: \
                         {}",
                        on.asked, on.line
                    ));
                }
                // The same package, so the same files to ask about.
                if on.asked != off.asked {
                    wrong.push(format!(
                        "the check was asked about {} files of the package with the lists \
                         off, and about {} with them on",
                        off.asked, on.asked
                    ));
                }
                // The rule matches every file, so what is not vouched
                // for is reported, and nothing else is.
                if end.detected + on.vouched != end.files {
                    wrong.push(format!(
                        "with the lists on, {} files of the package were vouched for and {} \
                         are reported, which is not all {} of them",
                        on.vouched, end.detected, end.files
                    ));
                }
                // A list that names a certificate takes a file's trust
                // away, and nothing else that a list says does: so
                // fewer files than before would be a certificate of
                // Microsoft's that is revoked, or a fault.
                if on.vouched < off.vouched {
                    wrong.push(format!(
                        "the check vouched for {} files of the package with the lists off, \
                         and for {} with them on. The line: {}",
                        off.vouched, on.vouched, on.line
                    ));
                }
                let open = off.because("revocation_unknown");
                if on.vouched > off.vouched {
                    println!(
                        "STEP 5 RESULT a file that its package clears, with the lists on: {} \
                         files more were vouched for than with the lists off, of the {open} \
                         whose signature held and about whose certificates Windows had \
                         nothing stored. {} of those are left",
                        on.vouched - off.vouched,
                        on.because("revocation_unknown")
                    );
                } else if open == 0 {
                    println!(
                        "STEP 5 RESULT a file that its package clears, with the lists on: \
                         NOTHING TO SHOW. With the lists off, no file was left for want of \
                         knowing whether a certificate was revoked"
                    );
                } else if all_reached {
                    wrong.push(format!(
                        "the installed service fetched lists of revoked certificates and \
                         vouched for no file more than without them, though the test's own \
                         process reached every computer that the trust list names. The line: \
                         {}",
                        on.line
                    ));
                } else {
                    println!(
                        "STEP 5 RESULT a file that its package clears, with the lists on: NOT \
                         SHOWN. No file more was vouched for, and the test's own process did \
                         not reach every computer that the trust list names either"
                    );
                }
            }
            (said, end) => wrong.push(format!(
                "the second scan of the package has no end in the history, or the log has no \
                 line about its check of who signed a file: {said:?}, {end:?}"
            )),
        }
    }

    // The same scan of the caller's, with the lists on. The service
    // reads for a caller with the caller's rights, which it has on
    // around each opening and at no other time; the question about a
    // certificate is asked with the service's own. A check that found
    // itself asking with somebody's rights on would ask nobody, and
    // its answer would say so.
    if copied {
        let (who, report) = a_callers_scan(second.as_ref(), &mut administrator, &endpoint, &signed);
        match report {
            Err(error) => wrong.push(format!(
                "a scan that {who} asked for with the lists on was not run: {error}"
            )),
            Ok(report) => {
                let said = of_the_copy(&report);
                println!(
                    "STEP 5 RESULT a caller's scan with the lists on, asked for by {who}: the \
                     check says of itself {:?}; it was asked about {} and vouched for {}. Of \
                     the copy of {}: {said:?}. With the lists off it had said: \
                     {with_the_lists_off_for_a_caller:?}",
                    report.trust_check,
                    files_in_words(report.stats.trust_checks),
                    report.stats.files_trusted,
                    of_windows.display()
                );
                if report.trust_check.as_ref().map(|check| check.network)
                    != Some(NetworkUse::ListedSigners)
                {
                    wrong.push(format!(
                        "the lists were switched on, and the report of a caller's scan does \
                         not say that its check fetches them: {:?}",
                        report.trust_check
                    ));
                }
                for (path, answer) in answers_in(&report) {
                    if let TrustAnswer::NotTrusted { detail, .. } = answer
                        && detail.contains("acts for somebody else")
                    {
                        wrong.push(format!(
                            "in a scan that {who} asked for, the check of who signed a file \
                             found itself with somebody's rights on when it was to ask about \
                             a certificate, for {}: {detail}",
                            path.display()
                        ));
                    }
                }
                // Whether the lists made the difference for this file
                // is known only where it was not vouched for without
                // them: Windows may have stored what there is to know
                // about a program of its own.
                let was_open = matches!(
                    &with_the_lists_off_for_a_caller,
                    Some(TrustAnswer::NotTrusted { reason, .. }) if reason == "revocation_unknown"
                );
                match (&said, was_open) {
                    (Some(TrustAnswer::Trusted { .. }), true) => println!(
                        "STEP 5 RESULT a file of a caller's scan, cleared by a list that the \
                         service fetched: with the lists off Windows did not know whether a \
                         certificate of the copy's signature was revoked, and with them on \
                         the copy was vouched for and is not reported"
                    ),
                    (Some(TrustAnswer::Trusted { .. }), false) => println!(
                        "STEP 5 RESULT a file of a caller's scan, cleared by a list that the \
                         service fetched: NOT SHOWN. The copy was vouched for with the lists \
                         on, and nothing was open about it with the lists off"
                    ),
                    (Some(TrustAnswer::NotTrusted { reason, detail }), _) if all_reached => {
                        wrong.push(format!(
                            "a copy of a program of Windows was not vouched for in a scan \
                             that {who} asked for with the lists on, though the test's own \
                             process reached every computer that the trust list names: \
                             {reason}: {detail}"
                        ));
                    }
                    (Some(TrustAnswer::NotTrusted { reason, detail }), _) => println!(
                        "STEP 5 RESULT a file of a caller's scan, with the lists on: NOT \
                         SHOWN. The copy was not vouched for ({reason}: {detail}), and the \
                         test's own process did not reach every computer that the trust list \
                         names either"
                    ),
                    (None, _) => wrong.push(format!(
                        "the check of who signed a file was not asked about the copy of a \
                         program of Windows in a scan that {who} asked for: {:?}",
                        report.stats
                    )),
                }
            }
        }
    }
    for said in &wrong[said_so_far..] {
        println!("STEP 5 WRONG: {said}");
    }

    // What the service wrote into its log about all of it: every line
    // from where the first of the three schedules was set. The lines
    // before are those of the schedules that were set to find the
    // minute.
    let log = fs::read_to_string(layout.log()).unwrap();
    let first_of_the_three = format!("schedules: number {of_folders} set by ");
    let mut printing = false;
    for line in log.lines() {
        printing |= line.contains(&first_of_the_three);
        if printing {
            println!("STEP 5 LOG {line}");
        }
    }
    assert!(
        log.contains(&format!("started by schedule {of_folders} for ")),
        "{log}"
    );
    assert!(log.contains(", with the service's own rights"), "{log}");
    assert!(log.contains("everything: "), "{log}");

    drop(second);
    assert_eq!(installed::stop(PATIENCE).unwrap().state, State::Stopped);
    assert!(
        wrong.is_empty(),
        "what a run on a Windows was to show, and did not: {wrong:#?}"
    );
}
