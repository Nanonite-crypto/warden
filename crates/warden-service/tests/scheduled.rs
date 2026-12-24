//! Scans on a schedule, as the service runs them: in memory, with a
//! clock that the test turns and with the look at the clock as a call.
//!
//! What a schedule is, how it is set and who is told what about it is
//! in `schedules.rs`. Here a schedule comes due: the scan starts at its
//! time, not before it and once, it reads with the service's own
//! rights and is in the history as nobody's, each place of the schedule
//! stands by itself, and every caller is told how the scans have gone.

// Tests state what they expect by unwrapping.
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use warden_engine::Scanner;
use warden_ipc::{
    Asked as AskedBy, Client, Days, Ending, History, LastRun, PastScan, ReadAs, RunEnd, Runs,
    ScheduleRuns, TimeOfDay, ToScan, memory,
};
use warden_service::{Config, Server};

use common::{
    Asked, GivesWay, PUBLISHED, Turned, administrator, caller_from, folder, scanner,
    scanner_that_steps_in_before_its_first_file, server_by_the_clock, text, threat, tree, user,
    zip_of,
};

/// The file of the notes on the schedules.
const SERVED_FILE: &str = "served.json";

/// A user of the computer and an administrator who has the rights on,
/// by names as Windows writes users.
const USER: &str = "S-1-5-21-7-7-7-1001";
const ADMINISTRATOR: &str = "S-1-5-21-7-7-7-500";

/// How long a test waits for a scan on a schedule.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long after its first try a scan of these tests tries a place
/// that is held once more: long enough to be measured, short, and
/// longer than the half second that a scan gives which a caller waits
/// for, so that a test sees which of the two times a scan went by.
const SECOND_TRY: Duration = Duration::from_millis(700);

fn at(written: &str) -> TimeOfDay {
    written.parse().unwrap()
}

fn lines(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().unwrap().clone()
}

/// What a file of the state holds.
fn on_disk(state: &Path, file: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(state.join(file)).unwrap()).unwrap()
}

/// A new folder called `name` in `dir`, and its path.
fn a_folder(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::create_dir(&path).unwrap();
    path
}

/// These folders, as a request names them.
fn folders(paths: &[&Path]) -> ToScan {
    ToScan::Folders(paths.iter().map(|path| text(path)).collect())
}

/// The minute after `moment`, written as a moment is.
fn the_minute_after(moment: &str) -> String {
    let format = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]");
    let parsed = time::PrimitiveDateTime::parse(moment, format).unwrap();
    (parsed + time::Duration::minutes(1))
        .format(format)
        .unwrap()
}

/// A moment as a point in time is written, on the clock of these
/// tests, whose zone is UTC.
fn in_utc(moment: &str) -> String {
    format!("{}:00Z", moment.replace(' ', "T"))
}

/// A service as it is installed for a whole computer, with a folder for
/// its state, the stand-in for the system's answers about folders, and
/// a clock that the test turns. The clock shows the 24th of December
/// 2026, a Thursday, at ten to three in the night, until a test says
/// otherwise.
struct Service {
    _keep: tempfile::TempDir,
    state: PathBuf,
    system: Arc<Asked>,
    clock: Arc<Turned>,
    server: Arc<Server>,
    log: Arc<Mutex<Vec<String>>>,
}

/// The limits of the services of these tests: those of an installed
/// one, with a shorter time before a place that is held is tried once
/// more.
fn config() -> Config {
    Config {
        scheduled_second_try: SECOND_TRY,
        ..Config::installed()
    }
}

impl Service {
    fn new() -> Self {
        Self::scanning_with(scanner())
    }

    fn scanning_with(scanner: Scanner) -> Self {
        Self::at("2026-12-24 02:50", scanner)
    }

    fn at(local: &str, scanner: Scanner) -> Self {
        let (keep, state) = folder();
        let system = Asked::new();
        let clock = Turned::at(local);
        let (server, log) =
            server_by_the_clock(scanner, config(), &state, system.clone(), clock.clone());
        Self {
            _keep: keep,
            state,
            system,
            clock,
            server,
            log,
        }
    }

    /// The same service after it was stopped and started: a new one
    /// with the same folder, the same stand-in and the same clock.
    fn started_again(&mut self) {
        self.server.stop();
        let (server, log) = server_by_the_clock(
            scanner(),
            config(),
            &self.state,
            self.system.clone(),
            self.clock.clone(),
        );
        self.server = server;
        self.log = log;
    }

    fn administrator(&self) -> Client<memory::Stream> {
        caller_from(&self.server, administrator(ADMINISTRATOR)).0
    }

    fn user(&self) -> Client<memory::Stream> {
        caller_from(&self.server, user(USER)).0
    }

    /// One look at the clock, and whatever it started has ended.
    fn looks(&self) {
        self.server.look_at_the_clock();
        self.is_idle();
    }

    /// Waits until no scan on a schedule runs.
    fn is_idle(&self) {
        assert!(
            self.server.wait_for_the_schedules(PATIENCE),
            "a scan on a schedule did not end: {:#?}",
            lines(&self.log)
        );
    }

    /// Time passes until the clock shows `local`, and the service looks
    /// at its clock once a minute on the way, as the program that runs
    /// it does. What a look started is not waited for.
    fn minutes_pass_until(&self, local: &str) {
        let mut shown = self.clock.shown();
        assert!(shown.as_str() <= local, "{shown} is after {local}");
        while shown != local {
            shown = the_minute_after(&shown);
            self.clock.turn_to(&shown);
            self.server.look_at_the_clock();
        }
    }

    /// [`minutes_pass_until`](Self::minutes_pass_until), with whatever
    /// a look started over before the next look is made: as it is when
    /// a minute lies between two looks.
    fn minutes_pass_one_by_one_until(&self, local: &str) {
        let mut shown = self.clock.shown();
        assert!(shown.as_str() <= local, "{shown} is after {local}");
        while shown != local {
            shown = the_minute_after(&shown);
            self.clock.turn_to(&shown);
            self.looks();
        }
    }

    /// The service has started and looked at its clock for the first
    /// time, and the wait that begins with that look is over.
    fn has_waited(&self) {
        self.server.look_at_the_clock();
        let mut shown = self.clock.shown();
        for _ in 0..3 {
            shown = the_minute_after(&shown);
            self.clock.turn_to(&shown);
            self.server.look_at_the_clock();
        }
        self.is_idle();
    }

    /// The scans that an administrator is told of, the newest last.
    fn history(&self) -> History {
        self.administrator().history(0).unwrap()
    }

    /// What every caller is told about how the scans of the schedule
    /// with the number `id` have gone, asked as a user.
    fn runs_of(&self, id: u64) -> Runs {
        self.user()
            .schedules()
            .unwrap()
            .schedules
            .into_iter()
            .find(|schedule| schedule.id == id)
            .unwrap()
            .runs
            .unwrap()
    }

    /// The lines of the log that begin with `begins`.
    fn logged(&self, begins: &str) -> Vec<String> {
        lines(&self.log)
            .into_iter()
            .filter(|line| line.starts_with(begins))
            .collect()
    }

    /// Where the service says the folder at `path` is, as it writes a
    /// place for a person.
    fn written(&self, path: &Path) -> String {
        use warden_service::places::System as _;
        self.system.written(&self.system.place_at(path))
    }
}

/// How a scan on a schedule that went well is told to every caller.
fn finished(started: &str, ended: &str) -> LastRun {
    LastRun {
        started: in_utc(started),
        ended: Some(in_utc(ended)),
        how: Some(RunEnd::Finished),
        not_scanned: 0,
        nothing_scanned: false,
    }
}

/// A scan starts at the time that its schedule names: not a minute
/// before it, and once. It reads with the service's own rights, it is
/// in the history as a scan that nobody asked for and that its
/// schedule started, among the scans of the administrators, and every
/// caller is told that it ran and how it ended. What it found is for
/// whoever may read that history.
#[test]
fn a_schedule_runs_at_its_time_not_before_it_and_once() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 3, 1);
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    // Set at ten to three, it counts as served up to yesterday's three
    // o'clock, and its first scan is tonight's.
    assert_eq!(
        service.runs_of(1),
        Runs {
            served: "2026-12-23 03:00".to_owned(),
            running: false,
            last: None,
            all_scanned: None,
        }
    );

    // Not before its time.
    service.has_waited();
    service.minutes_pass_until("2026-12-24 02:59");
    service.is_idle();
    assert!(service.history().scans.is_empty());
    assert!(service.logged("scan ").is_empty());

    // At its time.
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();
    let told = service.history();
    assert_eq!(told.scans.len(), 1, "{told:#?}");
    let scan = &told.scans[0];
    assert_eq!(scan.ending, Ending::Finished);
    // Nobody asked for it, and it is among the administrators' scans.
    assert_eq!((scan.who.as_str(), scan.administrator), ("", true));
    let start = scan.start.as_ref().unwrap();
    assert_eq!(start.asked, AskedBy::Schedule);
    assert_eq!(start.schedule, Some(1));
    assert_eq!(start.read_as, ReadAs::Service);
    assert_eq!(start.roots, [service.written(&games)]);
    let end = scan.end.as_ref().unwrap();
    assert_eq!((end.files, end.detected), (4, 1));
    assert_eq!(end.found.len(), 1);
    assert!(
        end.found[0].path.ends_with("00000.bin") && end.found[0].path.contains("found"),
        "{:?}",
        end.found
    );
    assert_eq!(end.places_not_scanned, 0);
    assert!(!end.passed_something_over() && !end.nothing_was_scanned());
    // The log has its start and its end.
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-24 03:00, 1 place, with the service's \
          own rights"
        ]
    );
    let ended = service.logged("scan 1: finished");
    assert_eq!(ended.len(), 1);
    assert!(
        ended[0].starts_with("scan 1: finished, 4 files, 1 detected, "),
        "{ended:?}"
    );
    // The clock of these tests tells a local time, and the log has
    // nothing to say about that.
    assert!(service.logged("schedules: this computer").is_empty());

    // What every caller is told: that it ran, when, and how it ended,
    // with the schedules and in the status.
    let ran = Runs {
        served: "2026-12-24 03:00".to_owned(),
        running: false,
        last: Some(finished("2026-12-24 03:00", "2026-12-24 03:00")),
        all_scanned: Some(in_utc("2026-12-24 03:00")),
    };
    assert_eq!(service.runs_of(1), ran);
    let mut a_user = service.user();
    let status = a_user.status().unwrap();
    assert_eq!(
        status.scheduled,
        [ScheduleRuns {
            id: 1,
            runs: ran.clone()
        }]
    );
    // And no more than that: a user has no scan in the history, and
    // none is counted as that user's.
    assert_eq!(status.scans_finished, 0);
    assert!(status.jobs.is_empty());
    let own = a_user.history(0).unwrap();
    assert!(own.scans.is_empty() && !own.of_everybody, "{own:#?}");
    // An administrator's count has it.
    assert_eq!(admin.status().unwrap().scans_finished, 1);

    // What the service remembers about it, as its file has it.
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"],
        json!([{
            "id": 1,
            "moment": "2026-12-24 03:00",
            "scans": 1,
            "last": {
                "started": "2026-12-24T03:00:00Z",
                "ended": {
                    "at": "2026-12-24T03:00:00Z",
                    "how": "finished",
                    "not_scanned": 0,
                    "nothing_scanned": false
                }
            },
            "without_end": 0,
            "rests_until": null,
            "all_scanned": "2026-12-24T03:00:00Z"
        }])
    );

    // Once: the minutes after it start nothing.
    service.minutes_pass_until("2026-12-24 03:30");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);

    // And again at its next time, a day later.
    service.minutes_pass_until("2026-12-25 02:59");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    let told = service.history();
    assert_eq!(told.scans.len(), 2, "{told:#?}");
    assert_eq!(
        service.runs_of(1),
        Runs {
            served: "2026-12-25 03:00".to_owned(),
            running: false,
            last: Some(finished("2026-12-25 03:00", "2026-12-25 03:00")),
            all_scanned: Some(in_utc("2026-12-25 03:00")),
        }
    );
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["scans"],
        json!(1)
    );
}

/// A moment that passes while the computer is off or asleep is made up
/// at the first look after it, once, however many were missed, and
/// not before the wait that begins with a look which comes late. The
/// same holds for a service that starts after a moment has passed.
#[test]
fn a_moment_that_was_missed_is_made_up_once_after_the_wait() {
    let mut service = Service::at("2026-12-24 12:00", scanner());
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 0);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    assert!(service.history().scans.is_empty());

    // Three nights pass without a look: the computer was off.
    service.clock.turn_to("2026-12-27 10:00");
    service.looks();
    assert!(service.history().scans.is_empty());
    let said = service.logged("schedules: this look at the clock comes ");
    assert_eq!(said.len(), 1, "{:#?}", lines(&service.log));
    assert!(
        said[0].ends_with(
            " s after the one before it, as after a sleep of the computer; nothing is done \
             about a schedule for 3 minutes"
        ),
        "{said:?}"
    );
    // Nothing while the wait runs.
    service.minutes_pass_until("2026-12-27 10:02");
    service.is_idle();
    assert!(service.history().scans.is_empty());
    // Then one scan, for the last moment that was missed.
    service.minutes_pass_until("2026-12-27 10:03");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-27 03:00, 1 place, with the service's \
          own rights"
        ]
    );
    assert_eq!(
        service.runs_of(1),
        Runs {
            served: "2026-12-27 03:00".to_owned(),
            running: false,
            last: Some(finished("2026-12-27 10:03", "2026-12-27 10:03")),
            all_scanned: Some(in_utc("2026-12-27 10:03")),
        }
    );
    // And no second one for the nights before it.
    service.minutes_pass_until("2026-12-27 10:30");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);

    // The service is stopped, a night passes, and it starts in the
    // morning: one scan, after the wait that its first look begins.
    service.clock.turn_to("2026-12-28 09:00");
    service.started_again();
    service.looks();
    assert_eq!(service.history().scans.len(), 1);
    assert_eq!(
        service.logged("schedules: the service has just looked"),
        [
            "schedules: the service has just looked at its clock for the first time, and does \
          nothing about a schedule for 3 minutes"
        ]
    );
    service.minutes_pass_until("2026-12-28 09:02");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);
    service.minutes_pass_until("2026-12-28 09:03");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 2);
    assert_eq!(service.runs_of(1).served, "2026-12-28 03:00");
}

/// Two schedules that are due at one moment run one after the other,
/// in the order of their numbers: the service runs one scan on a
/// schedule at a time.
#[test]
fn two_schedules_that_are_due_at_one_moment_run_in_turn() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let first = a_folder(&dir, "first");
    let second = a_folder(&dir, "second");
    tree(&first, 5, 1);
    tree(&second, 2, 2);
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&first]))
        .unwrap();
    admin
        .schedule(Days::Thursday, at("03:00"), folders(&[&second]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();

    let told = service.history();
    let of: Vec<(Option<u64>, u64)> = told
        .scans
        .iter()
        .map(|scan: &PastScan| {
            (
                scan.start.as_ref().unwrap().schedule,
                scan.end.as_ref().unwrap().files,
            )
        })
        .collect();
    assert_eq!(of, [(Some(1), 6), (Some(2), 4)], "{told:#?}");
    // The second started when the first had ended.
    let log = lines(&service.log);
    let line = |begins: &str| {
        log.iter()
            .position(|line| line.starts_with(begins))
            .unwrap_or_else(|| panic!("no line begins with {begins:?}: {log:#?}"))
    };
    assert!(line("scan 1: started by schedule 1") < line("scan 1: finished"));
    assert!(line("scan 1: finished") < line("scan 2: started by schedule 2"));
    assert!(line("scan 2: started by schedule 2") < line("scan 2: finished"));
    for id in [1, 2] {
        assert_eq!(service.runs_of(id).served, "2026-12-24 03:00");
    }
}

/// A scan that the test holds before it reads its first file, and lets
/// go of when it says so.
struct HeldScan {
    /// Told when the scan has come to its first file.
    came: mpsc::Receiver<()>,
    /// Lets the scan go on.
    go_on: mpsc::Sender<()>,
}

/// A scanner whose first scan waits before its first file until the
/// test lets it go on.
fn a_scanner_that_waits() -> (Scanner, HeldScan) {
    let (has_come, came) = mpsc::channel();
    let (go_on, may_go_on) = mpsc::channel();
    let has_come = Mutex::new(has_come);
    let may_go_on = Mutex::new(may_go_on);
    let scanner = scanner_that_steps_in_before_its_first_file(move || {
        has_come.lock().unwrap().send(()).unwrap();
        may_go_on
            .lock()
            .unwrap()
            .recv_timeout(PATIENCE)
            .expect("the test never let the scan go on");
    });
    (scanner, HeldScan { came, go_on })
}

impl HeldScan {
    /// Waits until the scan has come to its first file.
    fn has_come(&self) {
        self.came
            .recv_timeout(PATIENCE)
            .expect("the scan never came to its first file");
    }

    fn goes_on(&self) {
        self.go_on.send(()).unwrap();
    }
}

/// A schedule whose moment comes while its own scan for the moment
/// before still runs gets no second scan: that moment counts as served
/// by the scan that runs, and the log says so. While it runs, every
/// caller is told that it does and since when, and it is an
/// administrator's to see among the scans and nobody else's.
#[test]
fn a_moment_that_comes_while_its_schedules_scan_runs_is_served_by_that_scan() {
    let (scanner, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();

    // It runs: every caller is told so, and since when.
    assert_eq!(
        service.runs_of(1),
        Runs {
            served: "2026-12-24 03:00".to_owned(),
            running: true,
            last: Some(LastRun {
                started: in_utc("2026-12-24 03:00"),
                ended: None,
                how: None,
                not_scanned: 0,
                nothing_scanned: false,
            }),
            all_scanned: None,
        }
    );
    // The scan is an administrator's to see, and no user's.
    let mut a_user = service.user();
    assert!(a_user.status().unwrap().jobs.is_empty());
    assert_eq!(admin.status().unwrap().jobs, [1]);
    // In the notes it is a scan without an end, counted as one before
    // it started.
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["of"][0]["last"]["ended"], json!(null));
    assert_eq!(notes["of"][0]["without_end"], json!(1));

    // A day passes, and it still runs.
    service.minutes_pass_until("2026-12-25 02:59");
    assert!(service.logged("schedules: the moment ").is_empty());
    service.minutes_pass_until("2026-12-25 03:00");
    assert_eq!(
        service.logged("schedules: the moment "),
        [
            "schedules: the moment 2026-12-25 03:00 of number 1 came while its scan for \
          2026-12-24 03:00 still runs; it counts as served by that scan, and no second scan \
          is started for it"
        ]
    );
    service.minutes_pass_until("2026-12-25 03:05");
    // Said once, and not with every look.
    assert_eq!(service.logged("schedules: the moment ").len(), 1);
    let running = service.runs_of(1);
    assert_eq!(
        (running.served.as_str(), running.running),
        ("2026-12-25 03:00", true)
    );

    // It ends, and nothing is started for the moment that it served.
    held.goes_on();
    service.is_idle();
    service.minutes_pass_until("2026-12-25 03:10");
    service.is_idle();
    let told = service.history();
    assert_eq!(told.scans.len(), 1, "{told:#?}");
    assert_eq!(told.scans[0].ending, Ending::Finished);
    assert_eq!(
        service.runs_of(1),
        Runs {
            served: "2026-12-25 03:00".to_owned(),
            running: false,
            last: Some(finished("2026-12-24 03:00", "2026-12-25 03:05")),
            all_scanned: Some(in_utc("2026-12-25 03:05")),
        }
    );
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["of"][0]["scans"], json!(1));
    assert_eq!(notes["of"][0]["without_end"], json!(0));
    // Its next scan is at its next time.
    service.minutes_pass_until("2026-12-26 03:00");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 2);
}

/// Puts a link to the folder `to` at `link`: a symbolic link, and on
/// Windows a junction, which takes no right to make.
fn a_link_to_a_folder(link: &Path, to: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(to, link).unwrap();
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(to)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }
}

/// A threat in a folder of its own, for a place that is to be found
/// scanned.
fn a_place_with_a_threat(dir: &Path, name: &str, number: u32) -> PathBuf {
    let path = a_folder(dir, name);
    fs::write(path.join("found.bin"), threat(number)).unwrap();
    path
}

/// The lines of the log about places that scan `number` did not scan,
/// each from the place on.
fn not_scanned_lines(service: &Service, number: u64) -> Vec<String> {
    let begins = format!("scan {number}: a place of schedule 1 was not scanned: ");
    service
        .logged(&begins)
        .into_iter()
        .map(|line| line[begins.len()..].to_owned())
        .collect()
}

/// A scan on a schedule opens each place of its schedule by itself,
/// and scans what it could open: one place that is not there, that is
/// a file or a link, or that a program holds does not keep the others
/// from being scanned. A place that is held is tried once more, when
/// the others are open and no sooner than a moment after its first
/// try. And a place that was not scanned is said as loudly as a
/// finding: the log has a line for each, the history names each with
/// its reason, and every caller is told how many there were.
#[test]
fn each_place_of_a_schedule_stands_by_itself() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let fine = a_place_with_a_threat(&dir, "fine", 1);
    let gone = a_place_with_a_threat(&dir, "gone", 2);
    let a_file = a_place_with_a_threat(&dir, "a file", 3);
    let held = a_place_with_a_threat(&dir, "held", 4);
    let let_go = a_place_with_a_threat(&dir, "let go", 5);
    let a_link = a_place_with_a_threat(&dir, "a link", 6);
    let elsewhere = a_place_with_a_threat(&dir, "elsewhere", 7);
    let places: Vec<&Path> = vec![&fine, &gone, &a_file, &held, &let_go, &a_link];
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&places))
        .unwrap();
    let written: Vec<String> = places.iter().map(|path| service.written(path)).collect();
    // Setting a schedule looks at each folder. What is counted below
    // are the tries of the scan.
    let set = Instant::now();
    let tries_of = |name: &str| -> Vec<Instant> {
        service
            .system
            .tried_to_list(name)
            .into_iter()
            .filter(|tried| *tried > set)
            .collect()
    };

    // Since it was set: one folder is gone, one is a file now, one is
    // a link to a folder with a threat in it, and two are held by a
    // program, one of which lets go when it is asked.
    fs::remove_dir_all(&gone).unwrap();
    fs::remove_dir_all(&a_file).unwrap();
    fs::write(&a_file, threat(3)).unwrap();
    fs::remove_dir_all(&a_link).unwrap();
    a_link_to_a_folder(&a_link, &elsewhere);
    service.system.is_held_to_be_listed_for("held", 2);
    service.system.is_held_to_be_listed_for("let go", 1);

    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();

    // What could be opened was scanned: the place that nobody touched,
    // and the one that was let go of.
    let told = service.history();
    assert_eq!(told.scans.len(), 1, "{told:#?}");
    let end = told.scans[0].end.as_ref().unwrap();
    assert_eq!(told.scans[0].ending, Ending::Finished);
    assert_eq!((end.files, end.detected), (2, 2), "{end:#?}");
    let found: Vec<&str> = end.found.iter().map(|found| found.path.as_str()).collect();
    assert!(
        found.iter().any(|path| path.contains("fine"))
            && found.iter().any(|path| path.contains("let go")),
        "{found:?}"
    );
    // Nothing behind the link was read.
    assert!(
        !found.iter().any(|path| path.contains("elsewhere")),
        "{found:?}"
    );

    // Each place that was not scanned, with its reason, in the order
    // in which the schedule names them.
    let held_twice = "another program held it, at the first try and at the one after the other \
                      places were opened; the scan does not wait for that";
    let expected = vec![
        (written[1].clone(), "nothing is there".to_owned()),
        (
            written[2].clone(),
            "there is a file at its place, and no folder".to_owned(),
        ),
        (written[3].clone(), held_twice.to_owned()),
        (
            written[5].clone(),
            "there is a link at its place, and no folder".to_owned(),
        ),
    ];
    let named: Vec<(String, String)> = end
        .not_scanned
        .iter()
        .map(|passed| (passed.place.clone(), passed.why.clone()))
        .collect();
    assert_eq!(named, expected);
    assert_eq!(end.places_not_scanned, expected.len() as u64);
    // Such a scan does not read as one that found nothing more.
    assert!(end.passed_something_over());
    assert!(!end.nothing_was_scanned());
    // The log has a line for each, and the line about the end counts
    // them.
    assert_eq!(
        not_scanned_lines(&service, 1),
        expected
            .iter()
            .map(|(place, why)| format!("{place}: {why}"))
            .collect::<Vec<_>>()
    );
    let ended = service.logged("scan 1: finished");
    assert!(
        ended[0].ends_with(&format!(
            "; {} of the {} places of schedule 1 were not scanned",
            expected.len(),
            places.len()
        )),
        "{ended:?}"
    );

    // Every caller is told how many, and that not all was scanned:
    // there is no date on which all places were.
    let runs = service.runs_of(1);
    let last = runs.last.unwrap();
    assert_eq!(last.how, Some(RunEnd::Finished));
    assert_eq!(last.not_scanned, expected.len() as u64);
    assert!(!last.nothing_scanned);
    assert_eq!(runs.all_scanned, None);
    // Which places, and why, is not in what a user is told.
    let as_sent = serde_json::to_string(&service.user().status().unwrap()).unwrap();
    assert!(
        !as_sent.contains("gone") && !as_sent.contains("nothing is there"),
        "{as_sent}"
    );

    // The place that was held and let go of was tried twice, the
    // second time no sooner than a holder is given; so was the one
    // that was held again, and no place a third time.
    for name in ["held", "let go"] {
        let tries = tries_of(name);
        assert_eq!(tries.len(), 2, "{name}");
        assert!(
            tries[1].duration_since(tries[0]) >= SECOND_TRY,
            "{name}: tried again after {:?}",
            tries[1].duration_since(tries[0])
        );
    }
    assert_eq!(tries_of("fine").len(), 1);
    // The second tries came when every other place had been tried.
    let last_first_try = ["fine", "gone", "a file"]
        .into_iter()
        .map(|name| tries_of(name)[0])
        .max()
        .unwrap();
    assert!(tries_of("let go")[1] > last_first_try);
}

/// A scan on a schedule of which nothing could be scanned, because
/// none of its places could be opened, has not come to its end like
/// one that read something: the history says that nothing was scanned,
/// and so does what every caller is told. The moment counts as served
/// all the same, and no second scan is started for it.
#[test]
fn a_schedule_none_of_whose_places_is_there_scans_nothing_and_says_so() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let one = a_place_with_a_threat(&dir, "one", 1);
    let other = a_place_with_a_threat(&dir, "other", 2);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&one, &other]))
        .unwrap();
    fs::remove_dir_all(&one).unwrap();
    fs::remove_dir_all(&other).unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();

    let told = service.history();
    assert_eq!(told.scans.len(), 1, "{told:#?}");
    let end = told.scans[0].end.as_ref().unwrap();
    assert_eq!((end.files, end.detected, end.places_not_scanned), (0, 0, 2));
    assert_eq!(end.why, None);
    assert!(end.nothing_was_scanned() && end.passed_something_over());
    assert_eq!(
        service.logged("scan 1: nothing was scanned"),
        ["scan 1: nothing was scanned; 2 of the 2 places of schedule 1 were not scanned"]
    );
    assert_eq!(not_scanned_lines(&service, 1).len(), 2);

    let runs = service.runs_of(1);
    assert_eq!(runs.served, "2026-12-24 03:00");
    assert_eq!(
        runs.last,
        Some(LastRun {
            not_scanned: 2,
            nothing_scanned: true,
            ..finished("2026-12-24 03:00", "2026-12-24 03:00")
        })
    );
    assert_eq!(runs.all_scanned, None);
    // It has an end, so it is no scan without one.
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["without_end"],
        json!(0)
    );

    // Served, and not done: nothing more is started that night.
    service.minutes_pass_until("2026-12-24 03:20");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);
}

/// Every caller is told when a scan last scanned all the places of its
/// schedule. The number of places that the last scan passed over is
/// gone after the next night that went well, so whoever holds a folder
/// every second night would be seen by nobody who did not look that
/// day: the date says since when.
#[test]
fn every_caller_is_told_when_all_places_of_a_schedule_were_last_scanned() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_place_with_a_threat(&dir, "games", 1);
    let held = a_place_with_a_threat(&dir, "held", 2);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games, &held]))
        .unwrap();
    service.has_waited();

    // The first night goes well.
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();
    let first = service.runs_of(1);
    assert_eq!(first.all_scanned, Some(in_utc("2026-12-24 03:00")));
    assert_eq!(first.last.unwrap().not_scanned, 0);

    // In the second, a program holds one place at both tries.
    service.system.is_held_to_be_listed_for("held", 2);
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    let second = service.runs_of(1);
    assert_eq!(second.served, "2026-12-25 03:00");
    assert_eq!(second.last.as_ref().unwrap().not_scanned, 1);
    assert_eq!(second.last.unwrap().how, Some(RunEnd::Finished));
    // The date is still that of the first night.
    assert_eq!(second.all_scanned, Some(in_utc("2026-12-24 03:00")));

    // The third goes well again, and the date moves.
    service.minutes_pass_until("2026-12-26 03:00");
    service.is_idle();
    let third = service.runs_of(1);
    assert_eq!(third.last.unwrap().not_scanned, 0);
    assert_eq!(third.all_scanned, Some(in_utc("2026-12-26 03:00")));
    assert_eq!(service.history().scans.len(), 3);
}

/// A place that lies in another place of the same schedule is scanned
/// with that one, and what is in it is read once. It is opened all the
/// same, so that one which is not there is said, wherever it lies. If
/// the place around it could not be opened, it is scanned by itself.
#[test]
fn a_place_inside_another_place_of_its_schedule_is_scanned_with_that_one() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let outer = a_place_with_a_threat(&dir, "outer", 1);
    let inner = a_place_with_a_threat(&outer, "inner", 2);
    let missing = a_place_with_a_threat(&outer, "missing", 3);
    service
        .administrator()
        .schedule(
            Days::Daily,
            at("03:00"),
            folders(&[&inner, &outer, &missing]),
        )
        .unwrap();
    let missing_written = service.written(&missing);
    fs::remove_dir_all(&missing).unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();

    let told = service.history();
    let end = told.scans[0].end.as_ref().unwrap();
    // Each of the two files once.
    assert_eq!((end.files, end.detected), (2, 2), "{end:#?}");
    assert_eq!(
        service
            .logged("scan 1: ")
            .iter()
            .filter(|line| line.contains("lies in another place"))
            .count(),
        1
    );
    assert!(
        lines(&service.log).contains(&format!(
            "scan 1: {} lies in another place that schedule 1 names, and is scanned with \
             that one",
            service.written(&inner)
        )),
        "{:#?}",
        lines(&service.log)
    );
    // The one that is not there is named, though it would lie in a
    // place that was scanned.
    assert_eq!(end.places_not_scanned, 1);
    assert_eq!(
        not_scanned_lines(&service, 1),
        [format!("{missing_written}: nothing is there")]
    );

    // The next night the place around it is held at both tries: the
    // inner one is scanned by itself.
    service.system.is_held_to_be_listed_for("outer", 2);
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    let told = service.history();
    let end = told.scans[1].end.as_ref().unwrap();
    assert_eq!((end.files, end.detected), (1, 1), "{end:#?}");
    assert_eq!(end.places_not_scanned, 2);
    assert!(end.found[0].path.contains("inner"), "{:?}", end.found);
}

/// Nothing of a scan on a schedule is a user's but to know that it ran
/// and how it ended: a user does not see it among the scans that run,
/// cannot stop it, and has nothing of it in the history. A caller with
/// an administrator's rights sees it and stops it by its number, and
/// then it is in the history as a scan that was stopped, and every
/// caller is told that it was.
#[test]
fn a_scan_on_a_schedule_is_an_administrators_to_stop_and_no_users() {
    let (scanner, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();

    let mut a_user = service.user();
    assert!(a_user.status().unwrap().jobs.is_empty());
    // A user's word does not stop it, and the answer is the one for a
    // scan that is not there.
    assert!(!a_user.cancel(1).unwrap());
    assert!(a_user.history(0).unwrap().scans.is_empty());
    // An administrator finds it in the history as a scan that runs,
    // and stops it.
    let running = service.history();
    assert_eq!(running.scans.len(), 1);
    assert_eq!(running.scans[0].ending, Ending::Running);
    assert!(admin.cancel(1).unwrap());
    held.goes_on();
    service.is_idle();

    let told = service.history();
    assert_eq!(told.scans[0].ending, Ending::Stopped, "{told:#?}");
    assert_eq!(service.logged("scan 1: stopped").len(), 1);
    let runs = service.runs_of(1);
    assert_eq!(runs.last.as_ref().unwrap().how, Some(RunEnd::Stopped));
    // A scan that was stopped did not scan all places, whatever it
    // could open.
    assert_eq!(runs.all_scanned, None);
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["of"][0]["last"]["ended"]["how"], json!("stopped"));
    // It has an end. A scan is counted before it starts, and only one
    // that ran to its end sets the count back: this one is taken out
    // of it again.
    assert_eq!(notes["of"][0]["without_end"], json!(0));
    // The moment was served: nothing more that night.
    service.minutes_pass_until("2026-12-24 03:10");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);
}

/// Taking a schedule back does not stop a scan of it that runs.
/// Whoever takes it back is told so, and how the scan is stopped. The
/// scan runs on to its end, which is in the history, and nothing of it
/// goes into the service's notes: they are about schedules that there
/// are.
#[test]
fn a_schedule_that_is_taken_back_while_its_scan_runs_leaves_the_scan_to_end() {
    let (scanner, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();

    let taken_back = admin.unschedule(1).unwrap();
    assert!(taken_back.schedules.is_empty());
    assert_eq!(
        taken_back.notes,
        [
            "A scan of this schedule runs at this moment, as scan 1. Taking the schedule back \
          does not stop it: it runs on to its end, which the history has. A caller with \
          administrator rights stops it by its number"
        ]
    );
    assert!(
        lines(&service.log).contains(
            &"schedules: number 1 was taken back while its scan runs, as scan 1; that scan \
              runs on to its end"
                .to_owned()
        )
    );
    // Nothing is remembered about a schedule that is not there.
    assert_eq!(on_disk(&service.state, SERVED_FILE)["of"], json!([]));

    held.goes_on();
    service.is_idle();
    let told = service.history();
    assert_eq!(told.scans.len(), 1);
    assert_eq!(told.scans[0].ending, Ending::Finished);
    assert_eq!(told.scans[0].end.as_ref().unwrap().detected, 1);
    // Its end did not bring the schedule back into the notes.
    assert_eq!(on_disk(&service.state, SERVED_FILE)["of"], json!([]));
    assert!(
        lines(&service.log).contains(
            &"scan 1: schedule 1 was taken back, or set anew, while its scan ran: nothing of \
              this scan is in the service's notes"
                .to_owned()
        )
    );
    assert!(service.user().status().unwrap().scheduled.is_empty());
}

/// A scan on a schedule does not start unless its start is in the
/// service's notes, on the disk: one whose start is not written could
/// be started again after every end of the service. The log says so,
/// every caller is told that a scan did not run, and the scan is
/// started at the first look after the notes can be written again.
#[test]
fn a_scan_whose_start_cannot_be_written_down_does_not_start() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    let before = fs::read(service.state.join(SERVED_FILE)).unwrap();

    // A folder is where the new file of the notes is to be.
    let in_the_way = service.state.join(format!("{SERVED_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();
    assert!(service.history().scans.is_empty());
    assert!(service.logged("scan ").is_empty());
    assert_eq!(fs::read(service.state.join(SERVED_FILE)).unwrap(), before);
    let said = service.logged("schedules: the scan of number 1 for 2026-12-24 03:00 was not");
    assert_eq!(said.len(), 1, "{:#?}", lines(&service.log));
    assert!(
        said[0].contains("was not started: that it starts could not be written down (")
            && said[0].ends_with(
                "It is tried again with every look at the clock; 1 time since the service \
                 started"
            ),
        "{said:?}"
    );
    // Every caller is told, with the status and with the schedules.
    let note = "1 time a scan that was due on a schedule did not start since the service \
                started: that it starts could not be written down. The service's log says why";
    let mut a_user = service.user();
    assert_eq!(a_user.status().unwrap().notes, [note]);
    assert_eq!(a_user.schedules().unwrap().notes, [note]);
    // It is still due, and counts as served up to the night before.
    assert_eq!(service.runs_of(1).served, "2026-12-23 03:00");

    // Tried with every look, and the log does not say it every time.
    service.minutes_pass_one_by_one_until("2026-12-24 03:05");
    assert!(service.history().scans.is_empty());
    assert_eq!(
        service
            .logged("schedules: the scan of number 1 for 2026-12-24 03:00 was not")
            .len(),
        1
    );
    assert!(
        a_user.status().unwrap().notes[0].starts_with("6 times a scan that was due"),
        "{:?}",
        a_user.status().unwrap().notes
    );

    // The notes can be written again: the scan is made up.
    fs::remove_dir(&in_the_way).unwrap();
    service.minutes_pass_until("2026-12-24 03:06");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-24 03:00, 1 place, with the service's \
          own rights"
        ]
    );
}

/// "Everything" is every drive that the system names for it, found
/// anew for each scan and each a place like any other: one that cannot
/// be opened is named, and the others are scanned. If the system does
/// not say which drives there are, nothing is scanned, and that is no
/// scan that found nothing.
#[test]
fn everything_is_the_drives_that_there_are_when_the_scan_starts() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let c = a_place_with_a_threat(&dir, "c", 1);
    let d = a_place_with_a_threat(&dir, "d", 2);
    let e = a_place_with_a_threat(&dir, "e", 3);
    service.system.has_the_drives(vec![
        service.system.place_at(&c),
        service.system.place_at(&d),
    ]);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), ToScan::Everything)
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();

    let told = service.history();
    let start = told.scans[0].start.as_ref().unwrap();
    assert_eq!(start.roots, [service.written(&c), service.written(&d)]);
    assert_eq!(told.scans[0].end.as_ref().unwrap().detected, 2);
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-24 03:00, everything: 2 drives, with \
          the service's own rights"
        ]
    );

    // The next night there is one drive more, and one of them is
    // locked.
    service.system.has_the_drives(vec![
        service.system.place_at(&c),
        service.system.place_at(&d),
        service.system.place_at(&e),
    ]);
    service.system.is_not_opened_to_be_listed("d");
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    let told = service.history();
    let end = told.scans[1].end.as_ref().unwrap();
    assert_eq!((end.detected, end.places_not_scanned), (2, 1), "{end:#?}");
    assert_eq!(
        not_scanned_lines(&service, 2),
        [format!(
            "{}: the stand-in does not open it to be listed",
            service.written(&d)
        )]
    );
    assert_eq!(
        service.logged("scan 2: started"),
        [
            "scan 2: started by schedule 1 for 2026-12-25 03:00, everything: 3 drives, with \
          the service's own rights"
        ]
    );

    // And in the third there is none.
    service.system.has_the_drives(Vec::new());
    service.minutes_pass_until("2026-12-26 03:00");
    service.is_idle();
    let told = service.history();
    assert_eq!(told.scans[2].ending, Ending::Failed, "{told:#?}");
    let why = told.scans[2].end.as_ref().unwrap().why.clone().unwrap();
    assert!(
        why.starts_with("this computer has no drive that \"everything\" means"),
        "{why}"
    );
    let runs = service.runs_of(1);
    let last = runs.last.unwrap();
    assert_eq!(last.how, Some(RunEnd::Failed));
    assert!(last.nothing_scanned);
    assert_eq!(runs.all_scanned, Some(in_utc("2026-12-24 03:00")));
}

/// A scan on a schedule that runs when the service is stopped is told
/// to stop like every scan, and the service's notes say that it was
/// stopped with the service: that is another end than one that an
/// administrator made. A service that is stopping starts no scan.
#[test]
fn a_scan_that_runs_when_the_service_is_stopped_is_stopped_with_it() {
    let (scanner, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    let other = a_folder(&dir, "other");
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&other]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();

    service.server.stop();
    held.goes_on();
    service.is_idle();
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        notes["of"][0]["last"]["ended"]["how"],
        json!("with_the_service")
    );
    assert_eq!(service.logged("scan 1: stopped").len(), 1);
    // The second schedule was due at the same moment, and was not
    // started: its turn did not come before the service stopped.
    assert_eq!(notes["of"][1]["last"], json!(null));
    assert_eq!(notes["of"][1]["moment"], json!("2026-12-23 03:00"));
    assert!(service.logged("scan 2").is_empty());
    // And no look starts anything now, or does anything else: a
    // service that is stopping does not look at its clock.
    service.server.look_at_the_clock();
    service.is_idle();
    assert!(service.logged("scan 2").is_empty());
    service.clock.shows_nothing();
    service.server.look_at_the_clock();
    assert!(
        service
            .logged("schedules: the clock of this computer shows no time")
            .is_empty()
    );
}

/// What a scan on a schedule passed over inside the places that it
/// scanned is kept with the scan in the history, a kind each with its
/// number and a path: a caller's scan says these in its report, and a
/// scan on a schedule has nobody to send one to. Such a scan does not
/// read as one that found nothing. And whoever holds a file is given
/// longer to let go of it than in a scan that a caller waits for.
#[test]
fn what_a_scan_on_a_schedule_passed_over_in_a_place_is_kept_in_the_history() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 3, 0);
    fs::write(games.join("kept back.bin"), threat(1)).unwrap();
    service.system.is_held_as_a_file("kept back.bin");
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();

    let told = service.history();
    let end = told.scans[0].end.as_ref().unwrap();
    assert_eq!((end.files, end.detected, end.places_not_scanned), (3, 0, 0));
    assert_eq!(end.passed_over.len(), 1, "{end:#?}");
    let kind = &end.passed_over[0];
    assert_eq!(
        (kind.why.as_str(), kind.folders, kind.count),
        ("held_back", false, 1)
    );
    assert_eq!(kind.paths.len(), 1);
    assert!(kind.paths[0].ends_with("kept back.bin"), "{:?}", kind.paths);
    assert!(end.passed_something_over());
    let ended = service.logged("scan 1: finished");
    assert!(
        ended[0].ends_with(", passed over: 1 file that another program held back"),
        "{ended:?}"
    );
    // The file was tried once more no sooner than the time that a scan
    // on a schedule gives, which is the whole of what this scan lasted
    // for.
    assert!(
        Duration::from_millis(end.milliseconds) >= SECOND_TRY,
        "{} ms",
        end.milliseconds
    );
    // Every place was opened and scanned: that is what the date is of.
    assert_eq!(
        service.runs_of(1).all_scanned,
        Some(in_utc("2026-12-24 03:00"))
    );
}

/// A schedule about which the service remembers nothing counts as
/// served up to now: nothing is made up, and nothing runs twice. Its
/// next scan is at its next time.
#[test]
fn a_schedule_about_which_nothing_is_remembered_counts_as_served_up_to_now() {
    let mut service = Service::at("2026-12-24 12:00", scanner());
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 0);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    // The notes are lost while the service is stopped, and two nights
    // pass.
    service.server.stop();
    fs::remove_file(service.state.join(SERVED_FILE)).unwrap();
    service.clock.turn_to("2026-12-26 10:00");
    service.started_again();
    assert_eq!(service.user().schedules().unwrap().schedules[0].runs, None);
    service.has_waited();
    // No scan for the nights that passed: what was served then is not
    // known, and is not made up.
    assert!(service.history().scans.is_empty());
    assert_eq!(
        service.logged("schedules: nothing was remembered"),
        [
            "schedules: nothing was remembered about number 1; it counts as served up to \
          2026-12-26 03:00, and its next scan is at its next time"
        ]
    );
    assert_eq!(
        service.runs_of(1),
        Runs {
            served: "2026-12-26 03:00".to_owned(),
            running: false,
            last: None,
            all_scanned: None,
        }
    );
    service.minutes_pass_until("2026-12-27 02:59");
    service.is_idle();
    assert!(service.history().scans.is_empty());
    service.minutes_pass_until("2026-12-27 03:00");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);
}

/// A clock that is set forward makes one moment due, the last one
/// before the new time, after the wait that a jump begins. Set back
/// again, it leaves a served moment that lies further ahead than any
/// schedule can be served: the schedule then counts as served up to
/// the last moment before now, the log says so, and it runs at its
/// next time. That is not done while the wait runs.
#[test]
fn a_clock_that_was_wrong_makes_one_scan_and_takes_none_away() {
    let service = Service::at("2026-12-24 12:00", scanner());
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 0);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();

    // Somebody sets the clock forward by a year.
    service.clock.is_set_to("2027-12-24 12:05");
    service.looks();
    assert_eq!(
        service.logged("schedules: the clock was set forward").len(),
        1,
        "{:#?}",
        lines(&service.log)
    );
    assert!(service.history().scans.is_empty());
    service.minutes_pass_until("2027-12-24 12:08");
    service.is_idle();
    // One scan, for the last moment before the new time, and not one
    // for each night of the year.
    assert_eq!(service.history().scans.len(), 1);
    assert_eq!(service.runs_of(1).served, "2027-12-24 03:00");
    service.minutes_pass_until("2027-12-24 12:20");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);

    // And back again. While the wait runs, the moment that lies a year
    // ahead is left as it is.
    service.clock.is_set_to("2026-12-24 12:21");
    service.looks();
    assert_eq!(service.logged("schedules: the clock was set back").len(), 1);
    service.minutes_pass_until("2026-12-24 12:23");
    service.is_idle();
    assert_eq!(service.runs_of(1).served, "2027-12-24 03:00");
    // After it, the schedule counts as served up to the last moment
    // before now.
    service.minutes_pass_until("2026-12-24 12:24");
    service.is_idle();
    assert_eq!(
        service.logged("schedules: number 1 counted as served up to"),
        [
            "schedules: number 1 counted as served up to 2027-12-24 03:00, which lies further \
          ahead of the clock than a schedule can be served: a clock that was wrong left \
          that. It counts as served up to 2026-12-24 03:00 now, and its next scan is at its \
          next time"
        ]
    );
    assert_eq!(service.runs_of(1).served, "2026-12-24 03:00");
    assert_eq!(service.history().scans.len(), 1);
    // Its next scan is the next night's.
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 2);
}

/// A schedule goes by the local time of the computer. Where the clock
/// tells none, or one that no zone of the world has, the schedules go
/// by the time in UTC: whoever sets a schedule is told so in the
/// answer, and the log says it when it comes about and when it is
/// over, and not with every look.
#[test]
fn a_clock_whose_local_time_is_not_gone_by_is_said_when_that_changes() {
    use warden_service::clock::NotLocal;

    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let mut admin = service.administrator();
    service
        .clock
        .says_of_its_local_time(Some(NotLocal::NotBelieved));
    let set = admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    let said = "this computer tells a local time that no zone of the world has, more than 14 \
                hours ahead of UTC or more than 12 behind it, so the schedules go by the time \
                in UTC";
    assert_eq!(
        set.notes,
        [format!("T{}", &said[1..])],
        "whoever sets a schedule is told"
    );
    let in_the_log = format!("schedules: {said}");
    assert_eq!(service.logged(&in_the_log).len(), 1);

    // The looks say it once more, as what they found, and then not
    // again for as long as it stays so: eight looks, and one line.
    service.has_waited();
    service.minutes_pass_until("2026-12-24 02:57");
    assert_eq!(service.logged(&in_the_log).len(), 2);
    assert!(
        service
            .logged("schedules: this computer tells a local time again")
            .is_empty()
    );
    // It is over, and that is said once as well.
    service.clock.says_of_its_local_time(None);
    service.minutes_pass_until("2026-12-24 02:59");
    assert_eq!(
        service.logged("schedules: this computer tells a local time again"),
        ["schedules: this computer tells a local time again, and the schedules go by it"]
    );
    assert_eq!(service.logged(&in_the_log).len(), 2);
    // And a computer that tells none at all.
    service
        .clock
        .says_of_its_local_time(Some(NotLocal::NotTold));
    let set = admin
        .schedule(Days::Daily, at("04:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(
        set.notes,
        ["This computer does not tell its local time, so the schedules go by the time in UTC"]
    );
    // A schedule that is set while all is well is told nothing.
    service.clock.says_of_its_local_time(None);
    let set = admin
        .schedule(Days::Daily, at("05:00"), folders(&[&games]))
        .unwrap();
    assert!(set.notes.is_empty(), "{:?}", set.notes);
}

/// Once an hour the service looks at the folders that scans leave out,
/// without a scan: an entry whose folder is gone leaves the list within
/// the hour, also on a computer on which no scan runs for days. It is
/// the look that a service takes when it starts, and it is not taken
/// with every look at the clock.
#[test]
fn the_folders_of_the_list_are_looked_at_once_an_hour_without_a_scan() {
    let service = Service::at("2026-12-24 12:00", scanner());
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let mut admin = service.administrator();
    admin.exclude(text(&games)).unwrap();
    // Not with the first look: the program that runs the service has
    // looked at the list when it started.
    let opened = service.system.opened();
    service.server.look_at_the_clock();
    assert_eq!(service.system.opened(), opened);
    fs::remove_dir_all(&games).unwrap();

    // And not with the looks of the next fifty-nine minutes.
    service.minutes_pass_until("2026-12-24 12:59");
    assert_eq!(service.system.opened(), opened);
    assert_eq!(admin.status().unwrap().exclusions, Some(1));
    // With the look an hour after the first.
    service.minutes_pass_until("2026-12-24 13:00");
    assert_eq!(admin.status().unwrap().exclusions, Some(0));
    let log = lines(&service.log);
    assert!(
        log.iter().any(|line| line
            .starts_with("exclusions: number 1 taken out of the list by the service: ")
            && line.contains(
                "games: when the service looked at its list, as it does once an hour without \
                 a scan, no folder was at its place"
            )),
        "{log:#?}"
    );
    // And again an hour after that one: an empty list is not looked
    // at, so a second folder shows it.
    let other = a_folder(&dir, "other");
    admin.exclude(text(&other)).unwrap();
    fs::remove_dir_all(&other).unwrap();
    service.minutes_pass_until("2026-12-24 13:59");
    assert_eq!(admin.status().unwrap().exclusions, Some(1));
    service.minutes_pass_until("2026-12-24 14:00");
    assert_eq!(admin.status().unwrap().exclusions, Some(0));
}

/// A rest is for the program that ran into it. Notes that another
/// version of the service wrote are written anew when the service
/// starts, with no schedule resting: before a caller sets a schedule,
/// which writes the whole file as this version's and would have the
/// old rest pass for one of its own.
#[test]
fn a_rest_that_another_version_left_is_lifted_when_the_service_starts() {
    let mut service = Service::at("2026-12-24 12:00", scanner());
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    // The notes as an older version left them: the schedule rests.
    service.server.stop();
    let mut notes = on_disk(&service.state, SERVED_FILE);
    notes["by"] = json!("0.0.1");
    notes["of"][0]["rests_until"] = json!("2026-12-31T03:00:00Z");
    notes["of"][0]["without_end"] = json!(2);
    fs::write(
        service.state.join(SERVED_FILE),
        serde_json::to_string_pretty(&notes).unwrap(),
    )
    .unwrap();

    service.started_again();
    assert_eq!(
        service.logged("schedules: the service's notes on its schedules were written by"),
        [format!(
            "schedules: the service's notes on its schedules were written by version 0.0.1, \
             and this is version {}: a schedule that rested under the other one does not rest \
             any more",
            warden_service::SERVICE_VERSION
        )]
    );
    let lifted = on_disk(&service.state, SERVED_FILE);
    assert_eq!(lifted["by"], json!(warden_service::SERVICE_VERSION));
    assert_eq!(lifted["of"][0]["rests_until"], json!(null));
    // Nothing else of it was changed.
    assert_eq!(lifted["of"][0]["without_end"], json!(2));
    assert_eq!(lifted["of"][0]["moment"], notes["of"][0]["moment"]);

    // Another schedule is set, and the service starts once more: the
    // rest is still gone, and the log has nothing to say about it.
    service
        .administrator()
        .schedule(Days::Daily, at("04:00"), folders(&[&games]))
        .unwrap();
    service.started_again();
    let again = on_disk(&service.state, SERVED_FILE);
    assert_eq!(again["of"][0]["rests_until"], json!(null));
    assert_eq!(again["of"][1]["rests_until"], json!(null));
    assert!(
        service
            .logged("schedules: the service's notes on its schedules were written by")
            .is_empty()
    );
}

/// A scan on a schedule reads with the service's own rights and goes
/// by no name, so it comes to a file's package by where the open file
/// is: the service's program hands that way to its scanner's check of
/// who signed a file, and the service counts on it. A file of a signed
/// package whose finding gives way is cleared, a file with the same
/// bytes outside the package is reported, and so is one that was put
/// into the package's folder.
///
/// What Windows would say of the package's signature is a stand-in's
/// to say. Where the search for a package ends before it comes to one,
/// the finding stays, the log says why for each of the first few, and
/// the line about the scan's end says for how many files it was so.
#[test]
fn a_scan_on_a_schedule_clears_a_file_of_a_signed_package_by_where_it_is() {
    use warden_engine::ScanOptions;
    use warden_service::packages::ByWhereItIs;
    use warden_trust::TrustList;
    use warden_trust::stand_in::{Answers, package_in, signer, valid, verifier};

    let (_keep, dir) = folder();
    let app = dir.join("Contoso.App_1.0.0.0_x64__0123456789abc");
    package_in(&app, &[("bin\\app.bin", PUBLISHED)]).unwrap();
    fs::write(
        app.join("bin").join("added.bin"),
        [PUBLISHED, b" and more"].concat(),
    )
    .unwrap();
    fs::write(dir.join("loose.bin"), PUBLISHED).unwrap();

    // The service as its program puts it together: one way, handed to
    // the check of the scanner and to the service.
    let (keep, state) = folder();
    let system = Asked::new();
    let clock = Turned::at("2026-12-24 02:50");
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = {
        let log = Arc::clone(&log);
        move |line: &str| log.lock().unwrap().push(line.to_owned())
    };
    let way = Arc::new(ByWhereItIs::new(system.clone()).telling(Arc::new(sink.clone())));
    let (check, _answers) = verifier(
        TrustList::builtin().unwrap(),
        Answers {
            package: valid(signer(
                "Microsoft Corporation",
                "Microsoft Corporation",
                true,
            )),
            ..Answers::default()
        },
    );
    let scanner = Scanner::builder()
        .detector(GivesWay)
        .trust(check.with_packages_by_place(way.clone()))
        .options(ScanOptions {
            threads: 1,
            ..ScanOptions::default()
        })
        .build();
    let server = Arc::new(
        Server::new(scanner, config(), Box::new(sink))
            .asking(system.clone())
            .by_the_clock(clock.clone())
            .counting_on(way)
            .keeping_state_in(&state),
    );
    let service = Service {
        _keep: keep,
        state,
        system,
        clock,
        server,
        log,
    };

    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&dir]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();

    // The file of the package is not among what was reported.
    let told = service.history();
    let end = told.scans[0].end.as_ref().unwrap();
    let mut found: Vec<&str> = end
        .found
        .iter()
        .map(|found| found.path.rsplit(['/', '\\']).next().unwrap())
        .collect();
    found.sort_unstable();
    assert_eq!(found, ["added.bin", "loose.bin"], "{end:#?}");
    assert_eq!(end.detected, 2);
    // No search ended before it came to an answer, and nothing is said
    // of any.
    assert!(
        service
            .logged("the search for a file's package ended")
            .is_empty()
            && !lines(&service.log)
                .iter()
                .any(|line| line.contains("the search for the file's package ended")),
        "{:#?}",
        lines(&service.log)
    );

    // The next night the system refuses the list of a package's files
    // wherever it is asked for one: every search ends, each finding
    // stays, and the log says so, with their number at the scan's end.
    service
        .system
        .is_refused_as_a_file_with("AppxBlockMap.xml", "the stand-in refuses");
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    let told = service.history();
    assert_eq!(told.scans[1].end.as_ref().unwrap().detected, 3);
    let ended = service.logged("the search for a file's package ended before it came to one: ");
    assert_eq!(ended.len(), 3, "{:#?}", lines(&service.log));
    assert!(
        ended
            .iter()
            .all(|line| line.contains("the stand-in refuses") && line.contains("; the file is at ")),
        "{ended:#?}"
    );
    assert_eq!(
        service.logged("scan 2: for "),
        [
            "scan 2: for 3 files the search for the file's package ended before it came to one, \
          and a finding in such a file was not held against a package"
        ]
    );
    // The count was this scan's: the night after says nothing of it.
    service.system.is_opened_as_a_file_again("AppxBlockMap.xml");
    service.minutes_pass_until("2026-12-26 03:00");
    service.is_idle();
    assert_eq!(service.history().scans[2].end.as_ref().unwrap().detected, 2);
    assert!(service.logged("scan 3: for ").is_empty());
}

/// A clock that shows no time that a schedule could go by starts no
/// scan. The log says so once, and says when it is over; a moment that
/// passed in between is made up then.
#[test]
fn a_clock_that_shows_no_time_starts_nothing_and_the_log_says_so_once() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 0);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 02:58");

    service.clock.shows_nothing();
    for _ in 0..3 {
        service.looks();
    }
    assert_eq!(
        service.logged("schedules: the clock of this computer shows no time"),
        [
            "schedules: the clock of this computer shows no time that a schedule could go by; no \
          scan on a schedule starts until it does"
        ]
    );
    assert!(service.history().scans.is_empty());

    // It shows a time again, a minute after the schedule's.
    service.clock.turn_to("2026-12-24 03:01");
    service.looks();
    assert_eq!(
        service.logged("schedules: the clock of this computer shows a time again"),
        ["schedules: the clock of this computer shows a time again"]
    );
    assert_eq!(service.history().scans.len(), 1);
    service.minutes_pass_until("2026-12-24 03:05");
    service.is_idle();
    assert_eq!(
        service
            .logged("schedules: the clock of this computer shows a time again")
            .len(),
        1
    );
}

/// A service on which no scan is set for a time of day has nothing to
/// say about its clock, and its looks start nothing.
#[test]
fn a_service_without_a_schedule_says_nothing_about_its_clock() {
    let service = Service::new();
    service.has_waited();
    service.clock.shows_nothing();
    service.looks();
    service.clock.turn_to("2026-12-24 03:00");
    service.looks();
    service.clock.is_set_to("2027-01-01 00:00");
    service.looks();
    assert!(
        service.logged("schedules: ").is_empty(),
        "{:#?}",
        lines(&service.log)
    );
    assert!(service.history().scans.is_empty());
    assert!(service.user().status().unwrap().scheduled.is_empty());
}

/// A wait that begins while a scan on a schedule runs holds for the
/// schedule whose turn is next: the thread that runs what is due
/// starts nothing while the wait runs, and the look after the wait
/// does.
#[test]
fn a_wait_that_begins_while_a_scan_runs_holds_for_the_next_in_turn() {
    let (scanner, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let first = a_folder(&dir, "first");
    let second = a_folder(&dir, "second");
    tree(&first, 2, 0);
    tree(&second, 2, 0);
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&first]))
        .unwrap();
    admin
        .schedule(Days::Daily, at("03:05"), folders(&[&second]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();

    // While the first scan runs, somebody sets the clock forward by
    // ten minutes: the second schedule is due, and a wait begins.
    service.clock.is_set_to("2026-12-24 03:10");
    service.server.look_at_the_clock();
    assert_eq!(
        service.logged("schedules: the clock was set forward").len(),
        1
    );
    // The first scan ends within the wait, and the second is not
    // started by the thread that ran the first.
    held.goes_on();
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);
    service.minutes_pass_until("2026-12-24 03:12");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 1);
    // The look after the wait starts it.
    service.minutes_pass_until("2026-12-24 03:13");
    service.is_idle();
    let told = service.history();
    assert_eq!(told.scans.len(), 2, "{told:#?}");
    assert_eq!(told.scans[1].start.as_ref().unwrap().schedule, Some(2));
}

/// A scan on a schedule goes by the settings as they are when it
/// starts, as a caller's scan does: with archives switched off it does
/// not look inside one, and its line in the history says so.
#[test]
fn a_scan_on_a_schedule_goes_by_the_settings_of_the_moment() {
    use warden_ipc::Setting;

    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    fs::write(
        games.join("packed.zip"),
        zip_of(&[("inside.bin", &threat(1))]),
    )
    .unwrap();
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    admin.set(Setting::Archives(false)).unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();
    let told = service.history();
    assert!(!told.scans[0].start.as_ref().unwrap().archives);
    assert_eq!(told.scans[0].end.as_ref().unwrap().detected, 0);
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-24 03:00, 1 place, with the service's \
          own rights, archives not unpacked"
        ]
    );

    // Switched on again, the next night finds what is in the archive.
    admin.set(Setting::Archives(true)).unwrap();
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    let told = service.history();
    assert!(told.scans[1].start.as_ref().unwrap().archives);
    assert_eq!(told.scans[1].end.as_ref().unwrap().detected, 1);
}

/// A scan on a schedule leaves out the folders of the list, as every
/// scan through the service does, and looks at the list as every scan
/// does: an entry whose folder is gone is taken out. Nobody is there
/// to be told, so the history keeps the numbers with the scan.
#[test]
fn a_scan_on_a_schedule_leaves_out_the_folders_of_the_list() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 3, 2);
    let gone = a_folder(&dir, "gone");
    let mut admin = service.administrator();
    admin.exclude(text(&games.join("found"))).unwrap();
    admin.exclude(text(&gone)).unwrap();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    fs::remove_dir_all(&gone).unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();

    let told = service.history();
    let end = told.scans[0].end.as_ref().unwrap();
    // The three clean files, and nothing of the folder that is left
    // out.
    assert_eq!((end.files, end.detected), (3, 0), "{end:#?}");
    assert_eq!((end.folders_left_out, end.files_left_out), (1, 0));
    // One entry did not count, and it was taken out of the list.
    assert_eq!((end.list_resting, end.list_taken_out), (1, 1));
    assert_eq!(admin.status().unwrap().exclusions, Some(1));
    let started = service.logged("scan 1: started");
    assert!(
        started[0].ends_with(
            ", with the service's own rights, leaving out 1 folder, 1 folder of the list not: \
             it is not there, or is not the folder that was named"
        ),
        "{started:?}"
    );
    assert!(
        lines(&service.log).iter().any(|line| line
            .starts_with("exclusions: number 2 taken out of the list by the service: ")
            && line.contains("gone: when scan 1 started, no folder was at its place")),
        "{:#?}",
        lines(&service.log)
    );
    // The next night there is nothing more to say about the list.
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    let told = service.history();
    let end = told.scans[1].end.as_ref().unwrap();
    assert_eq!((end.list_resting, end.list_taken_out), (0, 0));
    assert_eq!(end.folders_left_out, 1);
}

/// A scan on a schedule under which the service ended has no end in
/// the service's notes. Every caller is told of it as what it is: a
/// scan that has no end, and not one that runs.
#[test]
fn a_scan_under_which_the_service_ended_is_told_as_one_without_an_end() {
    let mut service = Service::at("2026-12-24 12:00", scanner());
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    // The notes as a service leaves them that is ended in the middle
    // of a scan: the scan was started, and nothing more is known.
    service.server.stop();
    let mut notes = on_disk(&service.state, SERVED_FILE);
    notes["of"][0]["scans"] = json!(1);
    notes["of"][0]["without_end"] = json!(1);
    notes["of"][0]["last"] = json!({"started": "2026-12-24T03:00:00Z", "ended": null});
    fs::write(
        service.state.join(SERVED_FILE),
        serde_json::to_string_pretty(&notes).unwrap(),
    )
    .unwrap();
    service.started_again();
    assert_eq!(
        service.runs_of(1),
        Runs {
            served: "2026-12-24 03:00".to_owned(),
            running: false,
            last: Some(LastRun {
                started: in_utc("2026-12-24 03:00"),
                ended: None,
                how: None,
                not_scanned: 0,
                nothing_scanned: false,
            }),
            all_scanned: None,
        }
    );
}

/// The folders of the list are looked at once more when a scan on a
/// schedule has ended, as after every scan: an entry whose folder was
/// taken away while the scan ran leaves the list then, the history
/// counts it with the scan, and the log says that what stood at its
/// place in between was not scanned.
#[test]
fn the_list_is_looked_at_again_when_a_scan_on_a_schedule_has_ended() {
    let (scanner, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 3, 2);
    let mut admin = service.administrator();
    admin.exclude(text(&games.join("found"))).unwrap();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    // While the scan runs, the folder that it leaves out is replaced
    // by another under its name.
    fs::remove_dir_all(games.join("found")).unwrap();
    fs::create_dir(games.join("found")).unwrap();
    held.goes_on();
    service.is_idle();

    let told = service.history();
    let end = told.scans[0].end.as_ref().unwrap();
    assert_eq!((end.list_resting, end.list_taken_out), (0, 1), "{end:#?}");
    assert_eq!(admin.status().unwrap().exclusions, Some(0));
    let log = lines(&service.log);
    assert!(
        log.iter().any(|line| line
            .starts_with("exclusions: number 1 taken out of the list by the service: ")
            && line.contains("found: when scan 1 ended, ")),
        "{log:#?}"
    );
    assert!(
        log.contains(
            &"scan 1: number 1 of the list was left out when the scan started, and when it \
              ended it was no longer the folder that was named, at the place where it was: \
              what stood at that place in between was not scanned"
                .to_owned()
        ),
        "{log:#?}"
    );
}

/// A place that a program really holds without sharing it, on a
/// Windows: the scan tries it twice, names it as held, and scans the
/// other place. It is what a stand-in says in the other tests, here by
/// what Windows itself answers.
#[cfg(windows)]
#[test]
fn on_windows_a_place_that_a_program_holds_without_sharing_it_is_tried_twice_and_named() {
    use std::os::windows::fs::OpenOptionsExt;

    /// Windows opens a folder only for a caller that says it knows
    /// that it is one.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    /// What Windows says of something that another program has open
    /// and does not share.
    const IN_USE: i32 = 32;

    let service = Service::new();
    let (_keep, dir) = folder();
    let fine = a_place_with_a_threat(&dir, "fine", 1);
    let held = a_place_with_a_threat(&dir, "held", 2);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&fine, &held]))
        .unwrap();
    let held_written = service.written(&held);
    service.has_waited();

    // Held as a program holds a folder that it shares with nobody. A
    // new folder can be looked at by an antivirus for a moment, which
    // keeps it from being held so: tried until it is not.
    let mut tries = 0;
    let holding = loop {
        let opened = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&held);
        match opened {
            Ok(opened) => break opened,
            Err(error) if error.raw_os_error() == Some(IN_USE) && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => panic!("{}: {error}", held.display()),
        }
    };
    let set = Instant::now();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();
    drop(holding);

    let told = service.history();
    let end = told.scans[0].end.as_ref().unwrap();
    assert_eq!((end.files, end.detected, end.places_not_scanned), (1, 1, 1));
    assert_eq!(
        not_scanned_lines(&service, 1),
        [format!(
            "{held_written}: another program held it, at the first try and at the one after \
             the other places were opened; the scan does not wait for that"
        )]
    );
    let tries: Vec<Instant> = service
        .system
        .tried_to_list("held")
        .into_iter()
        .filter(|tried| *tried > set)
        .collect();
    assert_eq!(tries.len(), 2);
    assert!(tries[1].duration_since(tries[0]) >= SECOND_TRY);
    println!(
        "a folder that a program holds without sharing it: tried twice, {:?} apart, and named",
        tries[1].duration_since(tries[0])
    );

    // Let go of, it is scanned the next night.
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    let told = service.history();
    let end = told.scans[1].end.as_ref().unwrap();
    assert_eq!((end.detected, end.places_not_scanned), (2, 0));
}
