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
use warden_service::state::KeptVetting;
use warden_service::{Config, Server};

use common::{
    Asked, GivesWay, PUBLISHED, Turned, administrator, caller_from, folder, scanner,
    scanner_that_steps_in_before_every_file, scanner_that_steps_in_before_its_first_file,
    server_by_the_clock, server_by_the_clock_keeping_closed, text, threat, tree, user, zip_of,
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

/// Every file in `folder` and below it, with what it holds.
fn files_of(folder: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_of(&path));
        } else {
            let bytes = fs::read(&path).unwrap();
            files.push((path, bytes));
        }
    }
    files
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
        self.started_again_with(scanner());
    }

    /// [`started_again`](Self::started_again), with a scanner that the
    /// test names.
    fn started_again_with(&mut self, scanner: Scanner) {
        self.server.stop();
        let (server, log) = server_by_the_clock(
            scanner,
            config(),
            &self.state,
            self.system.clone(),
            self.clock.clone(),
        );
        self.server = server;
        self.log = log;
    }

    /// The service ends under the scan that `held` holds, as a program
    /// does that is ended from outside or loses its power, and is
    /// started again with the scanner `next`.
    ///
    /// What such an end leaves is the folder of the state as it is at
    /// that moment, and nothing else. So that folder is kept as it is
    /// now, the service of the test is let go to its end, and the
    /// folder is put back before the new service reads it: every file
    /// in it is then what the service wrote before it ended, to the
    /// byte.
    fn ends_under_its_scan(&mut self, held: &HeldScan, next: Scanner) {
        let left = files_of(&self.state);
        self.server.stop();
        held.goes_on();
        self.is_idle();
        // Written over where they are: the service that was let go may
        // still have a file of its own open, and Windows gives a name
        // back only when the last of those is closed.
        for (path, _) in files_of(&self.state) {
            if !left.iter().any(|(there, _)| *there == path) {
                fs::remove_file(path).unwrap();
            }
        }
        for (path, bytes) in left {
            fs::write(path, bytes).unwrap();
        }
        let (server, log) = server_by_the_clock(
            next,
            config(),
            &self.state,
            self.system.clone(),
            self.clock.clone(),
        );
        self.server = server;
        self.log = log;
    }

    /// [`minutes_pass_until`](Self::minutes_pass_until) under a scan
    /// that the test lets go file by file: every twentieth minute the
    /// scan reads one file and comes to the next, as a scan does that
    /// is slow and moves.
    fn minutes_pass_under_a_slow_scan_until(&self, local: &str, held: &HeldScan) {
        let mut shown = self.clock.shown();
        assert!(shown.as_str() <= local, "{shown} is after {local}");
        let mut minutes = 0;
        while shown != local {
            shown = the_minute_after(&shown);
            self.clock.turn_to(&shown);
            minutes += 1;
            if minutes % 20 == 0 {
                held.one_file_on();
            }
            self.server.look_at_the_clock();
        }
    }

    /// Waits until the scan with the number `number` stands still: its
    /// reader has come to where the test holds it, and its other
    /// threads have done what they had to do. The looks of a test come
    /// as fast as the test makes them, and the first of them would
    /// otherwise see a scan that is still listing its last names.
    fn stands_still(&self, number: u64) {
        let until = Instant::now() + PATIENCE;
        let mut seen = self.server.jobs().steps_of(number);
        let mut quiet = 0;
        while quiet < 4 {
            assert!(Instant::now() < until, "scan {number} goes on moving");
            std::thread::sleep(Duration::from_millis(10));
            let now = self.server.jobs().steps_of(number);
            assert!(now.is_some(), "scan {number} does not run");
            quiet = if now == seen { quiet + 1 } else { 0 };
            seen = now;
        }
    }

    /// A look a minute until the scan with the number `number` is
    /// given up as one that does not move, and what the clock shows
    /// then.
    ///
    /// The watch gives a scan up at the thirtieth look in a row that
    /// finds it where the look before left it. `first` is when that is
    /// for a scan that stood still when the test began to look
    /// ([`stands_still`](Self::stands_still)). That is found out by
    /// waiting, which a computer that has other things to do can make
    /// too short: so the scan may be given up at one of the two looks
    /// after `first`, and never before it.
    fn looks_until_it_gives_up(&self, number: u64, first: &str) -> String {
        let given_up = format!("scan {number}: given up");
        let mut shown = self.clock.shown();
        assert!(shown.as_str() < first, "{shown} is not before {first}");
        loop {
            assert!(
                self.logged(&given_up).is_empty(),
                "given up at {shown}, before {first}: {:#?}",
                lines(&self.log)
            );
            shown = the_minute_after(&shown);
            self.clock.turn_to(&shown);
            self.server.look_at_the_clock();
            if shown.as_str() >= first && !self.logged(&given_up).is_empty() {
                return shown;
            }
            assert!(
                shown.as_str() < the_minute_after(&the_minute_after(first)).as_str(),
                "not given up two looks after {first}: {:#?}",
                lines(&self.log)
            );
        }
    }

    /// The first look of a service that has just started, and a look a
    /// minute until the clock shows `local`. The wait that the first
    /// look begins is over with the look three minutes after it. What
    /// a look started is not waited for.
    fn looks_from_its_start_until(&self, local: &str) {
        self.server.look_at_the_clock();
        self.minutes_pass_until(local);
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
            rests_until: None,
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
        rests_until: None,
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
                },
                "cut_off": null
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
            rests_until: None,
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
            rests_until: None,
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

/// Something that waits where it is done until the test lets it go
/// on, and the test's end of it. Whatever comes there after the test
/// has dropped its end goes on at once.
fn a_wait() -> (impl Fn() + Send + Sync + 'static, HeldScan) {
    let (has_come, came) = mpsc::channel();
    let (go_on, may_go_on) = mpsc::channel();
    let has_come = Mutex::new(has_come);
    let may_go_on = Mutex::new(may_go_on);
    let waits = move || {
        // Nobody may be listening any more.
        let _ = has_come.lock().unwrap().send(());
        match may_go_on.lock().unwrap().recv_timeout(PATIENCE) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("the test never let it go on"),
        }
    };
    (waits, HeldScan { came, go_on })
}

/// A scanner whose first scan waits before its first file until the
/// test lets it go on.
fn a_scanner_that_waits() -> (Scanner, HeldScan) {
    let (waits, held) = a_wait();
    (scanner_that_steps_in_before_its_first_file(waits), held)
}

/// A scanner every scan of which waits before every file until the
/// test lets it go on: a scan that the test lets go file by file, and
/// that does not move in between.
fn a_scanner_that_waits_at_every_file() -> (Scanner, HeldScan) {
    let (waits, held) = a_wait();
    (
        scanner_that_steps_in_before_every_file(move |_| waits()),
        held,
    )
}

/// A scanner that waits at every file below a folder called `folder`
/// until the test lets it go on, and at no other file.
fn a_scanner_that_waits_at_the_files_of(folder: &'static str) -> (Scanner, HeldScan) {
    let (waits, held) = a_wait();
    (
        scanner_that_steps_in_before_every_file(move |path| {
            if path.components().any(|part| part.as_os_str() == folder) {
                waits();
            }
        }),
        held,
    )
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

    /// Lets the scan read the file that it waits at, and waits until
    /// it has come to the next.
    fn one_file_on(&self) {
        self.goes_on();
        self.has_come();
    }

    /// Lets everything go on that waits here or comes here from now.
    fn goes_on_for_good(self) {
        drop(self);
    }
}

/// A schedule whose moment comes while its own scan for the moment
/// before still runs gets no second scan: that moment counts as served
/// by the scan that runs, and the log says so. While it runs, every
/// caller is told that it does and since when, and it is an
/// administrator's to see among the scans and nobody else's.
#[test]
fn a_moment_that_comes_while_its_schedules_scan_runs_is_served_by_that_scan() {
    // A scan that takes more than a day and moves all the while: the
    // test lets it read a file every twenty minutes.
    let (scanner, held) = a_scanner_that_waits_at_every_file();
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 100, 1);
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
            rests_until: None,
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

    // A day passes, and it still runs: slowly, and it moves, so the
    // watch over it has nothing to give up.
    service.minutes_pass_under_a_slow_scan_until("2026-12-25 02:59", &held);
    assert!(service.logged("schedules: the moment ").is_empty());
    assert!(service.logged("scan 1: given up").is_empty());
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
    held.goes_on_for_good();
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
            rests_until: None,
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
            rests_until: None,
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

/// A scan that left no folder of the list out does not look at the
/// list again when it has ended: nothing was left out with a place, so
/// there is nothing that could have stood at one in between.
#[test]
fn a_scan_that_left_nothing_out_does_not_look_at_the_list_after_it() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 0);
    let apart = a_folder(&dir, "apart");
    let mut admin = service.administrator();
    admin.exclude(text(&apart)).unwrap();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    // The service cannot open the folder of the list at its place, so
    // its entry rests, and the scan leaves nothing out.
    service.system.cannot_be_opened("apart");
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();
    let told = service.history();
    let end = told.scans[0].end.as_ref().unwrap();
    assert_eq!((end.list_resting, end.list_taken_out), (1, 0), "{end:#?}");
    assert_eq!((end.files, end.folders_left_out), (2, 0), "{end:#?}");
    // It was asked about once, when the scan started.
    assert_eq!(service.system.refused_to_open(), 1);
}

/// Nothing starts a scan on a schedule but a look at the clock, and a
/// look that waits somewhere writes no line and tells nobody. So a
/// service that has looked before and has not looked for more than five
/// minutes says so to every caller, for as long as a schedule is set:
/// whatever its looks wait for, schedules do not stop in silence.
#[test]
fn a_service_that_has_stopped_looking_at_its_clock_says_so_to_every_caller() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    // Without a schedule there is nothing to say, however long ago
    // the last look was.
    service.has_waited();
    service.clock.turn_to("2026-12-24 03:30");
    assert_eq!(service.user().status().unwrap().notes, [""; 0]);
    service.looks();
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("05:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(service.user().status().unwrap().notes, [""; 0]);

    // Five minutes without a look are not yet said: a look may take a
    // while. Six are.
    service.clock.turn_to("2026-12-24 03:35");
    assert_eq!(service.user().status().unwrap().notes, [""; 0]);
    service.clock.turn_to("2026-12-24 03:36");
    let stopped = "no scan on a schedule starts at present: the service last looked at its \
                   clock 6 minutes ago, and it is to look once a minute. If the computer has \
                   just woken from sleep, the next look comes within a minute; if this is \
                   still said after that, the service's looks have stopped";
    assert_eq!(service.user().status().unwrap().notes, [stopped]);
    assert_eq!(service.user().schedules().unwrap().notes, [stopped]);
    assert_eq!(admin.schedules().unwrap().notes, [stopped]);
    // Nothing was written about it: the look that would write is the
    // one that does not come.
    assert!(
        service
            .logged("schedules: the service last looked")
            .is_empty()
    );
    service.clock.turn_to("2026-12-24 04:36");
    assert_eq!(
        service.user().status().unwrap().notes,
        [
            "no scan on a schedule starts at present: the service last looked at its clock 66 \
             minutes ago, and it is to look once a minute. If the computer has just woken \
             from sleep, the next look comes within a minute; if this is still said after \
             that, the service's looks have stopped"
        ]
    );

    // A look, and there is nothing to say any more.
    service.looks();
    assert_eq!(service.user().status().unwrap().notes, [""; 0]);
    assert_eq!(admin.schedules().unwrap().notes, [""; 0]);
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

    // What the check said, in one line of the log: nobody is handed
    // the report of such a scan, where each finding says it. The line
    // says whom the check asked whether a certificate was revoked,
    // which for the stand-in of this test is nobody.
    let said = service.logged("scan 1: the check of who signed a file");
    assert!(
        said.len() == 1
            && said[0].starts_with(
                "scan 1: the check of who signed a file was asked about 3 files and vouched \
                 for 1; it asked nobody about a certificate, and went by what Windows had \
                 stored. Why not, for those that are reported: 1 invalid (the first: "
            )
            && said[0].contains("); 1 no_signature (the first: "),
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
    let said = service.logged("scan 2: the check of who signed a file");
    assert!(
        said.len() == 1
            && said[0].starts_with(
                "scan 2: the check of who signed a file was asked about 3 files and vouched \
                 for 0; it asked nobody about a certificate, and went by what Windows had \
                 stored. Why not, for those that are reported: 3 not_checked (the first: the \
                 search for the file's package ended before it came to one: "
            ),
        "{:#?}",
        lines(&service.log)
    );
    // The count was this scan's: the night after says nothing of it.
    service.system.is_opened_as_a_file_again("AppxBlockMap.xml");
    service.minutes_pass_until("2026-12-26 03:00");
    service.is_idle();
    assert_eq!(service.history().scans[2].end.as_ref().unwrap().detected, 2);
    assert!(service.logged("scan 3: for ").is_empty());
    let said = service.logged("scan 3: the check of who signed a file");
    assert!(
        said.len() == 1
            && said[0].starts_with(
                "scan 3: the check of who signed a file was asked about 3 files and vouched \
                 for 1; it asked nobody about a certificate, and went by what Windows had \
                 stored. "
            ),
        "{:#?}",
        lines(&service.log)
    );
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

/// A scan on a schedule goes one of the service's two ways to ask
/// about a signature, by the setting as it is when the scan starts, as
/// a caller's scan does. Nobody is handed the report of such a scan, so
/// the line about its end says whom its check asked: a night in which
/// nobody was to be asked must not read like one in which every list
/// was fetched and every file was fine.
#[test]
fn a_scan_on_a_schedule_asks_about_a_signature_as_the_setting_says_when_it_starts() {
    use common::Says;
    use warden_engine::{NetworkUse, ScanOptions};
    use warden_ipc::Setting;

    // The service as its program puts it together for a whole
    // computer: a scanner whose own check asks nobody, and a check
    // that fetches lists beside it. Here both are stand-ins, of which
    // the first vouches for nothing and the second for every file.
    let nobody = Says::new(NetworkUse::Never, false);
    let fetching = Says::new(NetworkUse::ListedSigners, true);
    let (keep, state) = folder();
    let system = Asked::new();
    let clock = Turned::at("2026-12-24 02:50");
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = {
        let log = Arc::clone(&log);
        move |line: &str| log.lock().unwrap().push(line.to_owned())
    };
    let scanner = Scanner::builder()
        .detector(GivesWay)
        .trust(nobody.clone())
        .options(ScanOptions {
            threads: 1,
            ..ScanOptions::default()
        })
        .build();
    let server = Arc::new(
        Server::new(scanner, config(), Box::new(sink))
            .fetching_lists_with(fetching.clone())
            .asking(system.clone())
            .by_the_clock(clock.clone())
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

    let (_keep, dir) = folder();
    let tools = a_folder(&dir, "tools");
    fs::write(tools.join("tool.bin"), PUBLISHED).unwrap();
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&tools]))
        .unwrap();
    admin.set(Setting::RevocationLists(true)).unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();

    // Switched on: the check that fetches was asked, it vouched for the
    // file, and nothing is reported.
    assert_eq!((nobody.asked(), fetching.asked()), (0, 1));
    let told = service.history();
    assert_eq!(told.scans[0].end.as_ref().unwrap().detected, 0);
    assert_eq!(
        service.logged("scan 1: the check of who signed a file"),
        [
            "scan 1: the check of who signed a file was asked about 1 file and vouched for 1; \
             where Windows had nothing stored about a certificate of a listed publisher, it \
             fetched the issuer's list of revoked certificates"
        ]
    );

    // Switched off, the next night's scan asks the scanner's own check
    // and nobody else. The file is reported, and the line says that
    // nobody was asked, before it says why the file was not vouched
    // for.
    admin.set(Setting::RevocationLists(false)).unwrap();
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    assert_eq!((nobody.asked(), fetching.asked()), (1, 1));
    let told = service.history();
    assert_eq!(told.scans[1].end.as_ref().unwrap().detected, 1);
    assert_eq!(
        service.logged("scan 2: the check of who signed a file"),
        [
            "scan 2: the check of who signed a file was asked about 1 file and vouched for 0; \
             it asked nobody about a certificate, and went by what Windows had stored. Why \
             not, for those that are reported: 1 revocation_unknown (the first: signed for \
             Example, which is on the trust list, but it could not be found out whether a \
             certificate of the chain was revoked)"
        ]
    );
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
    notes["of"][0]["last"] =
        json!({"started": "2026-12-24T03:00:00Z", "ended": null, "cut_off": null});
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
            rests_until: None,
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

/// The lines of a log that are about scans without an end.
fn no_end_lines(service: &Service) -> Vec<String> {
    service
        .logged("schedules: the scan of number ")
        .into_iter()
        .filter(|line| line.contains(" has no end: "))
        .collect()
}

/// A scan that was stopped because the service was stopped is run once
/// more for its moment when the service has started again and waited,
/// and its start says so. A second one that is stopped as well is
/// left: the schedule's next scan is at its next time.
#[test]
fn a_scan_that_is_stopped_with_the_service_is_run_once_more_and_not_twice() {
    let (scanner_1, held_1) = a_scanner_that_waits();
    let mut service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held_1.has_come();
    service.server.stop();
    held_1.goes_on();
    service.is_idle();
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        notes["of"][0]["last"]["ended"]["how"],
        json!("with_the_service")
    );
    assert_eq!(
        (&notes["of"][0]["scans"], &notes["of"][0]["without_end"]),
        (&json!(1), &json!(0))
    );

    // Started again: nothing for three minutes, then once more for the
    // same moment.
    let (scanner_2, held_2) = a_scanner_that_waits();
    service.started_again_with(scanner_2);
    service.looks_from_its_start_until("2026-12-24 03:02");
    service.is_idle();
    assert!(service.logged("scan ").is_empty());
    service.minutes_pass_until("2026-12-24 03:03");
    held_2.has_come();
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-24 03:00 once more (the scan before it \
             was stopped with the service), 1 place, with the service's own rights"
        ]
    );
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["of"][0]["moment"], json!("2026-12-24 03:00"));
    assert_eq!(notes["of"][0]["scans"], json!(2));
    assert_eq!(
        notes["of"][0]["last"],
        json!({"started": "2026-12-24T03:03:00Z", "ended": null, "cut_off": null})
    );
    assert!(service.runs_of(1).running);

    // That one is stopped with the service as well, and is left.
    service.server.stop();
    held_2.goes_on();
    service.is_idle();
    service.started_again();
    service.looks_from_its_start_until("2026-12-24 03:30");
    service.is_idle();
    assert!(
        service.logged("scan ").is_empty(),
        "{:#?}",
        lines(&service.log)
    );
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["of"][0]["scans"], json!(2));
    assert_eq!(
        notes["of"][0]["last"]["ended"]["how"],
        json!("with_the_service")
    );
    // Neither was a scan under which the service ended.
    assert_eq!(notes["no_end"], json!([]));
    assert_eq!(notes["of"][0]["without_end"], json!(0));
    assert!(no_end_lines(&service).is_empty());

    // The next night, the schedule has its scan as on any night.
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-25 03:00, 1 place, with the service's \
             own rights"
        ]
    );
    assert_eq!(
        service.runs_of(1).last,
        Some(finished("2026-12-25 03:00", "2026-12-25 03:00"))
    );
    // The history has the three of them.
    let how: Vec<Ending> = service
        .history()
        .scans
        .iter()
        .map(|scan| scan.ending)
        .collect();
    assert_eq!(how, [Ending::Stopped, Ending::Stopped, Ending::Finished]);
}

/// A scan under which the service ended is found at the first look
/// after the wait of the service that was started after it, once: the
/// notes have when it was found, and the time is among those at which
/// scans had no end. The first in a row is run once more for its
/// moment. After the second, the schedule rests for a week, whatever
/// moment of it comes, and every caller is told until when. Then it
/// has one scan and not two: if the service ends under that one as
/// well, the schedule rests for another week.
#[test]
fn a_scan_under_which_the_service_ended_is_run_once_more_and_then_its_schedule_rests() {
    let (scanner_1, held_1) = a_scanner_that_waits();
    let mut service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held_1.has_come();
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["of"][0]["without_end"], json!(1));

    // The service ends under it and is started again. For three
    // minutes nothing is done, and nothing is found.
    let (scanner_2, held_2) = a_scanner_that_waits();
    service.ends_under_its_scan(&held_1, scanner_2);
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["last"],
        json!({"started": "2026-12-24T03:00:00Z", "ended": null, "cut_off": null})
    );
    service.looks_from_its_start_until("2026-12-24 03:02");
    service.is_idle();
    assert!(no_end_lines(&service).is_empty());
    assert!(!service.runs_of(1).running);
    // Then it is found, and run once more for the same moment.
    service.minutes_pass_until("2026-12-24 03:03");
    held_2.has_come();
    assert_eq!(
        no_end_lines(&service),
        [
            "schedules: the scan of number 1 that started 2026-12-24T03:00:00Z has no end: \
             the service ended under it. It is run once more for 2026-12-24 03:00"
        ]
    );
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-24 03:00 once more (the scan before it \
             has no end), 1 place, with the service's own rights"
        ]
    );
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["no_end"], json!(["2026-12-24T03:03:00Z"]));
    assert_eq!(
        notes["of"][0],
        json!({
            "id": 1,
            "moment": "2026-12-24 03:00",
            "scans": 2,
            "last": {"started": "2026-12-24T03:03:00Z", "ended": null, "cut_off": null},
            "without_end": 2,
            "rests_until": null,
            "all_scanned": null
        })
    );

    // The service ends under that one too. It is found, the schedule
    // rests for a week from then, and since these were two within a
    // day, no scan on a schedule starts for a day.
    service.ends_under_its_scan(&held_2, a_scanner_that_waits().0);
    service.looks_from_its_start_until("2026-12-24 03:06");
    service.is_idle();
    assert_eq!(
        no_end_lines(&service),
        [
            "schedules: the scan of number 1 that started 2026-12-24T03:03:00Z has no end: \
             the service ended under it. It is the second scan of that schedule in a row \
             without an end: the schedule rests until 2026-12-31T03:06:00Z, and has one scan \
             after that"
        ]
    );
    assert_eq!(
        service.logged("schedules: two scans on a schedule had no end within a day"),
        [
            "schedules: two scans on a schedule had no end within a day: no scan on a \
             schedule starts until 2026-12-25T03:06:00Z"
        ]
    );
    assert!(service.logged("scan ").is_empty());
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        notes["no_end"],
        json!(["2026-12-24T03:03:00Z", "2026-12-24T03:06:00Z"])
    );
    assert_eq!(
        notes["of"][0]["last"],
        json!({
            "started": "2026-12-24T03:03:00Z",
            "ended": null,
            "cut_off": "2026-12-24T03:06:00Z"
        })
    );
    assert_eq!(notes["of"][0]["rests_until"], json!("2026-12-31T03:06:00Z"));
    // Every caller is told that it rests and until when, and that no
    // scan on a schedule starts today.
    let rests = Runs {
        served: "2026-12-24 03:00".to_owned(),
        running: false,
        last: Some(LastRun {
            started: in_utc("2026-12-24 03:03"),
            ended: None,
            how: None,
            not_scanned: 0,
            nothing_scanned: false,
        }),
        all_scanned: None,
        rests_until: Some(in_utc("2026-12-31 03:06")),
    };
    assert_eq!(service.runs_of(1), rests);
    let none_today = "no scan on a schedule starts until 2026-12-25T03:06:00Z: the service \
                      ended under two such scans within a day";
    let mut a_user = service.user();
    assert_eq!(a_user.status().unwrap().notes, [none_today]);
    assert_eq!(a_user.schedules().unwrap().notes, [none_today]);

    // A scan is found once. A service that is started again, with no
    // scan in between, finds nothing, and the notes are as they were.
    service.started_again_with(a_scanner_that_waits().0);
    service.looks_from_its_start_until("2026-12-24 03:20");
    service.is_idle();
    assert!(no_end_lines(&service).is_empty());
    assert_eq!(on_disk(&service.state, SERVED_FILE), notes);
    // It says again that no scan starts today: that is this run's to
    // say.
    assert_eq!(
        service
            .logged("schedules: two scans on a schedule had no end within a day")
            .len(),
        1
    );

    // The day passes, and the schedule's next moments with it: it
    // rests, and nothing starts.
    service.minutes_pass_until("2026-12-25 03:06");
    assert_eq!(
        service.logged("schedules: a day has passed"),
        [
            "schedules: a day has passed since the second of two scans on a schedule that had \
             no end: such scans start again"
        ]
    );
    assert_eq!(service.user().status().unwrap().notes, [""; 0]);
    service.minutes_pass_until("2026-12-31 03:05");
    service.is_idle();
    assert!(service.logged("scan ").is_empty());
    assert_eq!(service.runs_of(1), rests);

    // A week after it was found the rest is over, and the schedule
    // has one scan, for the last moment that came while it rested.
    let (scanner_4, held_4) = a_scanner_that_waits();
    service.started_again_with(scanner_4);
    service.looks_from_its_start_until("2026-12-31 03:07");
    service.is_idle();
    assert!(service.logged("scan ").is_empty());
    service.minutes_pass_until("2026-12-31 03:08");
    held_4.has_come();
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-31 03:00, 1 place, with the service's \
             own rights"
        ]
    );
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        (
            &notes["of"][0]["scans"],
            &notes["of"][0]["without_end"],
            &notes["of"][0]["rests_until"]
        ),
        (&json!(1), &json!(3), &json!(null))
    );
    assert_eq!(service.runs_of(1).rests_until, None);

    // The service ends under that one as well: it is not run once
    // more, and the schedule rests for another week. These two were
    // more than a day apart, so other schedules would go on.
    service.ends_under_its_scan(&held_4, scanner());
    service.looks_from_its_start_until("2026-12-31 03:11");
    service.is_idle();
    assert_eq!(
        no_end_lines(&service),
        [
            "schedules: the scan of number 1 that started 2026-12-31T03:08:00Z has no end: \
             the service ended under it. It is the third scan of that schedule in a row \
             without an end: the schedule rests until 2027-01-07T03:11:00Z, and has one scan \
             after that"
        ]
    );
    assert!(service.logged("scan ").is_empty());
    assert!(
        service
            .logged("schedules: two scans on a schedule had no end within a day")
            .is_empty()
    );
    assert_eq!(service.user().status().unwrap().notes, [""; 0]);
    assert_eq!(
        service.runs_of(1).rests_until,
        Some(in_utc("2027-01-07 03:11"))
    );

    // A scan that runs to its end sets the count back: the schedule is
    // as one that never had a scan without an end.
    service.minutes_pass_until("2027-01-07 03:10");
    service.is_idle();
    assert!(service.logged("scan ").is_empty());
    service.minutes_pass_until("2027-01-07 03:11");
    service.is_idle();
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2027-01-07 03:00, 1 place, with the service's \
             own rights"
        ]
    );
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        (
            &notes["of"][0]["without_end"],
            &notes["of"][0]["rests_until"]
        ),
        (&json!(0), &json!(null))
    );
    assert_eq!(
        service.runs_of(1).last,
        Some(finished("2027-01-07 03:11", "2027-01-07 03:11"))
    );
}

/// No moment gets more than two scans, whatever ended the first and
/// whatever ended the second. A scan that was stopped with the service
/// is run once more; if the service ends under that one, it is found
/// and counted, and no third scan is run for the moment.
#[test]
fn a_moment_gets_no_third_scan_after_one_stopped_and_one_cut_off() {
    let (scanner_1, held_1) = a_scanner_that_waits();
    let mut service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held_1.has_come();
    service.server.stop();
    held_1.goes_on();
    service.is_idle();

    let (scanner_2, held_2) = a_scanner_that_waits();
    service.started_again_with(scanner_2);
    service.looks_from_its_start_until("2026-12-24 03:03");
    held_2.has_come();
    service.ends_under_its_scan(&held_2, scanner());
    service.looks_from_its_start_until("2026-12-24 03:30");
    service.is_idle();
    assert_eq!(
        no_end_lines(&service),
        [
            "schedules: the scan of number 1 that started 2026-12-24T03:03:00Z has no end: \
             the service ended under it. It was the second scan for 2026-12-24 03:00, and no \
             third is run for a moment"
        ]
    );
    assert!(service.logged("scan ").is_empty());
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["no_end"], json!(["2026-12-24T03:06:00Z"]));
    assert_eq!(
        (
            &notes["of"][0]["scans"],
            &notes["of"][0]["without_end"],
            &notes["of"][0]["rests_until"]
        ),
        (&json!(2), &json!(1), &json!(null))
    );
    // The next night it has its scan, the first for that moment.
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-25 03:00, 1 place, with the service's \
             own rights"
        ]
    );
}

/// The same in the other order: the service ends under the first scan
/// for a moment, the scan is run once more, and that one is stopped
/// with the service. No third scan is run for the moment.
#[test]
fn a_moment_gets_no_third_scan_after_one_cut_off_and_one_stopped() {
    let (scanner_1, held_1) = a_scanner_that_waits();
    let mut service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held_1.has_come();
    let (scanner_2, held_2) = a_scanner_that_waits();
    service.ends_under_its_scan(&held_1, scanner_2);
    service.looks_from_its_start_until("2026-12-24 03:03");
    held_2.has_come();
    assert_eq!(no_end_lines(&service).len(), 1);
    service.server.stop();
    held_2.goes_on();
    service.is_idle();

    service.started_again();
    service.looks_from_its_start_until("2026-12-24 03:30");
    service.is_idle();
    assert!(service.logged("scan ").is_empty());
    assert!(no_end_lines(&service).is_empty());
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        notes["of"][0]["last"]["ended"]["how"],
        json!("with_the_service")
    );
    // The scan that was cut off is still counted: the one that was
    // stopped has an end, and only a scan that runs to its end sets
    // the count back.
    assert_eq!(
        (&notes["of"][0]["scans"], &notes["of"][0]["without_end"]),
        (&json!(2), &json!(1))
    );
    assert_eq!(notes["no_end"], json!(["2026-12-24T03:03:00Z"]));
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    assert_eq!(service.logged("scan 1: started").len(), 1);
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["without_end"],
        json!(0)
    );
}

/// A rest is a time in UTC, and a clock can be wrong when one is
/// written. A rest that lies further ahead than a rest lasts, with a
/// day to spare, is thrown away at the first look that sees it, and
/// the log says so once. The schedule then goes by its times again.
#[test]
fn a_rest_that_a_wrong_clock_left_is_thrown_away_and_the_log_says_so_once() {
    let mut service = Service::at("2026-12-24 12:00", scanner());
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.server.stop();
    let mut notes = on_disk(&service.state, SERVED_FILE);
    notes["of"][0]["rests_until"] = json!("2031-01-01T00:00:00Z");
    notes["of"][0]["without_end"] = json!(2);
    fs::write(
        service.state.join(SERVED_FILE),
        serde_json::to_string_pretty(&notes).unwrap(),
    )
    .unwrap();
    service.started_again();
    // No caller is told that it rests: it does not.
    assert_eq!(service.runs_of(1).rests_until, None);
    service.has_waited();
    service.minutes_pass_one_by_one_until("2026-12-24 12:30");
    assert_eq!(
        service.logged("schedules: number 1 was to rest"),
        [
            "schedules: number 1 was to rest until 2031-01-01T00:00:00Z, which lies further \
             ahead of the clock than a rest lasts: a clock that was wrong left that, or the \
             clock is wrong now. The schedule does not rest any more"
        ]
    );
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["rests_until"],
        json!(null)
    );
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    assert_eq!(service.logged("scan 1: started").len(), 1);
}

/// Windows is to start a service that ended by itself twice in a day,
/// and not a third time. So after two scans on a schedule under which
/// the service ended within a day, of whatever schedules, no such scan
/// starts until a day has passed since the second was found: not the
/// one that would be run once more, and not one whose time comes.
/// Every caller is told so. When the day is over, what is due runs, a
/// scan for each schedule.
#[test]
fn after_two_scans_without_an_end_within_a_day_none_starts_for_a_day() {
    let (scanner_1, held_1) = a_scanner_that_waits();
    let mut service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    // Two schedules over one folder, half an hour apart.
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    admin
        .schedule(Days::Daily, at("03:30"), folders(&[&games]))
        .unwrap();
    drop(admin);
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held_1.has_come();

    // The service ends under the first schedule's scan. That one is
    // found, run once more, and comes to its end this time.
    service.ends_under_its_scan(&held_1, scanner());
    service.looks_from_its_start_until("2026-12-24 03:03");
    service.is_idle();
    assert_eq!(no_end_lines(&service).len(), 1);
    assert_eq!(
        service.runs_of(1).last,
        Some(finished("2026-12-24 03:03", "2026-12-24 03:03"))
    );
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["no_end"], json!(["2026-12-24T03:03:00Z"]));
    assert_eq!(notes["of"][0]["without_end"], json!(0));
    // One such scan holds nothing back.
    assert_eq!(service.user().status().unwrap().notes, [""; 0]);

    // Half an hour later the service ends under the second schedule's
    // scan.
    let (scanner_2, held_2) = a_scanner_that_waits();
    service.started_again_with(scanner_2);
    service.looks_from_its_start_until("2026-12-24 03:29");
    service.is_idle();
    assert!(no_end_lines(&service).is_empty());
    service.minutes_pass_until("2026-12-24 03:30");
    held_2.has_come();
    service.ends_under_its_scan(&held_2, scanner());
    service.looks_from_its_start_until("2026-12-24 03:33");
    service.is_idle();
    // It is found, and it would be run once more: but it is the second
    // in a day, and no scan on a schedule starts for a day.
    assert_eq!(
        no_end_lines(&service),
        [
            "schedules: the scan of number 2 that started 2026-12-24T03:30:00Z has no end: \
             the service ended under it. It is run once more for 2026-12-24 03:30"
        ]
    );
    assert_eq!(
        service.logged("schedules: two scans on a schedule had no end within a day"),
        [
            "schedules: two scans on a schedule had no end within a day: no scan on a \
             schedule starts until 2026-12-25T03:33:00Z"
        ]
    );
    assert!(service.logged("scan ").is_empty());
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        notes["no_end"],
        json!(["2026-12-24T03:03:00Z", "2026-12-24T03:33:00Z"])
    );
    // Neither schedule rests: each had one such scan.
    assert_eq!(notes["of"][0]["rests_until"], json!(null));
    assert_eq!(notes["of"][1]["rests_until"], json!(null));
    let none_today = "no scan on a schedule starts until 2026-12-25T03:33:00Z: the service \
                      ended under two such scans within a day";
    let mut a_user = service.user();
    assert_eq!(a_user.status().unwrap().notes, [none_today]);
    assert_eq!(a_user.schedules().unwrap().notes, [none_today]);
    assert_eq!(
        service.runs_of(2),
        Runs {
            served: "2026-12-24 03:30".to_owned(),
            running: false,
            last: Some(LastRun {
                started: in_utc("2026-12-24 03:30"),
                ended: None,
                how: None,
                not_scanned: 0,
                nothing_scanned: false,
            }),
            all_scanned: None,
            rests_until: None,
        }
    );

    // The night after, both schedules' times come and go, and nothing
    // starts until the day is over.
    service.minutes_pass_until("2026-12-25 03:32");
    service.is_idle();
    assert!(
        service.logged("scan ").is_empty(),
        "{:#?}",
        lines(&service.log)
    );
    assert_eq!(a_user.status().unwrap().notes, [none_today]);
    // Then what is due runs: a scan for each schedule, in turn, for
    // the last moment of each.
    service.minutes_pass_until("2026-12-25 03:33");
    service.is_idle();
    let log = lines(&service.log);
    let line = |begins: &str| {
        log.iter()
            .position(|line| line.starts_with(begins))
            .unwrap_or_else(|| panic!("no line begins with {begins:?}: {log:#?}"))
    };
    assert!(
        line("schedules: a day has passed since the second of two scans")
            < line("scan 1: started by schedule 1 for 2026-12-25 03:00, 1 place")
    );
    assert!(
        line("scan 1: finished")
            < line("scan 2: started by schedule 2 for 2026-12-25 03:30, 1 place")
    );
    assert!(line("scan 2: started by schedule 2") < line("scan 2: finished"));
    assert_eq!(a_user.status().unwrap().notes, [""; 0]);
    for id in [1, 2] {
        assert_eq!(
            service.runs_of(id).last,
            Some(finished("2026-12-25 03:33", "2026-12-25 03:33")),
            "{id}"
        );
    }
    // The two times stay in the notes until a later one takes the
    // place of the first.
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["no_end"],
        json!(["2026-12-24T03:03:00Z", "2026-12-24T03:33:00Z"])
    );
}

/// An end that cannot be written to the service's notes when its scan
/// has ended is kept, and written at a later look at the clock. Until
/// then the service goes by the notes as they would be with it: every
/// caller is told how the scan ended, the scan is not found to be one
/// without an end, and whoever looks after the computer is told that
/// its end is not written yet.
#[test]
fn an_end_that_cannot_be_written_is_kept_and_written_at_a_later_look() {
    let (scanner_1, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    // While the scan runs, a folder comes to be where the new file of
    // the notes is to be.
    let in_the_way = service.state.join(format!("{SERVED_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();
    held.goes_on();
    service.is_idle();

    let said = service.logged("scan 1: its end could not be written");
    assert_eq!(said.len(), 1, "{:#?}", lines(&service.log));
    assert!(
        said[0].starts_with(
            "scan 1: its end could not be written to the service's notes on its schedules ("
        ) && said[0].ends_with(
            "). It is kept, and written at a later look at the clock; if the service ends \
             before that, the scan reads as one without an end"
        ),
        "{said:?}"
    );
    // The file still has the scan as one that has no end.
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["last"]["ended"],
        json!(null)
    );
    // What every caller is told is how it ended.
    let ran = Runs {
        served: "2026-12-24 03:00".to_owned(),
        running: false,
        last: Some(finished("2026-12-24 03:00", "2026-12-24 03:00")),
        all_scanned: Some(in_utc("2026-12-24 03:00")),
        rests_until: None,
    };
    assert_eq!(service.runs_of(1), ran);
    assert_eq!(
        service.user().status().unwrap().scheduled,
        [ScheduleRuns {
            id: 1,
            runs: ran.clone()
        }]
    );
    // And whoever looks after the computer is told that its end is
    // not in the notes. A user is not.
    let kept = "the end of scan 1 could not be written to the service's notes on its \
                schedules, and is written at a later look at the clock. If the service ends \
                before that, such a scan reads as one without an end";
    assert_eq!(service.administrator().schedules().unwrap().notes, [kept]);
    assert_eq!(service.administrator().status().unwrap().notes, [kept]);
    assert_eq!(service.user().schedules().unwrap().notes, [""; 0]);

    // The next looks cannot write it either. The scan is not found to
    // be one without an end, and nothing is run once more.
    service.minutes_pass_one_by_one_until("2026-12-24 03:05");
    assert!(no_end_lines(&service).is_empty());
    assert_eq!(service.history().scans.len(), 1);
    assert_eq!(service.runs_of(1), ran);
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["last"]["ended"],
        json!(null)
    );

    // Once the notes can be written, the look that comes writes it.
    fs::remove_dir(&in_the_way).unwrap();
    service.minutes_pass_one_by_one_until("2026-12-24 03:06");
    assert_eq!(
        service.logged("scan 1: its end is in"),
        ["scan 1: its end is in the service's notes on its schedules now"]
    );
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        notes["of"][0]["last"],
        json!({
            "started": "2026-12-24T03:00:00Z",
            "ended": {
                "at": "2026-12-24T03:00:00Z",
                "how": "finished",
                "not_scanned": 0,
                "nothing_scanned": false
            },
            "cut_off": null
        })
    );
    assert_eq!(notes["of"][0]["without_end"], json!(0));
    assert_eq!(service.administrator().schedules().unwrap().notes, [""; 0]);
    assert_eq!(service.runs_of(1), ran);
    // It is written once.
    service.minutes_pass_one_by_one_until("2026-12-24 03:10");
    assert_eq!(service.logged("scan 1: its end is in").len(), 1);
    // And the next night is a night like any other.
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    assert_eq!(service.history().scans.len(), 2);
    assert_eq!(on_disk(&service.state, SERVED_FILE)["no_end"], json!([]));
}

/// A scan without an end is found when that can be written down, and
/// not before: the mark in the notes is what keeps a scan from being
/// found a second time. While the notes cannot be written, nothing is
/// said of the scan and nothing is run once more. The first look that
/// can write finds it, once.
#[test]
fn a_scan_without_an_end_is_not_found_until_that_can_be_written_down() {
    let (scanner_1, held) = a_scanner_that_waits();
    let mut service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    service.ends_under_its_scan(&held, scanner());
    // The service that starts after it cannot write its notes.
    let in_the_way = service.state.join(format!("{SERVED_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();
    let left = fs::read(service.state.join(SERVED_FILE)).unwrap();
    service.looks_from_its_start_until("2026-12-24 03:08");
    service.is_idle();
    assert!(
        no_end_lines(&service).is_empty(),
        "{:#?}",
        lines(&service.log)
    );
    assert!(service.logged("scan ").is_empty());
    assert_eq!(fs::read(service.state.join(SERVED_FILE)).unwrap(), left);

    // Once they can be written, the look that comes finds the scan,
    // and it is run once more for its moment.
    fs::remove_dir(&in_the_way).unwrap();
    service.minutes_pass_one_by_one_until("2026-12-24 03:10");
    assert_eq!(
        no_end_lines(&service),
        [
            "schedules: the scan of number 1 that started 2026-12-24T03:00:00Z has no end: \
             the service ended under it. It is run once more for 2026-12-24 03:00"
        ]
    );
    assert_eq!(service.logged("scan 1: started").len(), 1);
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["of"][0]["scans"], json!(2));
    assert_eq!(notes["of"][0]["without_end"], json!(0));
    assert_eq!(notes["no_end"], json!(["2026-12-24T03:09:00Z"]));
}

/// An end that was kept is in the notes before the next scan of its
/// schedule starts, also where the look that can write it is the one
/// at which that scan is due: the count of scans without an end is
/// then what it would be if the end had been written when the scan
/// ended.
#[test]
fn an_end_that_was_kept_is_written_before_the_next_scan_of_its_schedule_starts() {
    let (scanner_1, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    let in_the_way = service.state.join(format!("{SERVED_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();
    held.goes_on();
    service.is_idle();
    assert_eq!(
        service.logged("scan 1: its end could not be written").len(),
        1
    );

    // Nothing looks at the clock for a day. The notes can be written
    // again, and the first look that comes is the one at which the
    // schedule is due.
    fs::remove_dir(&in_the_way).unwrap();
    service.clock.turn_to("2026-12-25 03:00");
    service.looks();
    // That look begins a wait, as after a sleep of the computer.
    service.minutes_pass_one_by_one_until("2026-12-25 03:03");
    assert_eq!(service.history().scans.len(), 2);
    let log = lines(&service.log);
    let line = |begins: &str| {
        log.iter()
            .position(|line| line.starts_with(begins))
            .unwrap_or_else(|| panic!("no line begins with {begins:?}: {log:#?}"))
    };
    assert!(
        line("scan 1: its end is in the service's notes on its schedules now")
            < line("scan 2: started by schedule 1 for 2026-12-25 03:00")
    );
    let notes = on_disk(&service.state, SERVED_FILE);
    // One scan was counted for each start, and each end that came set
    // the count back: it is none, and not two.
    assert_eq!(notes["of"][0]["without_end"], json!(0));
    assert_eq!(notes["of"][0]["moment"], json!("2026-12-25 03:00"));
    assert!(no_end_lines(&service).is_empty());
    assert_eq!(service.administrator().schedules().unwrap().notes, [""; 0]);
}

/// If the service ends before an end that was kept is written, the
/// scan reads as one without an end, and is treated as one: the notes
/// are all that a service that starts has to go by.
#[test]
fn an_end_that_was_kept_is_lost_with_the_service_and_the_scan_reads_as_cut_off() {
    let (scanner_1, held) = a_scanner_that_waits();
    let mut service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    let in_the_way = service.state.join(format!("{SERVED_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();
    held.goes_on();
    service.is_idle();
    assert_eq!(
        service.logged("scan 1: its end could not be written").len(),
        1
    );

    service.started_again();
    fs::remove_dir(&in_the_way).unwrap();
    service.looks_from_its_start_until("2026-12-24 03:03");
    service.is_idle();
    assert_eq!(
        no_end_lines(&service),
        [
            "schedules: the scan of number 1 that started 2026-12-24T03:00:00Z has no end: \
             the service ended under it. It is run once more for 2026-12-24 03:00"
        ]
    );
    assert_eq!(service.logged("scan 1: started").len(), 1);
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["of"][0]["scans"], json!(2));
    assert_eq!(notes["of"][0]["without_end"], json!(0));
    assert_eq!(notes["no_end"], json!(["2026-12-24T03:03:00Z"]));
}

/// Notes that could not be read when the service started are read
/// again with every look at the clock. Until they could be, no scan on
/// a schedule starts, nothing is written over them, and every caller
/// is told. Once they are read, what they say holds: a moment that
/// came meanwhile is due.
#[test]
fn notes_that_could_not_be_read_are_read_again_and_no_scan_starts_until_then() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    // The service is started again, and its notes cannot be read: a
    // folder is where their file was.
    service.server.stop();
    let file = service.state.join(SERVED_FILE);
    let notes = fs::read(&file).unwrap();
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    service.started_again();
    let said = service.logged("the service's notes on its schedules could not be read (");
    assert_eq!(said.len(), 1, "{:#?}", lines(&service.log));
    assert!(
        said[0].ends_with(
            "): no scan on a schedule starts until they could be, the service reads them \
             again with every look at its clock, and the file served.json is left as it is"
        ),
        "{said:?}"
    );

    // The schedule's time comes, and nothing starts. Nothing counts a
    // scan that did not start either: none was tried.
    service.looks_from_its_start_until("2026-12-24 03:02");
    service.is_idle();
    assert!(service.history().scans.is_empty());
    assert!(service.logged("scan ").is_empty());
    assert!(file.is_dir());
    let none = "no scan on a schedule starts at present: the service could not read its notes \
                on its schedules, in which the start of every such scan is written down first. \
                It reads them again with every look at its clock";
    let mut a_user = service.user();
    assert_eq!(a_user.status().unwrap().notes, [none]);
    assert_eq!(a_user.schedules().unwrap().notes, [none]);
    // Whoever looks after the computer is told why as well.
    let told = service.administrator().schedules().unwrap().notes;
    assert_eq!(told.len(), 2, "{told:?}");
    assert_eq!(told[0], none);
    assert_eq!(told[1], said[0]);
    // What a caller is told of the schedule itself is that nothing is
    // known of its scans.
    assert_eq!(a_user.schedules().unwrap().schedules[0].runs, None);

    // The file is back, as another version of the program left it:
    // with a rest. The next look reads it, and does with it what a
    // start of the service does with notes that it has read: a rest of
    // another version is lifted. Then the moment that came meanwhile
    // is due: the notes say that the night before was the last that
    // was served.
    let mut of_another_version: Value = serde_json::from_slice(&notes).unwrap();
    of_another_version["by"] = json!("0.0.1");
    of_another_version["of"][0]["rests_until"] = json!("2026-12-30T00:00:00Z");
    fs::remove_dir(&file).unwrap();
    fs::write(
        &file,
        serde_json::to_string_pretty(&of_another_version).unwrap(),
    )
    .unwrap();
    service.minutes_pass_until("2026-12-24 03:03");
    service.is_idle();
    assert_eq!(
        service.logged("schedules: the service's notes on its schedules could be read"),
        [
            "schedules: the service's notes on its schedules could be read now; scans on a \
             schedule start again"
        ]
    );
    assert_eq!(
        service
            .logged("schedules: the service's notes on its schedules were written by version 0.0.1")
            .len(),
        1,
        "{:#?}",
        lines(&service.log)
    );
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-24 03:00, 1 place, with the service's \
             own rights"
        ]
    );
    assert_eq!(a_user.status().unwrap().notes, [""; 0]);
    assert_eq!(service.administrator().schedules().unwrap().notes, [""; 0]);
    assert_eq!(
        service.runs_of(1).last,
        Some(finished("2026-12-24 03:03", "2026-12-24 03:03"))
    );
}

/// A file of the notes that the service can neither use nor put aside
/// is not written over by a scan on a schedule: nothing in it is the
/// service's to go by, and it may be what somebody wants to look at.
/// The service tries to put it aside with every look, no scan starts
/// until that worked, and every caller is told. Once it is aside,
/// every schedule counts as served up to then.
#[test]
fn notes_that_are_in_the_way_are_not_written_over_by_a_scan_on_a_schedule() {
    let (_keep_state, state) = folder();
    let system = Asked::new();
    let clock = Turned::at("2026-12-24 02:40");
    // A look that finds the notes' file open to the users of the
    // computer for as long as the test says so.
    let open = Arc::new(Mutex::new(false));
    let vet: KeptVetting = {
        let open = Arc::clone(&open);
        Arc::new(move |file: &Path| {
            Ok(
                if *open.lock().unwrap() && file.file_name().unwrap() == SERVED_FILE {
                    Err("the stand-in says that others can write it".to_owned())
                } else {
                    Ok(())
                },
            )
        })
    };
    let start = || {
        server_by_the_clock_keeping_closed(
            scanner(),
            config(),
            &state,
            system.clone(),
            clock.clone(),
            &vet,
        )
    };
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    let (server, _log) = start();
    caller_from(&server, administrator(ADMINISTRATOR))
        .0
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    server.stop();
    drop(server);

    // The service is started again, finds the file of its notes open
    // to others, and cannot put it aside: the last number that a file
    // put aside can have is taken.
    *open.lock().unwrap() = true;
    let taken = state.join(format!("{SERVED_FILE}.broken-{}", u32::MAX));
    fs::write(&taken, "").unwrap();
    let there = fs::read(state.join(SERVED_FILE)).unwrap();
    let (server, log) = start();
    let logged = |begins: &str| -> Vec<String> {
        lines(&log)
            .into_iter()
            .filter(|line| line.starts_with(begins))
            .collect()
    };
    let minutes_pass_until = |local: &str| {
        let mut shown = clock.shown();
        while shown != local {
            shown = the_minute_after(&shown);
            clock.turn_to(&shown);
            server.look_at_the_clock();
            assert!(server.wait_for_the_schedules(PATIENCE));
        }
    };
    assert_eq!(
        logged("the file of the service's notes on its schedules could not be used (").len(),
        1,
        "{:#?}",
        lines(&log)
    );

    // The schedule's time comes. Nothing starts, and the file is what
    // it was, to the byte.
    server.look_at_the_clock();
    minutes_pass_until("2026-12-24 03:05");
    assert!(logged("scan ").is_empty());
    assert_eq!(fs::read(state.join(SERVED_FILE)).unwrap(), there);
    let none = "no scan on a schedule starts at present: a file is in the place of the \
                service's notes on its schedules that the service can neither use nor put \
                aside, and the start of every such scan is written down there first. The \
                service tries to put it aside with every look at its clock";
    let mut a_user = caller_from(&server, user(USER)).0;
    assert_eq!(a_user.status().unwrap().notes, [none]);
    assert_eq!(a_user.schedules().unwrap().notes, [none]);
    let told = caller_from(&server, administrator(ADMINISTRATOR))
        .0
        .schedules()
        .unwrap()
        .notes;
    // The third thing that it is told is of the file that the test put
    // where the last number is.
    assert_eq!(told.len(), 3, "{told:?}");
    assert_eq!(told[0], none);
    assert!(
        told[1].starts_with("the file of the service's notes on its schedules could not be used (")
            && told[1].contains("the stand-in says that others can write it")
            && told[1].ends_with(
                "): no scan on a schedule starts. The next schedule that an administrator \
                 sets or takes back tries to put a new file in the place of served.json, and \
                 what that file holds is then gone"
            ),
        "{told:?}"
    );

    // The file can be put aside now, and the next look does that.
    // Every schedule counts as served up to then: the moment that came
    // while the file was in the way is not made up.
    fs::remove_file(&taken).unwrap();
    minutes_pass_until("2026-12-24 03:06");
    assert_eq!(
        logged("the service's notes on its schedules could not be used ("),
        [
            "the service's notes on its schedules could not be used (it is not closed to the \
             users of this computer: the stand-in says that others can write it) and were put \
             aside as served.json.broken-1: every schedule counts as served up to now"
        ]
    );
    assert_eq!(
        logged("schedules: nothing was remembered about number 1"),
        [
            "schedules: nothing was remembered about number 1; it counts as served up to \
             2026-12-24 03:00, and its next scan is at its next time"
        ]
    );
    assert_eq!(
        fs::read(state.join(format!("{SERVED_FILE}.broken-1"))).unwrap(),
        there
    );
    assert!(logged("scan ").is_empty());
    // A user has nothing more to be told. Whoever looks after the
    // computer is told that a file was put aside, as after any start
    // of the service that found one.
    assert_eq!(a_user.status().unwrap().notes, [""; 0]);
    let told = caller_from(&server, administrator(ADMINISTRATOR))
        .0
        .schedules()
        .unwrap()
        .notes;
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0].starts_with(
            "a file of the service's notes on its schedules that could not be used was put \
             aside as served.json.broken-1:"
        ),
        "{told:?}"
    );
    // The next night the schedule has its scan.
    *open.lock().unwrap() = false;
    minutes_pass_until("2026-12-25 03:00");
    assert_eq!(logged("scan 1: started").len(), 1);
    assert_eq!(logged("scan 1: finished").len(), 1);
}

/// Waits until the log has a line that begins with `begins`, and
/// returns it.
fn at_last_logged(service: &Service, begins: &str) -> String {
    let until = Instant::now() + PATIENCE;
    loop {
        if let Some(line) = service.logged(begins).into_iter().next() {
            return line;
        }
        assert!(
            Instant::now() < until,
            "no line begins with {begins:?}: {:#?}",
            lines(&service.log)
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A scan on a schedule that does not move is given up: thirty looks
/// at the clock in a row find its count of steps where the look before
/// left it. Its threads are told to stop, its end is in the history and
/// in the notes as that of a scan that was given up, with the file that
/// it was at, and the next schedule has its turn. Its thread is left
/// where it waits, and holds nothing that anybody needs: no place
/// among the scans, and the end of the service does not wait for it.
/// When it comes back, nothing of it is used.
#[test]
fn a_scan_that_does_not_move_is_given_up_and_the_next_schedule_has_its_turn() {
    // A scan that comes to a file in "games" and does not come back
    // from it.
    let (scanner, held) = a_scanner_that_waits_at_the_files_of("games");
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 1, 0);
    let other = a_folder(&dir, "other");
    tree(&other, 3, 0);
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    admin
        .schedule(Days::Daily, at("03:10"), folders(&[&other]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    service.stands_still(1);

    // Half an hour of looks: the first sees what the scan did before
    // it came to where it waits, and each of the twenty-nine after it
    // sees that nothing came of it since. The second schedule's time
    // comes and goes.
    service.minutes_pass_until("2026-12-24 03:30");
    assert!(service.logged("scan 1: given up").is_empty());
    assert!(service.runs_of(1).running);
    assert_eq!(admin.status().unwrap().jobs, [1]);
    assert!(service.logged("scan 2").is_empty());

    // The thirtieth look in a row that finds it there gives it up.
    let when = service.looks_until_it_gives_up(1, "2026-12-24 03:31");
    let was_at = format!(
        "It was at {}",
        Path::new(&service.written(&games))
            .join("clean")
            .join("00000.bin")
            .display()
    );
    assert_eq!(
        service.logged("scan 1: given up"),
        [format!(
            "scan 1: given up as a scan that does not move: 30 looks at the clock in a row \
             found it where the look before had left it. Its threads were told to stop. It \
             had read 0 files and reported 0. {was_at}"
        )]
    );
    assert_eq!(
        service.logged("schedules: the thread of scan 1"),
        [
            "schedules: the thread of scan 1 is left where it waits, until it comes back or \
             the service ends. It holds no place among the scans, and what is due next has \
             its turn"
        ]
    );
    // In the history it has an end, which says why and where.
    let told = service.history();
    assert_eq!(told.scans.len(), 1, "{told:#?}");
    assert_eq!(told.scans[0].ending, Ending::Failed);
    let end = told.scans[0].end.as_ref().unwrap();
    assert_eq!(
        end.why.as_deref(),
        Some(
            format!(
                "it was given up: 30 looks at the clock in a row, a minute apart, found that \
                 it had not moved. {was_at}"
            )
            .as_str()
        )
    );
    assert_eq!((end.files, end.detected), (0, 0));
    // In the notes too: that is an end, so the scan is not counted
    // among those without one, and the schedule does not rest.
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        notes["of"][0]["last"],
        json!({
            "started": "2026-12-24T03:00:00Z",
            "ended": {
                "at": in_utc(&when),
                "how": "given_up",
                "not_scanned": 0,
                "nothing_scanned": true
            },
            "cut_off": null
        })
    );
    assert_eq!(notes["of"][0]["without_end"], json!(0));
    assert_eq!(notes["no_end"], json!([]));
    // Every caller is told how it ended.
    assert_eq!(
        service.runs_of(1),
        Runs {
            served: "2026-12-24 03:00".to_owned(),
            running: false,
            last: Some(LastRun {
                started: in_utc("2026-12-24 03:00"),
                ended: Some(in_utc(&when)),
                how: Some(RunEnd::GivenUp),
                not_scanned: 0,
                nothing_scanned: true,
            }),
            all_scanned: None,
            rests_until: None,
        }
    );
    // The thread that is left behind holds nothing that anybody needs:
    // the scan has no place among the scans, and a service that is
    // told to stop would not wait for it.
    assert!(admin.status().unwrap().jobs.is_empty());
    assert!(service.server.jobs().wait_until_idle(Duration::ZERO));
    assert_eq!(service.user().status().unwrap().notes, [""; 0]);

    // The next look starts what is due: the second schedule's scan,
    // which reads its files to the end while the first one's thread is
    // still where it was.
    let next = the_minute_after(&when);
    service.minutes_pass_until(&next);
    service.is_idle();
    assert_eq!(
        service.logged("scan 2: started"),
        [
            "scan 2: started by schedule 2 for 2026-12-24 03:10, 1 place, with the service's \
             own rights"
        ]
    );
    assert_eq!(service.runs_of(2).last, Some(finished(&next, &next)));
    assert!(
        service
            .logged("scan 1: it was given up, and its thread has come back")
            .is_empty()
    );

    // Then the thread comes back. Nothing of it is used: the history
    // and the notes are what they were, to the byte, and the log says
    // that it came.
    let before = files_of(&service.state);
    held.goes_on_for_good();
    assert_eq!(
        at_last_logged(
            &service,
            "scan 1: it was given up, and its thread has come back"
        ),
        "scan 1: it was given up, and its thread has come back now from where it waited. \
         Nothing of it is used: its end is written, and it changes nothing. No thread of a \
         scan that was given up is left behind"
    );
    service.is_idle();
    assert_eq!(files_of(&service.state), before);
    assert_eq!(service.logged("scan 1: finished").len(), 0);
    assert_eq!(service.logged("scan 1: stopped").len(), 0);
    assert_eq!(service.history().scans.len(), 2);

    // The next night the schedule has its scan, like any other.
    service.minutes_pass_until("2026-12-25 03:00");
    service.is_idle();
    assert_eq!(
        service.runs_of(1).last,
        Some(finished("2026-12-25 03:00", "2026-12-25 03:00"))
    );
}

/// The watch counts looks, and not the time between them. A computer
/// that sleeps makes no look, and the first look after it wakes is
/// one: a scan that waited for five looks before the night has waited
/// for six after it, and is not given up for the hours in between.
#[test]
fn a_scan_is_not_given_up_for_the_time_that_the_computer_slept() {
    let (scanner, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    service.stands_still(1);
    // Six looks, five of which found that it had not moved.
    service.minutes_pass_until("2026-12-24 03:06");

    // The computer sleeps for eight hours, and looks again.
    service.clock.turn_to("2026-12-24 11:06");
    service.server.look_at_the_clock();
    assert_eq!(
        service.logged("schedules: this look at the clock comes"),
        [
            "schedules: this look at the clock comes 28800 s after the one before it, as after \
             a sleep of the computer; nothing is done about a schedule for 3 minutes"
        ]
    );
    assert!(service.logged("scan 1: given up").is_empty());
    assert!(service.runs_of(1).running);
    // For the three minutes after it nothing is done about a schedule,
    // and the watch counts none of those looks. With the look that
    // ends the wait it counts on from five: the scan is given up at
    // the twenty-fifth look from that one, and not before.
    service.minutes_pass_until("2026-12-24 11:08");
    assert!(service.logged("scan 1: given up").is_empty());
    let when = service.looks_until_it_gives_up(1, "2026-12-24 11:33");
    assert_eq!(service.logged("scan 1: given up").len(), 1);
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["last"]["ended"]["at"],
        json!(in_utc(&when))
    );
    held.goes_on();
    at_last_logged(
        &service,
        "scan 1: it was given up, and its thread has come back",
    );
}

/// A scan can wait before it has read anything: where the service asks
/// which drives there are, and where it opens a place. A scan that is
/// given up there is given up like any other, and when its thread
/// comes back it writes nothing: not that the scan started, and not
/// what became of its places.
#[test]
fn a_scan_that_waits_before_its_first_file_is_given_up_too() {
    for waits_at in ["the drives", "a place"] {
        let service = Service::new();
        let (_keep, dir) = folder();
        let games = a_folder(&dir, "games");
        tree(&games, 2, 1);
        // A second place, which is gone when the scan starts: something
        // that a scan says of its places once they are opened.
        let gone = a_folder(&dir, "gone");
        let (waits, held) = a_wait();
        let what = if waits_at == "the drives" {
            service
                .system
                .has_the_drives(vec![service.system.place_at(&games)]);
            service.system.waits_before_it_names_the_drives(waits);
            ToScan::Everything
        } else {
            service
                .system
                .waits_where_it_is_opened_to_be_listed("games", waits);
            folders(&[&games, &gone])
        };
        // Setting the schedule opens the place once, where a place is
        // named: let that one go.
        let setting = std::thread::scope(|scope| {
            let set = scope.spawn(|| {
                service
                    .administrator()
                    .schedule(Days::Daily, at("03:00"), what)
            });
            if waits_at == "a place" {
                held.has_come();
                held.goes_on();
            }
            set.join().unwrap()
        });
        setting.unwrap();
        fs::remove_dir(&gone).unwrap();
        service.has_waited();
        service.minutes_pass_until("2026-12-24 03:00");
        held.has_come();
        // Nothing of this scan moves but its one thread, which waits:
        // the count is exact. The first look after its start has no
        // look before it, and the thirtieth after that one gives it
        // up: not the twenty-ninth.
        service.minutes_pass_until("2026-12-24 03:30");
        assert!(service.logged("scan 1: given up").is_empty(), "{waits_at}");
        // The end of this one cannot be written to the notes when it
        // is given up, where it waits for the drives.
        let in_the_way = service.state.join(format!("{SERVED_FILE}.new"));
        if waits_at == "the drives" {
            fs::create_dir(&in_the_way).unwrap();
        }
        service.minutes_pass_until("2026-12-24 03:31");
        assert_eq!(
            service.logged("scan 1: given up"),
            [
                "scan 1: given up as a scan that does not move: 30 looks at the clock in a \
                 row found it where the look before had left it. Its threads were told to \
                 stop. It had read 0 files and reported 0. It was at no file when it stopped \
                 moving"
            ],
            "{waits_at}"
        );
        if waits_at == "the drives" {
            // It is kept, and written at the look after the notes can
            // be written again. Every caller is told how the scan
            // ended in the meantime.
            let kept = service.logged("scan 1: its end could not be written");
            assert_eq!(kept.len(), 1, "{:#?}", lines(&service.log));
            assert!(
                kept[0].ends_with("). It is kept, and written at a later look at the clock"),
                "{kept:?}"
            );
            assert_eq!(
                on_disk(&service.state, SERVED_FILE)["of"][0]["last"]["ended"],
                json!(null)
            );
            assert_eq!(service.runs_of(1).last.unwrap().how, Some(RunEnd::GivenUp));
            fs::remove_dir(&in_the_way).unwrap();
            service.minutes_pass_one_by_one_until("2026-12-24 03:32");
            assert_eq!(service.logged("scan 1: its end is in").len(), 1);
        }
        assert_eq!(
            on_disk(&service.state, SERVED_FILE)["of"][0]["last"]["ended"]["how"],
            json!("given_up"),
            "{waits_at}"
        );
        // Where it waited before it had written that it started, the
        // history has its end and no start.
        let told = service.history();
        assert_eq!(told.scans.len(), 1, "{waits_at}: {told:#?}");
        assert_eq!(told.scans[0].ending, Ending::Failed, "{waits_at}");
        assert_eq!(
            told.scans[0].start.is_some(),
            waits_at == "a place",
            "{waits_at}"
        );
        let before = files_of(&service.state);
        let log_before = lines(&service.log).len();
        held.goes_on();
        at_last_logged(
            &service,
            "scan 1: it was given up, and its thread has come back",
        );
        service.is_idle();
        // It wrote nothing, and said nothing but that it came back:
        // not what became of the place that is gone either.
        assert_eq!(files_of(&service.state), before, "{waits_at}");
        assert_eq!(
            lines(&service.log).len(),
            log_before + 1,
            "{waits_at}: {:#?}",
            lines(&service.log)
        );
    }
}

/// When a scan on a schedule has read what it reads, the folders of
/// the list are asked about once more, and that asks the system as the
/// scan did. A scan that waits there is watched like one that waits at
/// a file: it is given up, and when its thread comes back nothing is
/// changed by what it was told, the list included.
#[test]
fn a_scan_that_waits_where_the_list_is_looked_at_after_it_is_given_up_too() {
    let (scanner_1, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 0);
    let left_out = a_folder(&games, "left out");
    let mut admin = service.administrator();
    admin.exclude(text(&left_out)).unwrap();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    // The scan has started, and leaves the folder out. From here the
    // folder waits where it is opened at its place, which is what the
    // look at the list after the scan does.
    let (waits, at_the_list) = a_wait();
    service.system.waits_where_it_is_opened("left out", waits);
    held.goes_on();
    at_the_list.has_come();
    // While it waits, the folder goes: a look that came back would
    // take its entry out of the list.
    fs::remove_dir(&left_out).unwrap();

    // The scan has read its files, and nothing of it moves any more.
    // The first look after its start has no look before it, and the
    // thirtieth after that one gives it up.
    service.minutes_pass_until("2026-12-24 03:30");
    assert!(service.logged("scan 1: given up").is_empty());
    service.minutes_pass_until("2026-12-24 03:31");
    assert_eq!(
        service.logged("scan 1: given up"),
        [
            "scan 1: given up as a scan that does not move: 30 looks at the clock in a row \
             found it where the look before had left it. Its threads were told to stop. It \
             had read 2 files and reported 0. It was at no file when it stopped moving"
        ]
    );
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["last"]["ended"]["how"],
        json!("given_up")
    );
    let told = service.history();
    assert_eq!(told.scans.len(), 1, "{told:#?}");
    assert_eq!(told.scans[0].ending, Ending::Failed);
    assert_eq!(service.server.jobs().scheduled(), None);

    let before = files_of(&service.state);
    let log_before = lines(&service.log).len();
    at_the_list.goes_on_for_good();
    at_last_logged(
        &service,
        "scan 1: it was given up, and its thread has come back",
    );
    service.is_idle();
    // What it was told about the list is not used: the entry is
    // there, no file of the state has changed, and nothing was said
    // but that it came back.
    assert_eq!(files_of(&service.state), before);
    assert_eq!(
        lines(&service.log).len(),
        log_before + 1,
        "{:#?}",
        lines(&service.log)
    );
    assert_eq!(admin.status().unwrap().exclusions, Some(1));
}

/// A scan that was given up, and whose thread a fault then ends where
/// it waited, takes nothing with it. By then what the looks keep is
/// about the next scan, which runs: that one goes on as the scan that
/// runs, and is not found as a scan without an end. The scan that was
/// given up gets no second end, and its thread is counted out of those
/// that are left behind.
#[test]
fn a_fault_that_ends_the_thread_of_a_scan_that_was_given_up_changes_nothing() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (scanner, at_a_file) = a_scanner_that_waits_at_the_files_of("other");
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 1, 0);
    let other = a_folder(&dir, "other");
    tree(&other, 2, 0);
    // The first scan waits where it opens its place. When the test
    // lets it go on from there, it fails, if the test has said so.
    let (waits, at_its_place) = a_wait();
    let fails = Arc::new(AtomicBool::new(false));
    service
        .system
        .waits_where_it_is_opened_to_be_listed("games", {
            let fails = Arc::clone(&fails);
            move || {
                waits();
                assert!(
                    !fails.load(Ordering::SeqCst),
                    "the stand-in fails here, as the test told it to"
                );
            }
        });
    // Setting the schedule opens the place once: let that one go.
    std::thread::scope(|scope| {
        let set = scope.spawn(|| {
            service
                .administrator()
                .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        });
        at_its_place.has_come();
        at_its_place.goes_on();
        set.join().unwrap()
    })
    .unwrap();
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:40"), folders(&[&other]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    at_its_place.has_come();
    service.minutes_pass_until("2026-12-24 03:31");
    assert_eq!(service.logged("scan 1: given up").len(), 1);

    // The second schedule's scan starts, and waits at a file.
    service.minutes_pass_until("2026-12-24 03:40");
    at_a_file.has_come();
    assert_eq!(admin.status().unwrap().jobs, [2]);
    assert!(service.runs_of(2).running);
    let told_before = service.history();
    let state_before = files_of(&service.state);

    // Now the thread of the first scan comes back, and a fault ends it.
    fails.store(true, Ordering::SeqCst);
    at_its_place.goes_on();
    let gone = at_last_logged(
        &service,
        "scan 1: it was given up, and its thread was ended by a fault",
    );
    assert!(
        gone.ends_with("No thread of a scan that was given up is left behind"),
        "{gone}"
    );
    // The scan that runs is the scan that runs, the first one has the
    // one end that it had, and nothing was written.
    assert_eq!(admin.status().unwrap().jobs, [2]);
    assert!(service.runs_of(2).running);
    assert_eq!(service.history(), told_before);
    assert_eq!(files_of(&service.state), state_before);
    assert!(
        service
            .logged("schedules: the thread that runs scans on a schedule was ended")
            .is_empty()
    );
    // The looks that come find it running, and start nothing beside
    // it.
    service.minutes_pass_until("2026-12-24 03:45");
    assert!(
        no_end_lines(&service).is_empty(),
        "{:#?}",
        lines(&service.log)
    );
    assert!(service.logged("scan 3").is_empty());
    assert_eq!(admin.status().unwrap().jobs, [2]);

    at_a_file.goes_on_for_good();
    service.is_idle();
    let told = service.history();
    assert_eq!(told.scans.len(), 2, "{told:#?}");
    assert_eq!(told.scans[0].ending, Ending::Failed);
    assert!(
        told.scans[0]
            .end
            .as_ref()
            .unwrap()
            .why
            .as_deref()
            .unwrap()
            .starts_with("it was given up"),
        "{told:#?}"
    );
    assert_eq!(told.scans[1].ending, Ending::Finished);
    assert_eq!(service.runs_of(2).last.unwrap().how, Some(RunEnd::Finished));
}

/// A fault that ends the thread of a scan on a schedule while the scan
/// is that thread's own ends the scan and no more. The line about it
/// in the history gets an end that says so, its place among the scans
/// is free, and the log says that the thread is gone.
#[test]
fn a_fault_in_the_thread_of_a_scan_on_a_schedule_ends_that_scan_and_no_more() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 0);
    // The scan waits where it opens its place. When the test lets it
    // go on from there, it fails, if the test has said so.
    let (waits, at_its_place) = a_wait();
    let fails = Arc::new(AtomicBool::new(false));
    service
        .system
        .waits_where_it_is_opened_to_be_listed("games", {
            let fails = Arc::clone(&fails);
            move || {
                waits();
                assert!(
                    !fails.load(Ordering::SeqCst),
                    "the stand-in fails here, as the test told it to"
                );
            }
        });
    // Setting the schedule opens the place once: let that one go.
    std::thread::scope(|scope| {
        let set = scope.spawn(|| {
            service
                .administrator()
                .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        });
        at_its_place.has_come();
        at_its_place.goes_on();
        set.join().unwrap()
    })
    .unwrap();
    let mut admin = service.administrator();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    at_its_place.has_come();
    assert_eq!(admin.status().unwrap().jobs, [1]);

    fails.store(true, Ordering::SeqCst);
    at_its_place.goes_on();
    at_last_logged(
        &service,
        "schedules: the thread that runs scans on a schedule was ended by a fault in the service",
    );
    fails.store(false, Ordering::SeqCst);

    // The scan has its end in the history, which says what ended it,
    // and its place among the scans is free. Nothing was given up, so
    // no thread is counted as left behind.
    assert_eq!(admin.status().unwrap().jobs, [0u64; 0]);
    let told = service.history();
    assert_eq!(told.scans.len(), 1, "{told:#?}");
    assert_eq!(told.scans[0].ending, Ending::Failed);
    assert_eq!(
        told.scans[0].end.as_ref().unwrap().why.as_deref(),
        Some("the scan was cut off by a fault in the service")
    );
    assert!(service.logged("scan 1: it was given up").is_empty());

    // The notes have its start and no end. The next look finds it as
    // a scan without an end, and runs it once more.
    service.server.look_at_the_clock();
    at_its_place.has_come();
    assert_eq!(
        no_end_lines(&service).len(),
        1,
        "{:#?}",
        lines(&service.log)
    );
    assert_eq!(admin.status().unwrap().jobs, [2]);
    at_its_place.goes_on();
    service.is_idle();
    let told = service.history();
    assert_eq!(told.scans.len(), 2, "{told:#?}");
    assert_eq!(told.scans[0].ending, Ending::Failed);
    assert_eq!(told.scans[1].ending, Ending::Finished);
    assert_eq!(service.runs_of(1).last.unwrap().how, Some(RunEnd::Finished));
    // A scan that asked nobody who signed a file says nothing of it.
    assert!(
        !lines(&service.log)
            .iter()
            .any(|line| line.contains("the check of who signed a file")),
        "{:#?}",
        lines(&service.log)
    );
}

/// A scan is watched also when no schedule is left. One whose schedule
/// was taken back runs on to its end, and it can wait in a call like
/// any other: it is given up then, and is not shown as a scan that
/// runs for as long as the service does.
#[test]
fn a_scan_whose_schedule_was_taken_back_is_watched_all_the_same() {
    let (scanner, held) = a_scanner_that_waits_at_the_files_of("games");
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 1, 0);
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    service.stands_still(1);
    // The one schedule that there is, is taken back.
    let taken_back = admin.unschedule(1).unwrap();
    assert!(taken_back.schedules.is_empty());
    assert_eq!(admin.status().unwrap().jobs, [1]);

    service.looks_until_it_gives_up(1, "2026-12-24 03:31");
    assert_eq!(service.logged("scan 1: given up").len(), 1);
    assert_eq!(admin.status().unwrap().jobs, [0u64; 0]);
    assert!(service.server.jobs().wait_until_idle(Duration::ZERO));
    let told = service.history();
    assert_eq!(told.scans.len(), 1, "{told:#?}");
    assert_eq!(told.scans[0].ending, Ending::Failed);
    // Nothing is remembered about a schedule that is not there.
    assert_eq!(on_disk(&service.state, SERVED_FILE)["of"], json!([]));
    held.goes_on_for_good();
    at_last_logged(
        &service,
        "scan 1: it was given up, and its thread has come back",
    );
}

/// A scan that is given up keeps what it had come to: the files that
/// it had read, and what it had found in them, are in the line about
/// its end, which is all that anybody gets of such a scan.
#[test]
fn a_scan_that_is_given_up_keeps_what_it_had_found() {
    // The first place is read to its end, and the scan does not come
    // back from a file in the second.
    let (scanner, held) = a_scanner_that_waits_at_the_files_of("held");
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let found = a_folder(&dir, "first");
    tree(&found, 2, 1);
    let waits = a_folder(&dir, "held");
    tree(&waits, 1, 0);
    // And a third place, which is gone when the scan starts.
    let gone = a_folder(&dir, "gone");
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&found, &waits, &gone]))
        .unwrap();
    fs::remove_dir(&gone).unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    service.stands_still(1);
    // A scan says how many files it has read a few times a second.
    std::thread::sleep(Duration::from_millis(600));
    let when = service.looks_until_it_gives_up(1, "2026-12-24 03:31");
    let given_up = service.logged("scan 1: given up");
    assert!(
        given_up[0].contains(" It had read 3 files and reported 1. It was at "),
        "{given_up:?}"
    );
    let told = service.history();
    let end = told.scans[0].end.as_ref().unwrap();
    assert_eq!((end.files, end.detected), (3, 1), "{end:#?}");
    // The place that it had not scanned is counted with its end.
    assert_eq!(end.places_not_scanned, 1, "{end:#?}");
    assert_eq!(end.found.len(), 1, "{end:#?}");
    assert!(end.found[0].path.ends_with("00000.bin"), "{end:#?}");
    assert_eq!(end.found[0].name, "Test.Service");
    assert_eq!(end.found_more, 0);
    // It had read something, so it is no scan that scanned nothing.
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["last"]["ended"],
        json!({
            "at": in_utc(&when),
            "how": "given_up",
            "not_scanned": 1,
            "nothing_scanned": false
        })
    );
    assert_eq!(
        service.user().status().unwrap().scheduled[0]
            .runs
            .last
            .as_ref()
            .unwrap()
            .not_scanned,
        1
    );
    held.goes_on_for_good();
    at_last_logged(
        &service,
        "scan 1: it was given up, and its thread has come back",
    );
}

/// Notes that a newer Warden wrote are not written over, by a scan on
/// a schedule or by anything else of this program, and that does not
/// change while the service runs. No scan on a schedule starts, none
/// is counted as one that did not start, and every caller is told why
/// there is none.
#[test]
fn notes_that_a_newer_warden_wrote_are_left_as_they_are_and_no_scan_starts() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.server.stop();
    let file = service.state.join(SERVED_FILE);
    let mut notes = on_disk(&service.state, SERVED_FILE);
    notes["layout"] = json!(99);
    fs::write(&file, serde_json::to_string_pretty(&notes).unwrap()).unwrap();
    let there = fs::read(&file).unwrap();
    service.started_again();
    service.looks_from_its_start_until("2026-12-24 03:10");
    service.is_idle();
    assert!(service.logged("scan ").is_empty());
    assert_eq!(fs::read(&file).unwrap(), there);
    let none = "no scan on a schedule starts: the service's notes on its schedules were \
                written by a newer Warden, and this one does not write over them";
    let mut a_user = service.user();
    assert_eq!(a_user.status().unwrap().notes, [none]);
    assert_eq!(a_user.schedules().unwrap().notes, [none]);
    // Nothing was tried, so nothing is said to have been tried.
    assert!(
        service
            .logged("schedules: the service's notes on its schedules could not be written")
            .is_empty()
    );
    assert!(service.logged("schedules: the scan of number 1").is_empty());
}

/// The end of a scan that could not be written when the scan ended is
/// written to the scan that it is the end of, and to nothing else. If
/// its schedule was taken back before the notes could be written
/// again, nothing is remembered about that scan any more, and the end
/// is dropped: the log says so, once.
#[test]
fn an_end_that_was_kept_for_a_schedule_that_was_taken_back_is_dropped() {
    let (scanner_1, held) = a_scanner_that_waits();
    let service = Service::scanning_with(scanner_1);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    admin
        .schedule(Days::Daily, at("05:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    let in_the_way = service.state.join(format!("{SERVED_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();
    held.goes_on();
    service.is_idle();
    assert_eq!(
        service.logged("scan 1: its end could not be written").len(),
        1
    );

    // The notes can be written again, and the schedule is taken back
    // before the next look: what was remembered about it goes with it.
    fs::remove_dir(&in_the_way).unwrap();
    admin.unschedule(1).unwrap();
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    service.minutes_pass_one_by_one_until("2026-12-24 03:05");
    assert_eq!(
        service.logged("scan 1: its end, which could not be written"),
        [
            "scan 1: its end, which could not be written to the service's notes when it \
             ended, is about no scan that they remember any more"
        ]
    );
    assert!(service.logged("scan 1: its end is in").is_empty());
    // The other schedule's notes are what they were, and whoever looks
    // after the computer has nothing more to be told.
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["of"][0]["id"], json!(2));
    assert_eq!(notes["of"][0]["last"], json!(null));
    assert_eq!(admin.schedules().unwrap().notes, [""; 0]);
}

/// A scan whose start is written down and that gets no place among the
/// scans, because the service is on its way out at that moment, is
/// written down as stopped with the service: it is, and without that
/// it would read as a scan under which the service ended, and count
/// towards a day without scans. It is run once more when the service
/// has started again.
#[test]
fn a_scan_that_gets_no_place_because_the_service_is_on_its_way_out_is_stopped_with_it() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 02:59");
    // The registry of scans takes none from here on, as it does when
    // the service is told to stop, and the service has not said yet
    // that it is stopping: the moment between the two.
    service.server.jobs().close();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();
    assert!(service.logged("scan ").is_empty());
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(
        notes["of"][0],
        json!({
            "id": 1,
            "moment": "2026-12-24 03:00",
            "scans": 1,
            "last": {
                "started": "2026-12-24T03:00:00Z",
                "ended": {
                    "at": "2026-12-24T03:00:00Z",
                    "how": "with_the_service",
                    "not_scanned": 0,
                    "nothing_scanned": true
                },
                "cut_off": null
            },
            "without_end": 0,
            "rests_until": null,
            "all_scanned": null
        })
    );

    service.started_again();
    service.looks_from_its_start_until("2026-12-24 03:03");
    service.is_idle();
    assert!(no_end_lines(&service).is_empty());
    assert_eq!(
        service.logged("scan 1: started"),
        [
            "scan 1: started by schedule 1 for 2026-12-24 03:00 once more (the scan before it \
             was stopped with the service), 1 place, with the service's own rights"
        ]
    );
    assert_eq!(on_disk(&service.state, SERVED_FILE)["no_end"], json!([]));
}

/// No more than two scans that were given up are left behind. After
/// the second, no scan on a schedule starts until one of them comes
/// back or the service is started anew, and every caller is told: a
/// service that left a thread behind every night would run out of
/// something.
#[test]
fn no_more_than_two_scans_that_were_given_up_are_left_behind() {
    let (scanner, held) = a_scanner_that_waits_at_every_file();
    let service = Service::scanning_with(scanner);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 2, 1);
    let mut admin = service.administrator();
    for time in ["03:00", "03:10", "03:20"] {
        admin
            .schedule(Days::Daily, at(time), folders(&[&games]))
            .unwrap();
    }
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    held.has_come();
    service.stands_still(1);
    let first = service.looks_until_it_gives_up(1, "2026-12-24 03:31");
    // The second schedule's scan starts at the next look, and waits at
    // its first file as the first did.
    let started = the_minute_after(&first);
    service.minutes_pass_until(&started);
    held.has_come();
    service.stands_still(2);
    assert_eq!(service.logged("scan 2: started by schedule 2").len(), 1);
    assert_eq!(service.user().status().unwrap().notes, [""; 0]);
    // Thirty-one looks after the one that started it, at the earliest.
    let mut at_the_earliest = started.clone();
    for _ in 0..31 {
        at_the_earliest = the_minute_after(&at_the_earliest);
    }
    service.looks_until_it_gives_up(2, &at_the_earliest);
    assert_eq!(
        service.logged("schedules: 2 scans that were given up"),
        [
            "schedules: 2 scans that were given up have not come back, and each holds a \
             thread of the service where it waits. No scan on a schedule starts until one of \
             them comes back, or the service or the computer is started anew"
        ]
    );
    // The third schedule is due, and gets no scan.
    service.minutes_pass_until("2026-12-24 04:40");
    service.is_idle();
    assert!(service.logged("scan 3").is_empty());
    let none = "no scan on a schedule starts at present: 2 such scans were given up as scans \
                that did not move, and have not come back from where they wait. Scans start \
                again when one of them comes back, or when the service or the computer is \
                started anew";
    let mut a_user = service.user();
    assert_eq!(a_user.status().unwrap().notes, [none]);
    assert_eq!(a_user.schedules().unwrap().notes, [none]);
    assert_eq!(service.runs_of(3).last, None);

    // They come back, and the third has its scan at the next look.
    held.goes_on_for_good();
    let until = Instant::now() + PATIENCE;
    while service
        .logged("scan ")
        .iter()
        .filter(|line| line.contains("its thread has come back"))
        .count()
        < 2
    {
        assert!(Instant::now() < until, "{:#?}", lines(&service.log));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(a_user.status().unwrap().notes, [""; 0]);
    service.minutes_pass_until("2026-12-24 04:41");
    service.is_idle();
    assert_eq!(
        service.logged("scan 3: started"),
        [
            "scan 3: started by schedule 3 for 2026-12-24 03:20, 1 place, with the service's \
             own rights"
        ]
    );
    assert_eq!(
        service.runs_of(3).last,
        Some(finished("2026-12-24 04:41", "2026-12-24 04:41"))
    );
}

/// A file that is larger than a scan reads is passed over by a scan on
/// a schedule like by any other, and the scan goes on. Nobody is sent
/// its report, so the history has it among what the scan passed over,
/// and the entry does not read as clean.
#[test]
fn a_file_that_is_larger_than_a_scan_reads_is_in_the_history_of_a_scan_on_a_schedule() {
    let bounded = scanner().with_options(warden_engine::ScanOptions {
        threads: 1,
        max_file_bytes: 1000,
        ..warden_engine::ScanOptions::default()
    });
    let service = Service::scanning_with(bounded);
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    tree(&games, 3, 1);
    fs::write(games.join("image of a disk.bin"), vec![7u8; 1001]).unwrap();
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    service.has_waited();
    service.minutes_pass_until("2026-12-24 03:00");
    service.is_idle();
    let told = service.history();
    let end = told.scans[0].end.as_ref().unwrap();
    assert_eq!((end.files, end.detected), (4, 1), "{end:#?}");
    assert_eq!(end.passed_over.len(), 1, "{end:#?}");
    assert_eq!(
        (
            end.passed_over[0].why.as_str(),
            end.passed_over[0].folders,
            end.passed_over[0].count
        ),
        ("too_large_to_read", false, 1)
    );
    assert!(
        end.passed_over[0].paths[0].ends_with("image of a disk.bin"),
        "{end:#?}"
    );
    assert!(end.passed_something_over());
    let finished = service.logged("scan 1: finished");
    assert!(
        finished[0].contains(", passed over: 1 file that is larger than a scan reads"),
        "{finished:?}"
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

/// Which drives "everything" means is asked of the computer itself
/// when a scan starts, and every other test of it asks a stand-in.
/// Here Windows is asked: it names at least one drive, the one that
/// this test's folder is on is among them, each is the top of a
/// volume and can be opened to be listed, and each is written as a
/// drive. Nothing is read from any of them.
#[cfg(windows)]
#[test]
fn on_windows_everything_is_drives_that_windows_names_and_this_tests_own_is_among_them() {
    let system = warden_service::places::of_this_computer();
    let drives = system.drives().unwrap();
    let written: Vec<String> = drives.iter().map(|drive| system.written(drive)).collect();
    println!(
        "\"everything\" means {} here: {written:?}",
        if drives.len() == 1 {
            "1 drive".to_owned()
        } else {
            format!("{} drives", drives.len())
        }
    );
    assert!(!drives.is_empty());
    for (drive, written) in drives.iter().zip(&written) {
        // The top of a volume, which is a folder and can be listed.
        assert!(drive.names.is_empty(), "{drive:?}");
        system
            .open_to_list(drive)
            .unwrap_or_else(|why| panic!("{written} is not opened to be listed: {why:?}"));
        // Written as a letter, a colon and a backslash.
        let letters: Vec<char> = written.chars().collect();
        assert!(
            letters.len() == 3
                && letters[0].is_ascii_alphabetic()
                && letters[1] == ':'
                && letters[2] == '\\',
            "{written:?}"
        );
    }
    // No drive is there twice.
    let mut volumes: Vec<&str> = drives.iter().map(|drive| drive.volume.as_str()).collect();
    volumes.sort_unstable();
    volumes.dedup();
    assert_eq!(volumes.len(), drives.len(), "{written:?}");
    // The folder of this test is on one of them: a disk that is built
    // in, with a letter.
    let (_keep, dir) = folder();
    let here = system
        .place_of(&warden_service::places::open_to_ask(&dir).unwrap())
        .unwrap();
    assert!(
        drives.iter().any(|drive| drive.volume == here.volume),
        "{} is on none of {written:?}",
        dir.display()
    );
}
