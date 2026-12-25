//! `warden-service run --console`, the program, with a caller in the
//! test's own process.
//!
//! The service is started the way a person starts it in a terminal,
//! listens at an endpoint of the test's own, and is ended when the test
//! is. It changes nothing on the machine. The scans are over harmless
//! files that a throwaway signature database names.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use warden_engine::ScanReport;
use warden_ipc::{
    Client, ClientError, Ending, ErrorCode, ReadAs, ScanEvent, Setting, Settings, Stream,
};

use common::{
    TestEndpoint, database_bytes, endpoint, folder, large_empty_file, quiet_folder, text, tree,
};

const SOON: Duration = Duration::from_secs(60);

fn program() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_warden-service"));
    // The developer's own settings stay out of the tests.
    command
        .env_remove("WARDEN_SIGDB")
        .env_remove("WARDEN_RULES")
        .env_remove("WARDEN_ENDPOINT")
        .stdin(Stdio::null());
    command
}

/// The service as a program of its own, until the test ends.
struct Service {
    child: Child,
    at: TestEndpoint,
    /// What the program wrote to its error stream, line by line.
    said: mpsc::Receiver<String>,
}

/// Starts the service with `arguments` after `run --console --endpoint
/// <one of the test's own>`, and waits until it takes callers.
fn start(arguments: &[&str], database: Option<&Path>) -> Service {
    let at = endpoint();
    let mut command = program();
    command
        .args(["run", "--console", "--endpoint", &at.name])
        .args(arguments)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(database) = database {
        command.arg("--sigdb").arg(database);
    }
    let mut child = command.spawn().unwrap();

    let (lines, said) = mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });

    // The program says on its standard output when it listens.
    let (first, announced) = mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let _ = first.send(line);
        // Keep the pipe open and empty for as long as the program lives.
        let mut rest = Vec::new();
        let _ = reader.read_to_end(&mut rest);
    });
    let mut service = Service { child, at, said };
    match announced.recv_timeout(SOON) {
        Ok(line) if line.starts_with("listening at ") => {
            assert_eq!(
                line.trim_end(),
                format!("listening at {}", service.at.endpoint)
            );
        }
        other => {
            let _ = service.child.kill();
            panic!(
                "the service did not say that it listens: {other:?}, and on its error stream: {:?}",
                service.said.try_iter().collect::<Vec<_>>()
            );
        }
    }
    service
}

impl Service {
    fn caller(&self) -> Client<Stream> {
        Client::connect(self.at.endpoint.connect().unwrap(), "test").unwrap()
    }

    /// What the program has written to its error stream up to now, and
    /// for a moment longer.
    fn said_so_far(&self) -> Vec<String> {
        let mut lines = Vec::new();
        while let Ok(line) = self.said.recv_timeout(Duration::from_millis(300)) {
            lines.push(line);
        }
        lines
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn database_file(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("test.wdb");
    std::fs::write(&path, database_bytes()).unwrap();
    path
}

#[test]
fn without_console_it_says_how_it_can_be_run() {
    let output = program().arg("run").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("--console"), "{said}");
    assert!(output.stdout.is_empty());
}

#[test]
fn started_by_hand_the_way_windows_starts_it_it_says_so_and_ends() {
    // `warden-service service` is how Windows' service manager starts
    // the installed service. Started by anybody else it has no manager
    // to answer to: it says what it is for and ends, having listened
    // nowhere.
    let output = program().arg("service").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("service manager"), "{said}");
    assert!(said.contains("--console"), "{said}");
    assert!(output.stdout.is_empty());
}

#[test]
fn an_endpoint_that_is_no_endpoint_is_an_error() {
    #[cfg(windows)]
    let bad = r"\\elsewhere\pipe\warden";
    #[cfg(unix)]
    let bad = "";
    let output = program()
        .args(["run", "--console", "--endpoint", bad])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[test]
fn what_was_set_outlasts_the_program_when_it_is_given_a_folder() {
    let (_keep, dir) = folder();
    // A folder that is not there yet, and neither is the one above it.
    let state = dir.join("kept").join("by warden");
    let state_text = text(&state);
    {
        let service = start(&["--state", &state_text], None);
        let mut caller = service.caller();
        assert_eq!(caller.settings().unwrap(), (Settings::default(), vec![]));
        // Whoever started the program in a terminal may set it.
        assert_eq!(
            caller.set(Setting::Archives(false)).unwrap().0,
            Settings {
                archives: false,
                ..Settings::default()
            }
        );
        // The program is ended here without a word, as a failure ends
        // it. What it answered was on the disk before it answered.
    }
    // The folder that the program made is the user's alone, where the
    // system has that to say when a folder is made.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&state).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{mode:o}");
    }

    let service = start(&["--state", &state_text], None);
    let mut caller = service.caller();
    assert_eq!(
        caller.settings().unwrap(),
        (
            Settings {
                archives: false,
                ..Settings::default()
            },
            vec![]
        )
    );
    let record = caller.changes(0).unwrap();
    assert_eq!(record.changes.len(), 1);
    assert_eq!(record.changes[0].what, "settings.archives");
    assert_eq!(record.notes, Vec::<String>::new());
    // The terminal has what is not the default, from the start.
    let said = service.said_so_far();
    assert!(
        said.iter()
            .any(|line| line == "settings: archives are not unpacked"),
        "{said:?}"
    );
}

#[test]
fn without_a_folder_the_program_keeps_nothing_and_says_so_to_whoever_sets_it() {
    let service = start(&[], None);
    let mut caller = service.caller();
    assert_eq!(caller.settings().unwrap(), (Settings::default(), vec![]));
    match caller.set(Setting::Archives(false)) {
        Err(ClientError::Service { code, message }) => {
            assert_eq!(code, ErrorCode::Unavailable);
            assert!(
                message.contains("without a folder for its state"),
                "{message}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(caller.settings().unwrap().0, Settings::default());
}

#[test]
fn a_folder_for_the_state_that_cannot_be_one_is_an_error_at_the_start() {
    let (_keep, dir) = folder();
    let in_the_way = dir.join("a file");
    std::fs::write(&in_the_way, "not a folder").unwrap();
    let at = endpoint();
    for state in [in_the_way.clone(), in_the_way.join("below")] {
        let output = program()
            .args(["run", "--console", "--endpoint", &at.name, "--state"])
            .arg(&state)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        // It did not say that it listens, and it does not.
        assert!(output.stdout.is_empty());
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("the folder for the state"), "{said}");
        assert!(at.endpoint.connect().is_err());
    }
    assert_eq!(
        std::fs::read_to_string(&in_the_way).unwrap(),
        "not a folder"
    );
}

#[test]
fn a_scan_through_the_program_finds_what_is_there() {
    let (_keep, dir) = folder();
    let tree_dir = dir.join("tree");
    tree(&tree_dir, 300, 6);
    let database = database_file(&dir);
    // Every layer is on, as a person would start it.
    let service = start(&["--offline"], Some(&database));

    let mut client = service.caller();
    let mut progress = 0;
    let mut live = 0;
    let result = client
        .scan(vec![text(&tree_dir)], &mut |event| match event {
            ScanEvent::Progress(_) => progress += 1,
            ScanEvent::Detection(_) => live += 1,
            ScanEvent::Accepted { .. } => {}
        })
        .unwrap();
    assert!(progress >= 1);
    assert_eq!(live, 6);
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(!report.cancelled);
    assert_eq!(report.stats.files_scanned, 306);
    assert_eq!(report.detections.len(), 6);
    // The layers of `warden scan`, in its order.
    let layers: Vec<&str> = report.detectors.iter().map(|d| d.id.as_ref()).collect();
    assert_eq!(layers, ["hash", "yara", "heuristic"]);

    let status = client.status().unwrap();
    assert_eq!(status.scans_finished, 1);
    assert!(status.jobs.is_empty());

    // The program says in its own terminal what it does, by numbers and
    // without the names of what it was asked to scan.
    let said = service.said_so_far();
    assert!(
        said.iter().any(|line| line == "scan 1: started, 1 path"),
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|line| line.starts_with("scan 1: finished, 306 files, 6 detected")),
        "{said:?}"
    );
    assert!(!said.iter().any(|line| line.contains("tree")), "{said:?}");
}

#[test]
fn a_scan_of_a_file_that_would_take_minutes_is_cancelled_within_a_second() {
    // Four gigabytes that were never written, hashed in pieces. Left
    // alone, that takes the program minutes in a test build.
    let (_keep, dir) = quiet_folder();
    large_empty_file(&dir.join("large.bin"), 4 << 30);
    // Hashes only, so that the file is read in pieces from its first
    // byte, and each piece is a place to stop.
    let service = start(&["--no-yara", "--no-heuristics", "--no-archives"], None);
    let mut scanning = service.caller();
    let mut other = service.caller();

    let (events, told) = mpsc::channel();
    let root = text(&dir);
    let scan = thread::spawn(move || {
        let result = scanning.scan(vec![root], &mut |event| {
            let _ = events.send(match event {
                ScanEvent::Accepted { job } => Some(job),
                _ => None,
            });
        });
        (result, Instant::now())
    });
    let job = told.recv_timeout(SOON).unwrap().unwrap();
    assert_eq!(other.status().unwrap().jobs, [job]);

    // While it reads, it says how it is going: twice at least, in the
    // time it takes to say it five times.
    thread::sleep(Duration::from_millis(500));
    let progress = told.try_iter().count();
    assert!(progress >= 2, "{progress} messages in half a second");

    let asked = Instant::now();
    assert!(other.cancel(job).unwrap());
    let (result, ended) = scan.join().unwrap();
    let took = ended.duration_since(asked);
    println!("the scan of a file of 4 GiB ended {took:?} after it was cancelled");
    assert!(took < Duration::from_secs(1), "{took:?}");

    let report: ScanReport = serde_json::from_value(result.unwrap().report).unwrap();
    assert!(report.cancelled);
    assert_eq!(report.stats.files_scanned, 0);
    assert!(other.status().unwrap().jobs.is_empty());
}

#[test]
fn a_scan_that_the_end_of_the_program_cut_off_is_in_the_history_as_one_that_did_not_finish() {
    // A file that takes the program minutes to read, so that the scan
    // runs for as long as the test wants it to.
    let (_keep, dir) = quiet_folder();
    large_empty_file(&dir.join("large.bin"), 4 << 30);
    let (_keep_small, small) = folder();
    tree(&small, 2, 0);
    let (_keep_state, kept) = folder();
    let state = text(&kept.join("state"));
    let arguments = [
        "--no-yara",
        "--no-heuristics",
        "--no-archives",
        "--state",
        &state,
    ];
    let root = text(&dir);
    {
        let service = start(&arguments, None);
        let mut scanning = service.caller();
        let mut other = service.caller();

        let (events, told) = mpsc::channel();
        let asked = root.clone();
        let scan = thread::spawn(move || {
            scanning.scan(vec![asked], &mut |event| {
                if let ScanEvent::Accepted { job } = event {
                    let _ = events.send(job);
                }
            })
        });
        told.recv_timeout(SOON).unwrap();
        // The line about its start is in the history before the caller
        // is told that the scan began.
        let history = other.history(0).unwrap();
        let [running] = history.scans.as_slice() else {
            panic!("{history:?}");
        };
        assert_eq!(running.ending, Ending::Running);

        // The program is ended here without a word, in the middle of
        // the scan, as a failure ends it. Nobody writes a line about
        // that.
        drop(service);
        assert!(scan.join().unwrap().is_err());
    }

    // The next program that is started on the folder has the scan as
    // one that did not finish, with what was asked for and how, and
    // without anything about an end.
    let service = start(&arguments, None);
    let mut caller = service.caller();
    let who = caller.status().unwrap().caller.unwrap();
    let history = caller.history(0).unwrap();
    let [cut_off] = history.scans.as_slice() else {
        panic!("{history:?}");
    };
    assert_eq!(cut_off.ending, Ending::Unfinished);
    assert_eq!(
        (cut_off.who.as_str(), cut_off.administrator),
        (who.user.as_str(), who.administrator)
    );
    assert!(!cut_off.started.is_empty());
    assert_eq!(cut_off.ended, "");
    assert_eq!(cut_off.end, None);
    let start = cut_off.start.clone().unwrap();
    assert_eq!(start.roots, [root]);
    // A program in a terminal reads with its own rights, and this one
    // was started without the unpacking of archives.
    assert_eq!((start.read_as, start.archives), (ReadAs::Service, false));
    // Nothing is missing from the history, and it says nothing.
    assert_eq!((history.omitted, history.notes.len()), (0, 0));

    // A scan of this run comes after it.
    let result = caller.scan(vec![text(&small)], &mut |_| {}).unwrap();
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.files_scanned, 2);
    let history = caller.history(0).unwrap();
    let endings: Vec<Ending> = history.scans.iter().map(|scan| scan.ending).collect();
    assert_eq!(endings, [Ending::Unfinished, Ending::Finished]);
    assert_eq!(history.scans[0], *cut_off);
    assert_eq!(history.scans[1].end.clone().unwrap().files, 2);
}

#[test]
fn a_second_program_at_the_same_endpoint_does_not_start() {
    let service = start(&["--no-yara", "--no-heuristics"], None);
    let output = program()
        .args(["run", "--console", "--endpoint", &service.at.name])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("cannot listen at"), "{said}");
    assert!(said.contains("already"), "{said}");
    // It never said that it listens.
    assert!(output.stdout.is_empty());

    // The first is still there.
    assert!(service.caller().status().unwrap().jobs.is_empty());
}

#[test]
fn a_caller_that_is_gone_does_not_take_the_program_with_it() {
    let (_keep, dir) = quiet_folder();
    large_empty_file(&dir.join("large.bin"), 4 << 30);
    let service = start(&["--no-yara", "--no-heuristics", "--no-archives"], None);

    // A caller starts a scan that would take minutes, and vanishes.
    {
        let mut leaving = service.caller();
        let (accepted, told) = mpsc::channel();
        let root = text(&dir);
        thread::spawn(move || {
            let _ = leaving.scan(vec![root], &mut |event| {
                if matches!(event, ScanEvent::Accepted { .. }) {
                    // From here the caller is of no more use: its thread
                    // ends, and the connection with it.
                    let _ = accepted.send(());
                    panic_quietly();
                }
            });
        });
        told.recv_timeout(SOON).unwrap();
    }

    // The service notices, stops the scan, and goes on answering.
    let mut other = service.caller();
    let started = Instant::now();
    loop {
        let status = other.status().unwrap();
        if status.jobs.is_empty() && status.scans_finished == 1 {
            break;
        }
        assert!(started.elapsed() < SOON, "{status:?}");
        thread::sleep(Duration::from_millis(20));
    }
    let took = started.elapsed();
    println!("the scan of a caller that vanished was over {took:?} later");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// Ends the thread it is called on without the usual message of a panic.
fn panic_quietly() -> ! {
    std::panic::resume_unwind(Box::new(()))
}

#[cfg(unix)]
#[test]
fn ctrl_c_stops_the_program_in_good_order() {
    let mut service = start(&["--no-yara", "--no-heuristics"], None);
    assert!(service.caller().status().unwrap().jobs.is_empty());
    assert!(service.at.endpoint.socket().exists());

    // What Ctrl-C in its terminal sends.
    let sent = Command::new("kill")
        .args(["-INT", &service.child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let started = Instant::now();
    let status = loop {
        if let Some(status) = service.child.try_wait().unwrap() {
            break status;
        }
        assert!(started.elapsed() < SOON, "the program did not end");
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0));
    let said = service.said_so_far();
    assert!(said.iter().any(|line| line == "Stopped."), "{said:?}");
    // It took its socket along.
    assert!(!service.at.endpoint.socket().exists());
}

/// What switches on the tests that wait for the real clock, and the
/// words that say so.
const WAITS_FOR_THE_CLOCK: (&str, &str) = ("WARDEN_SCHEDULE_TESTS", "wait-for-the-clock");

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
    use warden_ipc::{Days, TimeOfDay, ToScan};
    let mut date_served = |minute: u32| {
        let at = TimeOfDay::new(
            u8::try_from(minute / 60).unwrap(),
            u8::try_from(minute % 60).unwrap(),
        )
        .unwrap();
        let set = caller
            .schedule(Days::Daily, at, ToScan::Folders(vec![folder.to_owned()]))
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

/// The program looks at the computer's own clock once a minute, and a
/// schedule whose time has come gets its scan: after the three minutes
/// for which a service that has just started does nothing about a
/// schedule. The scan is the service's own, and every caller is told
/// that it ran and how it ended.
///
/// The test waits for the real clock for those three minutes, so it
/// runs where the environment says so, and says that it was not run
/// everywhere else.
#[test]
fn the_program_runs_a_schedule_by_the_computers_own_clock() {
    use warden_ipc::{Days, RunEnd, TimeOfDay, ToScan};

    let (switch, on) = WAITS_FOR_THE_CLOCK;
    if std::env::var(switch).as_deref() != Ok(on) {
        println!(
            "not run: this test waits for the computer's clock for more than three minutes. \
             {switch}={on} runs it"
        );
        return;
    }
    let (_keep, dir) = folder();
    let games = dir.join("games");
    tree(&games, 3, 1);
    let database = database_file(&dir);
    let state_text = text(&dir.join("state"));
    let started = Instant::now();
    let service = start(&["--state", &state_text], Some(&database));
    let mut caller = service.caller();

    // A schedule for the minute after next, by the service's own clock,
    // every day. It has not come today, so it counts as served up to
    // yesterday.
    let now = the_minute_by_the_services_clock(&mut caller, &text(&games));
    let then = (now + 2) % (24 * 60);
    let at = TimeOfDay::new(
        u8::try_from(then / 60).unwrap(),
        u8::try_from(then % 60).unwrap(),
    )
    .unwrap();
    let set = caller
        .schedule(Days::Daily, at, ToScan::Folders(vec![text(&games)]))
        .unwrap();
    let number = set.added.unwrap();
    println!(
        "the service's clock shows minute {now} of the day; schedule {number} is set for {at}"
    );

    // Its time comes within two minutes, while the service still does
    // nothing about a schedule. The scan is made up at the first look
    // after the wait.
    let ran = loop {
        assert!(
            started.elapsed() < Duration::from_secs(8 * 60),
            "no scan on the schedule after eight minutes; the service said: {:#?}",
            service.said_so_far()
        );
        thread::sleep(Duration::from_secs(5));
        let told = caller.schedules().unwrap();
        let runs = told
            .schedules
            .iter()
            .find(|schedule| schedule.id == number)
            .and_then(|schedule| schedule.runs.clone())
            .unwrap();
        if let Some(last) = runs.last.clone().filter(|last| last.ended.is_some()) {
            break (runs, last);
        }
    };
    let (runs, last) = ran;
    println!(
        "the scan started {} and ended {}, {:.0} s after the service was started",
        last.started,
        last.ended.clone().unwrap(),
        started.elapsed().as_secs_f64()
    );
    // Not before the wait was over.
    assert!(
        started.elapsed() >= Duration::from_secs(3 * 60),
        "the scan ran {:?} after the service was started",
        started.elapsed()
    );
    assert_eq!(last.how, Some(RunEnd::Finished));
    assert_eq!((last.not_scanned, last.nothing_scanned), (0, false));
    assert_eq!(runs.all_scanned, last.ended);
    assert!(!runs.running);
    // What it read and found is in the service's log, which the
    // terminal of whoever runs the service shows.
    let said = service.said_so_far();
    assert!(
        said.iter().any(|line| line
            .contains(&format!("scan 1: started by schedule {number} for "))
            && line.ends_with(", 1 place, with the service's own rights")),
        "{said:#?}"
    );
    assert!(
        said.iter()
            .any(|line| line.contains("scan 1: finished, 4 files, 1 detected, ")),
        "{said:#?}"
    );
    // Once: the next looks start nothing for the same moment.
    thread::sleep(Duration::from_secs(70));
    let again = caller.schedules().unwrap();
    let after = again
        .schedules
        .iter()
        .find(|schedule| schedule.id == number)
        .and_then(|schedule| schedule.runs.clone())
        .unwrap();
    assert_eq!(after.last, Some(last));
    assert!(
        !service
            .said_so_far()
            .iter()
            .any(|line| line.contains("scan 2")),
        "a second scan was started"
    );
}

/// Waits until the program has written a line to its error stream that
/// `is` the one, for no longer than `within`, and returns it.
fn says_at_last(service: &Service, within: Duration, is: impl Fn(&str) -> bool) -> String {
    let until = Instant::now() + within;
    let mut before = Vec::new();
    loop {
        let left = until.saturating_duration_since(Instant::now());
        match service.said.recv_timeout(left) {
            Ok(line) if is(&line) => return line,
            Ok(line) => before.push(line),
            Err(_) => panic!("the program did not say it within {within:?}; it said: {before:#?}"),
        }
    }
}

/// The service's program is ended from outside in the middle of a scan
/// on a schedule, twice, as a failure or a power cut ends it. Each time
/// the program that is started next finds the scan as one without an
/// end, at its first look after the three minutes for which it does
/// nothing about a schedule. The first time the scan is run once more.
/// The second time the schedule rests for a week, no scan on a
/// schedule starts for a day, and every caller is told both.
///
/// Like the test above, this one waits for the real clock: three times
/// three minutes.
#[test]
fn the_program_runs_a_scan_once_more_that_it_was_ended_under_and_then_rests_its_schedule() {
    use warden_ipc::{Days, TimeOfDay, ToScan};

    let (switch, on) = WAITS_FOR_THE_CLOCK;
    if std::env::var(switch).as_deref() != Ok(on) {
        println!(
            "not run: this test waits for the computer's clock for more than nine minutes. \
             {switch}={on} runs it"
        );
        return;
    }
    // A file that takes the program minutes to read, so that its scan
    // runs when the program is ended.
    let (_keep, dir) = quiet_folder();
    large_empty_file(&dir.join("large.bin"), 4 << 30);
    let (_keep_state, kept) = folder();
    let state = text(&kept.join("state"));
    let arguments = [
        "--no-yara",
        "--no-heuristics",
        "--no-archives",
        "--state",
        &state,
    ];
    let a_wait_and_a_look = Duration::from_secs(6 * 60);
    let started_by_a_schedule = |line: &str| line.starts_with("scan 1: started by schedule ");
    let without_an_end = |line: &str| line.contains(" has no end: the service ended under it. ");
    let tested = Instant::now();

    // The first program: a schedule for the minute after next, and the
    // scan that it starts when the wait is over.
    let number = {
        let service = start(&arguments, None);
        let mut caller = service.caller();
        let now = the_minute_by_the_services_clock(&mut caller, &text(&dir));
        let then = (now + 2) % (24 * 60);
        let at = TimeOfDay::new(
            u8::try_from(then / 60).unwrap(),
            u8::try_from(then % 60).unwrap(),
        )
        .unwrap();
        let number = caller
            .schedule(Days::Daily, at, ToScan::Folders(vec![text(&dir)]))
            .unwrap()
            .added
            .unwrap();
        let first = says_at_last(&service, a_wait_and_a_look, started_by_a_schedule);
        assert!(!first.contains("once more"), "{first}");
        println!("{:>4.0} s: {first}", tested.elapsed().as_secs_f64());
        // Ended here without a word, in the middle of the scan.
        drop(caller);
        drop(service);
        number
    };

    // The second program finds the scan, and runs it once more for the
    // same moment.
    {
        let service = start(&arguments, None);
        let found = says_at_last(&service, a_wait_and_a_look, without_an_end);
        println!("{:>4.0} s: {found}", tested.elapsed().as_secs_f64());
        assert!(
            found.starts_with(&format!(
                "schedules: the scan of number {number} that started "
            )) && found.contains(". It is run once more for "),
            "{found}"
        );
        let again = says_at_last(&service, Duration::from_secs(60), started_by_a_schedule);
        println!("{:>4.0} s: {again}", tested.elapsed().as_secs_f64());
        assert!(
            again.contains(" once more (the scan before it has no end), 1 place, "),
            "{again}"
        );
        let mut caller = service.caller();
        let told = caller.schedules().unwrap();
        let runs = told.schedules[0].runs.clone().unwrap();
        assert!(runs.running, "{runs:?}");
        assert_eq!(runs.rests_until, None);
        drop(caller);
        drop(service);
    }

    // The third finds that one too: the second in a row. The schedule
    // rests, and since the two were found within a day, no scan on a
    // schedule starts for a day.
    let service = start(&arguments, None);
    let found = says_at_last(&service, a_wait_and_a_look, without_an_end);
    println!("{:>4.0} s: {found}", tested.elapsed().as_secs_f64());
    assert!(
        found.contains(
            ". It is the second scan of that schedule in a row without an end: the schedule \
             rests until "
        ),
        "{found}"
    );
    let none = says_at_last(&service, Duration::from_secs(60), |line| {
        line.starts_with("schedules: two scans on a schedule had no end within a day")
    });
    println!("{:>4.0} s: {none}", tested.elapsed().as_secs_f64());
    let mut caller = service.caller();
    let told = caller.schedules().unwrap();
    let runs = told.schedules[0].runs.clone().unwrap();
    assert!(!runs.running, "{runs:?}");
    assert!(runs.rests_until.is_some(), "{runs:?}");
    let last = runs.last.unwrap();
    assert_eq!((last.ended, last.how), (None, None));
    assert!(
        told.notes.iter().any(
            |note| note.starts_with("no scan on a schedule starts until ")
                && note.ends_with(": the service ended under two such scans within a day")
        ),
        "{:?}",
        told.notes
    );
    assert_eq!(caller.status().unwrap().jobs, [0u64; 0]);
    // No scan was started by this program.
    let said = service.said_so_far();
    assert!(
        !said.iter().any(|line| line.starts_with("scan ")),
        "{said:#?}"
    );
}
