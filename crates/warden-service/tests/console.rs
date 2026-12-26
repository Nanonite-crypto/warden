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
            Settings { archives: false }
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
        (Settings { archives: false }, vec![])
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
