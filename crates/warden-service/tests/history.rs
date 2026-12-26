//! The history of scans: what a scan leaves in it, who is told of which
//! scans, and what a caller is told when the history lacks something.
//!
//! The service's side is the real one, and the connection is two ends in
//! the same process, so these tests run the same way on every system. A
//! caller is who the test says it is. The lines, the cut of a full file
//! and the bounds of an answer are tested where they are made, in
//! `src/history.rs`; a scan that the end of the service's program cut
//! off is in `console.rs`, and the same with two real users of a Windows
//! and the installed service is in `installed.rs`.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use warden_engine::ScanReport;
use warden_ipc::{
    Asked, Client, ClientError, Ending, ErrorCode, History, PastScan, ReadAs, ScanEvent, Setting,
    memory,
};
use warden_service::QUARANTINE_USERS_FILE;
use warden_service::history::{ADMINISTRATORS_FILE, NAMED, USERS_FILE};
use warden_service::quarantine::FOLDER as QUARANTINE_FOLDER;
use warden_service::{Config, RECORD_FILE, ScansAs, kept_files};

use common::{
    Held, administrator, caller_from, connection_watched, folder, scanner, server, server_keeping,
    slow_scanner, text, tree, user,
};

/// Two users of the computer without an administrator's rights, and one
/// with them, by names as Windows writes users.
const ANN: &str = "S-1-5-21-7-7-7-1001";
const BEN: &str = "S-1-5-21-7-7-7-1002";
const ADMINISTRATOR: &str = "S-1-5-21-7-7-7-500";

/// Long enough for anything that should happen at once, on a machine
/// that is busy with other tests.
const SOON: Duration = Duration::from_secs(20);

/// What a caller without an administrator's rights is told when scans
/// may be missing from what it is shown.
const NOT_WHOLE: &str = "the history of scans is not whole: scans of yours may be missing from it";

/// A scan of `dir` for `client`, and its report.
fn scan(client: &mut Client<memory::Stream>, dir: &Path) -> ScanReport {
    let result = client.scan(vec![text(dir)], &mut |_| {}).unwrap();
    serde_json::from_value(result.report).unwrap()
}

/// The names in the folder of the state, sorted.
fn names(state: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        // Every service that keeps its state has these two as well:
        // the folder of its quarantine, and the record of what users
        // changed in it. `quarantine.rs` looks at them.
        .filter(|name| name != QUARANTINE_FOLDER && name != QUARANTINE_USERS_FILE)
        .collect();
    names.sort();
    names
}

fn lines(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().unwrap().clone()
}

/// The lines of a file of the history, each as JSON.
fn on_disk(state: &Path, name: &str) -> Vec<Value> {
    fs::read_to_string(state.join(name))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// A time as the history writes one.
fn time_of(text: &str) -> OffsetDateTime {
    OffsetDateTime::parse(text, &Rfc3339).unwrap_or_else(|_| panic!("not a time: {text:?}"))
}

/// Whether `name` is what an administrator is told a scan is called:
/// the moment at which the service started, and the number of the job.
fn is_the_name_of_job(name: &str, job: u64) -> bool {
    let Some((run, number)) = name.rsplit_once('-') else {
        return false;
    };
    let shape: String = run
        .chars()
        .map(|c| if c.is_ascii_digit() { '0' } else { c })
        .collect();
    shape == "00000000T000000.000Z" && number == job.to_string()
}

#[test]
fn a_scan_is_in_the_history_while_it_runs_and_when_it_has_ended() {
    let (_keep, state) = folder();
    let (_keep_dir, dir) = folder();
    tree(&dir, 30, 12);
    let (server, log) = server_keeping(
        slow_scanner(Duration::from_millis(20)),
        Config::installed(),
        &state,
    );
    let (mut ann, ann_service) = caller_from(&server, user(ANN));
    let (mut watcher, watcher_service) = caller_from(&server, user(ANN));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    // Nothing was scanned: nothing is in the history, and no file of it
    // is there.
    assert_eq!(ann.history(0).unwrap(), History::default());
    assert_eq!(
        admin.history(0).unwrap(),
        History {
            of_everybody: true,
            ..History::default()
        }
    );
    assert_eq!(names(&state), [RECORD_FILE]);

    let before = OffsetDateTime::now_utc() - time::Duration::seconds(2);
    let root = text(&dir);
    let scanning = thread::spawn(move || {
        let report = scan(&mut ann, &dir);
        (ann, report)
    });

    // While it runs, it is there as one that runs: with what was asked
    // for and how, and without anything about an end.
    let started = Instant::now();
    let running = loop {
        let history = watcher.history(0).unwrap();
        if let [scan] = history.scans.as_slice() {
            assert_eq!(history.omitted, 0);
            assert_eq!(history.notes, Vec::<String>::new());
            break scan.clone();
        }
        assert!(started.elapsed() < SOON, "the scan never showed up");
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(running.ending, Ending::Running);
    assert_eq!((running.who.as_str(), running.administrator), (ANN, false));
    assert_eq!(running.ended, "");
    assert_eq!(running.end, None);
    let start = running.start.clone().unwrap();
    assert_eq!(start.asked, Asked::User);
    assert_eq!(start.read_as, ReadAs::Caller);
    assert!(start.archives);
    assert_eq!((start.roots.as_slice(), start.roots_more), (&[root][..], 0));
    // A user is not told what the scan is called: the numbers count up
    // for everybody.
    assert_eq!(running.scan, "");
    // The line is on the disk while the scan runs, alone.
    let on_the_disk = on_disk(&state, USERS_FILE);
    assert_eq!(on_the_disk.len(), 1);
    assert_eq!(on_the_disk[0]["v"], 1);
    assert_eq!(on_the_disk[0]["start"]["who"], ANN);
    assert_eq!(on_the_disk[0]["start"]["administrator"], false);

    let (mut ann, report) = scanning.join().unwrap();
    let after = OffsetDateTime::now_utc() + time::Duration::seconds(2);
    assert_eq!(report.stats.files_scanned, 42);
    assert_eq!(report.detections.len(), 12);

    // When the caller has its report, the scan is there as one that
    // ended, with the counts of the report and the first few files that
    // were reported.
    let history = ann.history(0).unwrap();
    let [ended] = history.scans.as_slice() else {
        panic!("{history:?}");
    };
    assert_eq!(ended.ending, Ending::Finished);
    assert_eq!(ended.start, running.start);
    assert_eq!(ended.started, running.started);
    let end = ended.end.clone().unwrap();
    assert_eq!((end.files, end.detected), (42, 12));
    assert_eq!(end.why, None);
    assert_eq!(
        end.milliseconds,
        u64::try_from(report.duration.as_millis()).unwrap()
    );
    assert_eq!(end.found.len(), NAMED);
    assert_eq!(end.found_more, 12 - NAMED as u64);
    for (found, detection) in end.found.iter().zip(&report.detections) {
        assert_eq!(found.path, text(&detection.path));
        assert_eq!(found.verdict, "malicious");
        assert_eq!(found.name, detection.findings[0].name);
        assert_eq!(found.name, "Test.Service");
    }
    // The times are of the scan.
    let (at_start, at_end) = (time_of(&ended.started), time_of(&ended.ended));
    assert!(before <= at_start && at_start <= at_end && at_end <= after);

    // An administrator is told of it too, by its name, which has the
    // number that the service's log calls the scan by.
    let seen = admin.history(0).unwrap();
    let [theirs] = seen.scans.as_slice() else {
        panic!("{seen:?}");
    };
    assert!(is_the_name_of_job(&theirs.scan, 1), "{}", theirs.scan);
    assert_eq!(
        PastScan {
            scan: String::new(),
            ..theirs.clone()
        },
        *ended
    );
    assert!(
        lines(&log)
            .iter()
            .any(|line| line.starts_with("scan 1: finished")),
        "{:?}",
        lines(&log)
    );

    // Two lines in the users' file, and no other file.
    let on_the_disk = on_disk(&state, USERS_FILE);
    assert_eq!(on_the_disk.len(), 2);
    assert_eq!(on_the_disk[0]["scan"], on_the_disk[1]["scan"]);
    assert_eq!(on_the_disk[1]["end"]["how"], "finished");
    assert_eq!(names(&state), [RECORD_FILE, USERS_FILE]);

    drop((ann, watcher, admin));
    for service in [ann_service, watcher_service, admin_service] {
        service.join().unwrap();
    }
}

#[test]
fn a_caller_is_told_of_its_own_scans_and_an_administrator_of_everybodys() {
    let (_keep, state) = folder();
    let (_keep_dir, dir) = folder();
    tree(&dir, 3, 1);
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut ann, ann_service) = caller_from(&server, user(ANN));
    let (mut ben, ben_service) = caller_from(&server, user(BEN));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    // Ann once more, with an administrator's rights: the same user to
    // the system, and not the same caller to the history.
    let (mut ann_with_rights, rights_service) = caller_from(&server, administrator(ANN));

    // Jobs 1 to 7: Ann, Ben, Ben, the administrator, Ann, Ben, and Ann
    // with the rights.
    scan(&mut ann, &dir);
    scan(&mut ben, &dir);
    scan(&mut ben, &dir);
    scan(&mut admin, &dir);
    scan(&mut ann, &dir);
    scan(&mut ben, &dir);
    scan(&mut ann_with_rights, &dir);

    // Each user is told of the scans that the same user asked for
    // without the rights, and of nothing else: not that there are
    // others, and not how many.
    let hers = ann.history(0).unwrap();
    assert_eq!(hers.scans.len(), 2);
    assert_eq!((hers.omitted, hers.notes.len()), (0, 0));
    let his = ben.history(0).unwrap();
    assert_eq!(his.scans.len(), 3);
    assert_eq!((his.omitted, his.notes.len()), (0, 0));
    // And the answer says that these are the caller's own.
    assert!(!hers.of_everybody && !his.of_everybody);
    for (scans, who) in [(&hers.scans, ANN), (&his.scans, BEN)] {
        for scan in scans {
            assert_eq!((scan.who.as_str(), scan.administrator), (who, false));
            assert_eq!(scan.scan, "");
            assert_eq!(scan.ending, Ending::Finished);
        }
    }
    // What is left out of an answer is counted among the caller's own.
    let newest = ben.history(2).unwrap();
    assert_eq!(newest.scans, his.scans[1..]);
    assert_eq!(newest.omitted, 1);

    // A caller with the rights is told of all of them, in the order in
    // which they ran, with who asked for each and how.
    let all = admin.history(0).unwrap();
    assert!(all.of_everybody);
    assert_eq!((all.omitted, all.notes.len()), (0, 0));
    let told: Vec<(&str, bool)> = all
        .scans
        .iter()
        .map(|scan| (scan.who.as_str(), scan.administrator))
        .collect();
    assert_eq!(
        told,
        [
            (ANN, false),
            (BEN, false),
            (BEN, false),
            (ADMINISTRATOR, true),
            (ANN, false),
            (BEN, false),
            (ANN, true),
        ]
    );
    for (scan, job) in all.scans.iter().zip(1..) {
        assert!(is_the_name_of_job(&scan.scan, job), "{}", scan.scan);
    }
    // Ann with the rights is told the same, and Ann without them is not
    // told of the scan that she asked for with them.
    assert_eq!(ann_with_rights.history(0).unwrap(), all);
    let last_three = ann_with_rights.history(3).unwrap();
    assert_eq!(last_three.scans, all.scans[4..]);
    assert_eq!(last_three.omitted, 4);

    // The scans that were asked for with the rights are in a file of
    // their own, and nothing in the users' file is about them.
    let users = fs::read_to_string(state.join(USERS_FILE)).unwrap();
    assert_eq!(users.lines().count(), 10);
    assert!(!users.contains(ADMINISTRATOR));
    assert_eq!(on_disk(&state, ADMINISTRATORS_FILE).len(), 4);
    assert_eq!(
        names(&state),
        [RECORD_FILE, ADMINISTRATORS_FILE, USERS_FILE]
    );

    drop((ann, ben, admin, ann_with_rights));
    for service in [ann_service, ben_service, admin_service, rights_service] {
        service.join().unwrap();
    }

    // A service that is started again on the same folder has them all,
    // and its own scans come after them.
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    assert_eq!(admin.history(0).unwrap(), all);
    scan(&mut admin, &dir);
    let now = admin.history(0).unwrap();
    assert_eq!(now.scans[..7], all.scans[..]);
    assert_eq!(now.scans.len(), 8);
    // The numbers begin again with every run, and the names do not come
    // again: they begin with the moment at which the service started.
    assert!(is_the_name_of_job(&now.scans[7].scan, 1));
    assert_ne!(now.scans[7].scan, now.scans[0].scan);
    drop(admin);
    admin_service.join().unwrap();
}

#[test]
fn how_a_scan_ended_is_in_the_history() {
    let (_keep, state) = folder();
    let (_keep_dir, dir) = folder();
    tree(&dir, 400, 0);
    // A service in a terminal: it reads with its own rights, and its
    // user sets it.
    let config = Config {
        scans_as: ScansAs::Itself,
        ..Config::default()
    };
    let (server, log) = server_keeping(slow_scanner(Duration::from_millis(10)), config, &state);
    let (mut ann, ann_service) = caller_from(&server, user(ANN));

    // A scan that is stopped: the caller asks for that once the scan
    // has read a few files.
    let (mut other, other_service) = caller_from(&server, user(ANN));
    let mut job = None;
    let mut asked = false;
    let stopped = ann
        .scan(vec![text(&dir)], &mut |event| match event {
            ScanEvent::Accepted { job: number } => job = Some(number),
            ScanEvent::Progress(_) if !asked => {
                asked = true;
                assert!(other.cancel(job.unwrap()).unwrap());
            }
            _ => {}
        })
        .unwrap();
    let stopped: ScanReport = serde_json::from_value(stopped.report).unwrap();
    assert!(stopped.cancelled);
    assert!(stopped.stats.files_scanned < 400);

    // A scan of something that is not there: it got its number, and the
    // engine found out.
    let missing = text(&dir.join("not-there"));
    let refused = ann.scan(vec![missing.clone()], &mut |_| {}).unwrap_err();
    assert_eq!(refused.code(), Some(ErrorCode::NotFound));

    // A scan with archives switched off, and one that runs to its end.
    ann.set(Setting::Archives(false)).unwrap();
    let (_keep_small, small) = folder();
    tree(&small, 2, 0);
    scan(&mut ann, &small);

    let history = ann.history(0).unwrap();
    let endings: Vec<Ending> = history.scans.iter().map(|scan| scan.ending).collect();
    assert_eq!(endings, [Ending::Stopped, Ending::Failed, Ending::Finished]);
    // The stopped one has what it had read until then.
    let end = history.scans[0].end.clone().unwrap();
    assert_eq!(end.files, stopped.stats.files_scanned);
    assert_eq!(end.why, None);
    // The failed one says why, in the words that its caller was told,
    // and what was asked for.
    let failed = &history.scans[1];
    let end = failed.end.clone().unwrap();
    let ClientError::Service { message, .. } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(end.why.as_deref(), Some(message.as_str()));
    assert_eq!((end.files, end.detected, end.found.len()), (0, 0, 0));
    assert_eq!(failed.start.clone().unwrap().roots, [missing]);
    // How each one read, and whether it looked inside archives, is what
    // was so when it started.
    let starts: Vec<(ReadAs, bool)> = history
        .scans
        .iter()
        .map(|scan| {
            let start = scan.start.clone().unwrap();
            (start.read_as, start.archives)
        })
        .collect();
    assert_eq!(
        starts,
        [
            (ReadAs::Service, true),
            (ReadAs::Service, true),
            (ReadAs::Service, false),
        ]
    );
    assert!(
        !lines(&log).iter().any(|line| line.contains("history")),
        "{:?}",
        lines(&log)
    );

    drop((ann, other));
    ann_service.join().unwrap();
    other_service.join().unwrap();
}

/// Whether `piece`, which the service is about to write, is the message
/// that tells a caller that its scan began.
fn says_that_a_scan_began(piece: &[u8]) -> bool {
    let word = br#""type":"accepted""#;
    piece.windows(word.len()).any(|part| part == word)
}

#[test]
fn the_line_about_a_start_is_on_the_disk_before_the_caller_is_told_that_the_scan_began() {
    let (_keep, state) = folder();
    let (_keep_dir, dir) = folder();
    tree(&dir, 2, 0);
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    // What the users' file of the history held at the moment the
    // service said that the scan began.
    let seen = Arc::new(Mutex::new(None));
    let (near, service) = {
        let seen = Arc::clone(&seen);
        let file = state.join(USERS_FILE);
        connection_watched(&server, user(ANN), move |piece| {
            if says_that_a_scan_began(piece) {
                *seen.lock().unwrap() = Some(fs::read_to_string(&file).unwrap_or_default());
            }
            Ok(())
        })
    };
    let mut ann = Client::connect(near, "test").unwrap();
    scan(&mut ann, &dir);

    let seen = seen.lock().unwrap().clone().expect("the scan began");
    let lines: Vec<Value> = seen
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 1, "{seen}");
    assert_eq!(lines[0]["start"]["who"], ANN);
    assert_eq!(lines[0]["start"]["roots"][0], text(&dir));
    // A whole line, with its end: a scan that the end of the service
    // cuts off from here on is in the history as one that did not
    // finish.
    assert!(seen.ends_with('\n'));

    drop(ann);
    service.join().unwrap();
}

#[test]
fn a_scan_whose_caller_is_gone_before_it_began_is_in_the_history_as_stopped() {
    let (_keep, state) = folder();
    let (_keep_dir, dir) = folder();
    tree(&dir, 2, 0);
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    // A caller whose connection fails at the moment the service wants
    // to say that the scan began.
    let (near, service) = connection_watched(&server, user(ANN), |piece| {
        if says_that_a_scan_began(piece) {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        } else {
            Ok(())
        }
    });
    let mut gone = Client::connect(near, "test").unwrap();
    assert!(gone.scan(vec![text(&dir)], &mut |_| {}).is_err());
    service.join().unwrap();

    // The scan had its number and its line in the history by then. It
    // is not left there as one that runs: it has an end, which says
    // what became of it.
    let (mut ann, ann_service) = caller_from(&server, user(ANN));
    let history = ann.history(0).unwrap();
    let [scan] = history.scans.as_slice() else {
        panic!("{history:?}");
    };
    assert_eq!(scan.ending, Ending::Stopped);
    let end = scan.end.clone().unwrap();
    assert_eq!(
        end.why.as_deref(),
        Some("its caller was gone before it began")
    );
    assert_eq!((end.files, end.detected), (0, 0));
    // Nothing runs, and the scan is counted as one that ended.
    let status = ann.status().unwrap();
    assert_eq!((status.jobs.len(), status.scans_finished), (0, 1));
    assert!(
        lines(&log)
            .iter()
            .any(|line| line == "scan 1: not begun, its caller was gone"),
        "{:?}",
        lines(&log)
    );

    drop(ann);
    ann_service.join().unwrap();
}

#[test]
fn a_service_that_is_told_to_stop_has_written_how_its_scans_ended_before_it_goes() {
    let (_keep, state) = folder();
    let (_keep_dir, dir) = folder();
    tree(&dir, 400, 0);
    let (server, _log) = server_keeping(
        slow_scanner(Duration::from_millis(10)),
        Config::installed(),
        &state,
    );
    let (mut ann, ann_service) = caller_from(&server, user(ANN));
    let (events, told) = mpsc::channel();
    let root = text(&dir);
    let scanning = thread::spawn(move || {
        ann.scan(vec![root], &mut |event| {
            if let ScanEvent::Accepted { .. } = event {
                let _ = events.send(());
            }
        })
    });
    told.recv_timeout(SOON).unwrap();

    // The service is told to stop, as Windows tells it. Whoever serves
    // then waits until no scan runs, and for nothing else: when that
    // wait is over, the program may end.
    server.stop();
    assert!(server.jobs().wait_until_idle(SOON));
    // At that moment the line about the scan's end is in its file. A
    // scan that was stopped in good order is not left to read as one
    // that the end of the service cut off.
    let on_the_disk = on_disk(&state, USERS_FILE);
    assert_eq!(on_the_disk.len(), 2, "{on_the_disk:?}");
    assert_eq!(on_the_disk[1]["end"]["how"], "stopped");

    let result = scanning.join().unwrap().unwrap();
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(report.cancelled);
    assert!(report.stats.files_scanned < 400);
    assert_eq!(on_the_disk[1]["end"]["files"], report.stats.files_scanned);
    ann_service.join().unwrap();
}

#[test]
fn a_service_without_a_folder_keeps_no_history_and_says_so() {
    let (_keep_dir, dir) = folder();
    tree(&dir, 2, 1);
    let server = server(scanner(), Config::installed());
    let (mut ann, ann_service) = caller_from(&server, user(ANN));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    // A scan runs as ever.
    assert_eq!(scan(&mut ann, &dir).detections.len(), 1);
    // Whoever asks for the history is told that there is none, which is
    // not the same as one in which nothing happened.
    for client in [&mut ann, &mut admin] {
        match client.history(0) {
            Err(ClientError::Service { code, message }) => {
                assert_eq!(code, ErrorCode::Unavailable);
                assert!(message.contains("keeps no history of scans"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        // Nothing about it with the status: there is nothing that
        // somebody would have to see to.
        assert_eq!(client.status().unwrap().notes, Vec::<String>::new());
    }

    drop((ann, admin));
    ann_service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn a_file_that_cannot_be_opened_costs_no_scan_and_is_tried_again_with_the_next() {
    let (_keep, state) = folder();
    let (_keep_dir, dir) = folder();
    tree(&dir, 2, 1);
    // Another program holds the users' file when the service starts.
    let holder = Held::at(&state.join(USERS_FILE));
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut ann, ann_service) = caller_from(&server, user(ANN));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    // That is said at the start, and with the status: to an
    // administrator with the file and the reason, to a user in general
    // words.
    let not_opened = |notes: &[String]| {
        notes.iter().any(|note| {
            note.starts_with(
                "the file scans-users.jsonl of the history of scans could not be opened (",
            ) && note.ends_with(
                "It is tried again with every scan, and until it opens, scans leave no line \
                 there",
            )
        })
    };
    assert!(
        lines(&log)
            .iter()
            .any(|line| line.starts_with("history: the file scans-users.jsonl")),
        "{:?}",
        lines(&log)
    );
    assert!(not_opened(&admin.status().unwrap().notes));
    assert_eq!(ann.status().unwrap().notes, [NOT_WHOLE]);

    // The scan runs all the same, and its caller has the whole report.
    let report = scan(&mut ann, &dir);
    assert_eq!(report.detections.len(), 1);
    assert_eq!(
        lines(&log)
            .iter()
            .filter(|line| line.starts_with("scan 1: its ")
                && line.contains(" could not be written to the history: "))
            .count(),
        2,
        "{:?}",
        lines(&log)
    );
    // It is not in the history, and the history says that it lacks
    // something: an empty list alone would read as "nothing was
    // scanned".
    let hers = ann.history(0).unwrap();
    assert_eq!(hers.scans.len(), 0);
    assert_eq!(hers.notes, [NOT_WHOLE]);
    let theirs = admin.history(0).unwrap();
    assert!(not_opened(&theirs.notes), "{:?}", theirs.notes);
    assert!(
        theirs.notes.contains(
            &"2 lines since the service started could not be written to scans-users.jsonl, of \
              the history of scans"
                .to_owned()
        ),
        "{:?}",
        theirs.notes
    );
    // The administrators' file is not touched by any of this.
    scan(&mut admin, &dir);
    assert_eq!(admin.history(0).unwrap().scans.len(), 1);

    // The other program lets go: the next scan is written down, after a
    // line that says how many are missing before it.
    drop(holder);
    scan(&mut ann, &dir);
    let hers = ann.history(0).unwrap();
    assert_eq!(hers.scans.len(), 1);
    assert_eq!(hers.scans[0].ending, Ending::Finished);
    assert_eq!(hers.notes, [NOT_WHOLE]);
    let on_the_disk = on_disk(&state, USERS_FILE);
    assert_eq!(on_the_disk.len(), 3);
    assert_eq!(on_the_disk[0]["gap"]["lines"], 2);
    let theirs = admin.history(0).unwrap();
    assert!(!not_opened(&theirs.notes), "{:?}", theirs.notes);
    assert!(
        theirs.notes.contains(
            &"scans-users.jsonl, of the history of scans, says that 2 lines could not be \
              written to it"
                .to_owned()
        ),
        "{:?}",
        theirs.notes
    );
    assert_eq!(theirs.scans.len(), 2);

    drop((ann, admin));
    ann_service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn a_full_file_is_cut_and_the_callers_are_told() {
    let (_keep, state) = folder();
    let (_keep_dir, dir) = folder();
    tree(&dir, 1, 0);
    // A file of the history that holds a dozen scans or so.
    let config = Config {
        history_bytes: 4096,
        ..Config::installed()
    };
    let (server, _log) = server_keeping(scanner(), config, &state);
    let (mut ann, ann_service) = caller_from(&server, user(ANN));
    let (mut ben, ben_service) = caller_from(&server, user(BEN));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    // Ann scans twice, and then Ben scans until the file has been cut
    // more than once.
    scan(&mut ann, &dir);
    scan(&mut ann, &dir);
    let mut cuts = 0;
    let mut size = 0;
    for _ in 0..60 {
        scan(&mut ben, &dir);
        let now = fs::metadata(state.join(USERS_FILE)).unwrap().len();
        assert!(now <= 4096, "{now}");
        if now < size {
            cuts += 1;
        }
        size = now;
    }
    assert!(cuts >= 3, "{cuts}");

    // Ann's two are still there: Ben's many did not push them out.
    let hers = ann.history(0).unwrap();
    assert_eq!(hers.scans.len(), 2);
    assert_eq!(
        hers.notes,
        ["older scans are no longer in the history: it keeps the newest"]
    );
    // Ben has his newest, and is told the same. Neither is told a
    // number.
    let his = ben.history(0).unwrap();
    assert!(his.scans.len() < 60 && !his.scans.is_empty());
    assert_eq!(his.notes, hers.notes);
    // An administrator is told how many went, and when the file was
    // last cut.
    let all = admin.history(0).unwrap();
    assert_eq!(all.scans.len(), hers.scans.len() + his.scans.len());
    let gone = 62 - all.scans.len();
    let [note] = all.notes.as_slice() else {
        panic!("{:?}", all.notes);
    };
    let expected = format!(
        "{gone} older scans are no longer in scans-users.jsonl, of the history of scans, which \
         was last cut at "
    );
    assert!(note.starts_with(&expected), "{note}");
    time_of(&note[expected.len()..]);
    // Nothing but the file is left of the cuts.
    assert_eq!(names(&state), [RECORD_FILE, USERS_FILE]);

    drop((ann, ben, admin));
    for service in [ann_service, ben_service, admin_service] {
        service.join().unwrap();
    }
}

#[test]
fn the_files_of_the_history_are_all_named_for_whoever_removes_the_state() {
    let (_keep, state) = folder();
    let (_keep_dir, dir) = folder();
    tree(&dir, 1, 0);
    {
        let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
        let (mut ann, ann_service) = caller_from(&server, user(ANN));
        let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
        scan(&mut ann, &dir);
        scan(&mut admin, &dir);
        drop((ann, admin));
        ann_service.join().unwrap();
        admin_service.join().unwrap();
    }
    // What the end of the program in the middle of a cut leaves, and a
    // file that an earlier start put aside.
    fs::write(state.join(format!("{USERS_FILE}.new")), "half").unwrap();
    fs::write(state.join(format!("{ADMINISTRATORS_FILE}.new")), "half").unwrap();
    fs::write(state.join(format!("{USERS_FILE}.broken-1")), "").unwrap();
    fs::write(state.join(format!("{ADMINISTRATORS_FILE}.broken-3")), "").unwrap();
    assert_eq!(
        names(&state),
        [
            RECORD_FILE.to_owned(),
            ADMINISTRATORS_FILE.to_owned(),
            format!("{ADMINISTRATORS_FILE}.broken-3"),
            format!("{ADMINISTRATORS_FILE}.new"),
            USERS_FILE.to_owned(),
            format!("{USERS_FILE}.broken-1"),
            format!("{USERS_FILE}.new"),
        ]
    );

    // A service that starts on this says which files were put aside, to
    // administrators, until they are gone.
    {
        let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
        let (mut ann, ann_service) = caller_from(&server, user(ANN));
        let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
        let notes = admin.status().unwrap().notes;
        for name in [
            format!("{USERS_FILE}.broken-1"),
            format!("{ADMINISTRATORS_FILE}.broken-3"),
        ] {
            let expected = format!(
                "a file of the history of scans that could not be used was put aside as \
                 {name}: the scans in it are not shown, and this is said until an \
                 administrator has removed it"
            );
            assert!(notes.contains(&expected), "{notes:?}");
        }
        assert_eq!(admin.history(0).unwrap().notes, notes);
        // The user whose scans are shown as before is told nothing.
        assert_eq!(ann.status().unwrap().notes, Vec::<String>::new());
        let hers = ann.history(0).unwrap();
        assert_eq!((hers.scans.len(), hers.notes.len()), (1, 0));
        drop((ann, admin));
        ann_service.join().unwrap();
        admin_service.join().unwrap();
    }

    for file in kept_files(&state) {
        match fs::remove_file(&file) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("{}: {error}", file.display()),
        }
    }
    assert_eq!(names(&state), Vec::<String>::new());
}
