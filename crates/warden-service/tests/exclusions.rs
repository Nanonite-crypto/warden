//! The folders that scans through the service leave out: who names
//! them, what a scan makes of them, what the list says about each, and
//! what is still there after the service was stopped and started.
//!
//! The service's side is the real one, and the connection is two ends in
//! the same process. A caller is who the test says it is. Where a file
//! is, and which folder is at a place, are the answers of the computer
//! that the tests run on: Linux's own on Linux, and Windows' own on
//! Windows. Who else can write into a folder is the test's to say, as
//! are the answers that no real folder gives on demand. The same with
//! two real users of a Windows and the installed service is in
//! `installed.rs`.
//!
//! Nothing here is malware: see `common`.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use warden_engine::{LeftOut, ScanReport};
use warden_ipc::{By, Client, ClientError, ErrorCode, Exclusion, Stands, memory};
use warden_service::exclusions::MAX_FOLDERS;
use warden_service::places::Named;
use warden_service::{Config, Server, kept_files};

use common::{
    Asked, Counted, Lends, administrator, caller_from, caller_lending, folder, scanner,
    server_asking, server_that_has_not_looked, text, threat, tree, user,
};

/// The file of the list in the folder of the state.
const EXCLUSIONS_FILE: &str = "exclusions.json";

/// A user of the computer without an administrator's rights, and one
/// with them, by names as Windows writes users.
const USER: &str = "S-1-5-21-7-7-7-1001";
const ADMINISTRATOR: &str = "S-1-5-21-7-7-7-500";

/// What the stand-in says of a folder that every user can write into,
/// in the words of the system.
const EVERYBODY: &str = "every user of this computer can put files into it";

/// What the service calls the folder of the system itself.
const SYSTEMS_FOLDER: &str = if cfg!(windows) {
    "the folder of Windows itself"
} else {
    "the folder of the system itself"
};

/// The code and the words of a request that the service refused.
fn refusal<T>(answer: Result<T, ClientError>) -> (ErrorCode, String) {
    match answer {
        Err(ClientError::Service { code, message }) => (code, message),
        Err(other) => panic!("not a refusal by the service: {other}"),
        Ok(_) => panic!("the request was carried out"),
    }
}

/// A scan of `path` for `client`, and its report.
fn scan(client: &mut Client<memory::Stream>, path: &Path) -> ScanReport {
    let result = client.scan(vec![text(path)], &mut |_| {}).unwrap();
    serde_json::from_value(result.report).unwrap()
}

fn lines(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().unwrap().clone()
}

/// What the file of the list holds.
fn on_disk(state: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(state.join(EXCLUSIONS_FILE)).unwrap()).unwrap()
}

/// The names in the folder of the state, sorted.
fn names(state: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A service as it is installed for a whole computer, with a folder for
/// its state and the stand-in for the system's answers about folders.
struct Service {
    _keep: tempfile::TempDir,
    state: PathBuf,
    system: Arc<Asked>,
    server: Arc<Server>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Service {
    fn new() -> Self {
        Self::with(Config::installed())
    }

    fn with(config: Config) -> Self {
        let (keep, state) = folder();
        let system = Asked::new();
        let (server, log) = server_asking(scanner(), config, &state, system.clone());
        Self {
            _keep: keep,
            state,
            system,
            server,
            log,
        }
    }

    /// The same service after it was stopped and started: a new one
    /// with the same folder and the same stand-in.
    fn started_again(&mut self) {
        let (server, log) = server_asking(
            scanner(),
            Config::installed(),
            &self.state,
            self.system.clone(),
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
}

/// A folder with a threat in it, at `path`.
fn with_a_threat(path: &Path, number: u32) {
    fs::create_dir_all(path).unwrap();
    fs::write(path.join("threat.bin"), threat(number)).unwrap();
}

#[test]
fn a_service_without_a_folder_keeps_no_list() {
    let server = common::server(scanner(), Config::installed());
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
    let (_keep, dir) = folder();

    // The list is empty, and it stays empty: a folder that the next
    // start has forgotten would be worse than none.
    assert_eq!(admin.exclusions().unwrap().folders, []);
    let (code, message) = refusal(admin.exclude(text(&dir)));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(
        message.contains("without a folder for its state, so the exclusions cannot be changed"),
        "{message}"
    );
    // It says so before it opens anything: a path that is not there
    // gets the same answer, and not the one that says whether it is.
    let (code, message) = refusal(admin.exclude(text(&dir.join("not-there"))));
    assert_eq!(code, ErrorCode::Unavailable, "{message}");
    assert_eq!(refusal(admin.include(1)).0, ErrorCode::NotFound);
    assert_eq!(admin.exclusions().unwrap().folders, []);
    assert_eq!(admin.status().unwrap().exclusions, Some(0));

    drop(admin);
    service.join().unwrap();
}

#[test]
fn an_administrator_names_a_folder_and_every_scan_through_the_service_leaves_it_out() {
    let service = Service::new();
    let (_keep, dir) = folder();
    tree(&dir, 3, 2);
    let found = dir.join("found");
    let (mut admin, mut user_) = (service.administrator(), service.user());

    // Before: a scan reads everything, and finds the two.
    let before = scan(&mut user_, &dir);
    assert_eq!(before.stats.files_scanned, 5);
    assert_eq!(before.stats.detections, 2);
    assert!(before.left_out.is_empty());
    assert_eq!(user_.status().unwrap().exclusions, Some(0));

    let answer = admin.exclude(text(&found)).unwrap();
    assert_eq!(answer.added, Some(1));
    assert_eq!(answer.removed, None);
    assert_eq!(answer.notes, [""; 0]);
    let [entry] = answer.folders.as_slice() else {
        panic!("{:?}", answer.folders);
    };
    assert_eq!(entry.id, 1);
    assert_eq!(entry.written, text(&found));
    assert!(entry.place.ends_with("found"), "{}", entry.place);
    assert_eq!(entry.by, ADMINISTRATOR);
    assert!(entry.at.ends_with('Z'), "{}", entry.at);
    assert_eq!(entry.stands, Stands::LeftOut);
    assert_eq!(
        entry.notes,
        ["when it was named, there was no folder below it"]
    );
    // The same list for whoever asks for it next.
    assert_eq!(admin.exclusions().unwrap().folders, answer.folders);

    // Every scan through the service, the user's too: the folder is
    // named as left out, by the path that led there, and nothing in it
    // was read.
    let report = scan(&mut user_, &dir);
    assert!(report.detections.is_empty());
    assert_eq!(report.stats.files_scanned, 3);
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(report.stats.files_left_out, 0);
    assert_eq!(
        report.left_out,
        [LeftOut {
            path: found.clone(),
            folder: true,
            root: false
        }]
    );
    assert!(!report.nothing_was_scanned());
    // Asked for by name, by the one who set it: left out all the same,
    // and the report does not read like one of a scan that looked.
    let own = scan(&mut admin, &found);
    assert_eq!(own.stats.files_scanned, 0);
    assert!(own.is_clean());
    assert_eq!(
        own.left_out,
        [LeftOut {
            path: found.clone(),
            folder: true,
            root: true
        }]
    );
    assert!(own.nothing_was_scanned());
    // And a file in it, asked for by name.
    let one = scan(&mut user_, &found.join("00000.bin"));
    assert_eq!(one.stats.files_left_out, 1);
    assert!(one.left_out[0].root && !one.left_out[0].folder);
    assert!(one.nothing_was_scanned());

    // Every caller is told how many folders there are.
    assert_eq!(user_.status().unwrap().exclusions, Some(1));
    assert_eq!(admin.status().unwrap().exclusions, Some(1));

    // The history says how much each scan left out.
    let history = user_.history(0).unwrap();
    let ends: Vec<_> = history
        .scans
        .iter()
        .map(|scan| scan.end.clone().unwrap())
        .collect();
    assert_eq!(
        ends.iter()
            .map(|end| (
                end.files,
                end.detected,
                end.folders_left_out,
                end.files_left_out
            ))
            .collect::<Vec<_>>(),
        [(5, 2, 0, 0), (3, 0, 1, 0), (0, 0, 0, 1)]
    );
    assert!(!ends[1].nothing_was_scanned());
    assert!(ends[2].nothing_was_scanned());
    let everybodys = admin.history(0).unwrap();
    assert_eq!(everybodys.scans.len(), 4);
    assert!(
        everybodys.scans[2]
            .end
            .as_ref()
            .unwrap()
            .nothing_was_scanned()
    );

    // The record says who named it, as what, and where it is.
    let record = admin.changes(0).unwrap();
    let [added] = record.changes.as_slice() else {
        panic!("{:?}", record.changes);
    };
    assert_eq!(added.by, By::User);
    assert_eq!(added.who, ADMINISTRATOR);
    assert_eq!(added.what, "exclusions.added");
    assert_eq!(added.from, Value::Null);
    assert_eq!(added.to["id"], json!(1));
    assert_eq!(added.to["as"], json!(text(&found)));
    assert_eq!(added.to["place"], json!(entry.place));

    // And the log, for whoever looks after the computer.
    let log = lines(&service.log);
    for expected in [
        format!(
            "exclusions: number 1 added by {ADMINISTRATOR}: {}",
            entry.place
        ),
        "scan 2: started, 1 path, with the caller's rights, leaving out 1 folder".to_owned(),
        "scan 3: finished, 0 files, 0 detected".to_owned(),
    ] {
        assert!(
            log.iter().any(|line| line.starts_with(&expected)),
            "{expected}\n{log:#?}"
        );
    }
    assert!(
        log.iter().any(
            |line| line.starts_with("scan 2: finished, 3 files, 0 detected")
                && line.ends_with(", left out: 1 folder")
        ),
        "{log:#?}"
    );
    assert!(
        log.iter().any(|line| line.starts_with("scan 3: ")
            && line.ends_with(", left out: 1 folder, so nothing was scanned")),
        "{log:#?}"
    );
    assert!(
        log.iter().any(|line| line.starts_with("scan 4: ")
            && line.ends_with(", left out: 1 file, so nothing was scanned")),
        "{log:#?}"
    );
}

#[test]
fn a_user_is_refused_the_list_and_every_change_of_it() {
    let service = Service::new();
    let (_keep, dir) = folder();
    tree(&dir, 1, 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    admin.exclude(text(&dir.join("clean"))).unwrap();
    let as_it_was = on_disk(&service.state);

    for (code, message) in [
        refusal(user_.exclusions()),
        refusal(user_.exclude(text(&dir.join("found")))),
        refusal(user_.include(1)),
    ] {
        assert_eq!(code, ErrorCode::NeedsAdministrator);
        assert!(
            message.contains("takes an administrator's rights")
                || message.contains("callers with an administrator's rights"),
            "{message}"
        );
        // Nothing of the list is in the refusal.
        assert!(!message.contains("clean"), "{message}");
    }
    // Nothing was changed, and the connection goes on: the user is told
    // how many folders there are, and no more.
    assert_eq!(on_disk(&service.state), as_it_was);
    let status = user_.status().unwrap();
    assert_eq!(status.exclusions, Some(1));
    assert_eq!(status.notes, [""; 0]);
    assert_eq!(admin.exclusions().unwrap().folders.len(), 1);
    // And the user's own scan still leaves the folder out, and says so.
    let report = scan(&mut user_, &dir);
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(report.stats.detections, 1);
    assert_eq!(report.left_out[0].path, dir.join("clean"));

    // A service in a terminal is its user's own: there every caller may
    // do all of it.
    let own = Service::with(Config::default());
    let mut anybody = own.user();
    assert_eq!(
        anybody.exclude(text(&dir.join("found"))).unwrap().added,
        Some(1)
    );
    assert_eq!(anybody.exclusions().unwrap().folders.len(), 1);
    assert_eq!(anybody.include(1).unwrap().folders, []);
}

#[test]
fn a_folder_is_taken_back_by_its_number_and_is_scanned_again() {
    let service = Service::new();
    let (_keep, dir) = folder();
    tree(&dir, 1, 2);
    let mut admin = service.administrator();
    admin.exclude(text(&dir.join("clean"))).unwrap();
    let named = admin.exclude(text(&dir.join("found"))).unwrap();
    assert_eq!(named.added, Some(2));
    assert_eq!(scan(&mut admin, &dir).stats.folders_left_out, 2);

    // A number that the list does not have.
    let (code, message) = refusal(admin.include(7));
    assert_eq!(code, ErrorCode::NotFound);
    assert!(message.contains("has no number 7"), "{message}");
    assert_eq!(admin.exclusions().unwrap().folders.len(), 2);

    let answer = admin.include(2).unwrap();
    assert_eq!(answer.added, None);
    // What was taken back, as it stood: for whoever typed the wrong
    // number.
    let removed = answer.removed.unwrap();
    assert_eq!(removed.id, 2);
    assert_eq!(removed.written, text(&dir.join("found")));
    assert_eq!(removed.stands, Stands::LeftOut);
    assert_eq!(
        answer
            .folders
            .iter()
            .map(|folder| folder.id)
            .collect::<Vec<_>>(),
        [1]
    );
    // It is scanned again.
    let report = scan(&mut admin, &dir);
    assert_eq!(report.stats.detections, 2);
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(refusal(admin.include(2)).0, ErrorCode::NotFound);

    // Named again, it gets a number of its own: the old one is not
    // given out twice.
    assert_eq!(
        admin.exclude(text(&dir.join("found"))).unwrap().added,
        Some(3)
    );
    let record = admin.changes(0).unwrap();
    assert_eq!(
        record
            .changes
            .iter()
            .map(|change| change.what.as_str())
            .collect::<Vec<_>>(),
        [
            "exclusions.added",
            "exclusions.added",
            "exclusions.removed",
            "exclusions.added"
        ]
    );
    let taken_back = &record.changes[2];
    assert_eq!(taken_back.from["id"], json!(2));
    assert_eq!(taken_back.from["as"], json!(text(&dir.join("found"))));
    assert_eq!(taken_back.to, Value::Null);
    assert!(
        lines(&service.log)
            .iter()
            .any(|line| line.starts_with(&format!(
                "exclusions: number 2 taken back by {ADMINISTRATOR}: "
            )))
    );
}

#[test]
fn what_cannot_be_left_out_is_refused_with_the_reason_and_nothing_is_changed() {
    let service = Service::new();
    let (_keep, dir) = folder();
    tree(&dir, 1, 1);
    for name in ["fat", "nowhere", "unmarked", "markless", "elsewhere"] {
        fs::create_dir(dir.join(name)).unwrap();
    }
    service.system.has_no_number("fat");
    service.system.has_no_place("nowhere");
    service.system.keeps_no_mark("unmarked");
    service.system.is_given_no_mark("markless");
    service.system.is_on_a_drive_that_is_gone("elsewhere");
    let mut admin = service.administrator();
    let refused = |admin: &mut Client<memory::Stream>, path: String| refusal(admin.exclude(path));

    for (path, code, why) in [
        // A file.
        (
            text(&dir.join("clean").join("00000.bin")),
            ErrorCode::BadRequest,
            "only a folder can be left out, and this is a file",
        ),
        // Nothing.
        (
            text(&dir.join("not-there")),
            ErrorCode::NotFound,
            "it could not be opened as this caller: ",
        ),
        // A path that depends on where one stands, and one that goes
        // back up.
        (
            "found".to_owned(),
            ErrorCode::BadRequest,
            "cannot be left out: it is not a full path",
        ),
        (
            text(&dir.join("clean").join("..").join("found")),
            ErrorCode::BadRequest,
            "has no '..' in it",
        ),
        // A folder that cannot be told from another that is put in its
        // place.
        (
            text(&dir.join("fat")),
            ErrorCode::BadRequest,
            "gives a folder no number that stays with it, so another folder that is put in \
             its place could not be told from it",
        ),
        // A folder of which the system does not say where it is.
        (
            text(&dir.join("nowhere")),
            ErrorCode::BadRequest,
            "the system does not say where it really is (the stand-in does not say), and \
             nothing is left out for its path alone",
        ),
        // A folder on a file system that keeps no mark for a folder:
        // one that was made to have its number and its owner could not
        // be told from it.
        (
            text(&dir.join("unmarked")),
            ErrorCode::BadRequest,
            "cannot be left out: its file system (the stand-in's) keeps no mark for a folder, \
             and without a mark, a folder that is made to look like it could not be told from \
             it",
        ),
        // And one that has no mark after the system was asked to give
        // it one, without a word of why.
        (
            text(&dir.join("markless")),
            ErrorCode::BadRequest,
            "cannot be left out: the system gave it no mark, and without a mark, a folder that \
             is made to look like it could not be told from it",
        ),
        // A folder whose drive is gone by the time the service opens
        // it by its place.
        (
            text(&dir.join("elsewhere")),
            ErrorCode::BadRequest,
            "cannot be left out: the drive that it is on is not there any more",
        ),
        // A path that is longer than the list keeps.
        (
            text(&dir.join("x".repeat(3000))),
            ErrorCode::BadRequest,
            "a folder that scans leave out is named in at most 2000",
        ),
    ] {
        let (got, message) = refused(&mut admin, path.clone());
        assert_eq!(got, code, "{path}: {message}");
        assert!(message.contains(why), "{path}: {message}");
    }
    // A folder that the service itself cannot open by its place: it
    // could not look before a scan whether the folder is still the
    // same.
    fs::create_dir(dir.join("shut")).unwrap();
    service.system.cannot_be_opened("shut");
    let (code, message) = refused(&mut admin, text(&dir.join("shut")));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        message.contains(
            "the service itself cannot open it (the stand-in does not open it), so it could \
             not tell before a scan whether the folder is still the same"
        ),
        "{message}"
    );
    // And one that is swapped for another between the look at what the
    // caller named and the look at what is at its place.
    for name in ["swapped", "put-there"] {
        fs::create_dir(dir.join(name)).unwrap();
    }
    service
        .system
        .leads_elsewhere("swapped", &dir.join("put-there"));
    let (code, message) = refused(&mut admin, text(&dir.join("swapped")));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        message.contains("what is at its place changed while it was looked at; nothing was added"),
        "{message}"
    );

    // Nothing was written, and nothing is left out. And no folder that
    // was refused was given a mark: that is the one thing the service
    // writes to a folder, and it writes it to a folder that it takes.
    assert!(!service.state.join(EXCLUSIONS_FILE).exists());
    assert_eq!(admin.exclusions().unwrap().folders, []);
    assert_eq!(scan(&mut admin, &dir).stats.detections, 1);
    assert_eq!(service.system.marks_made(), 0);
    for name in [
        "fat",
        "nowhere",
        "markless",
        "elsewhere",
        "shut",
        "swapped",
        "put-there",
    ] {
        assert_eq!(service.system.mark_at(&dir.join(name)), None, "{name}");
    }

    // The same folder twice.
    assert_eq!(
        admin.exclude(text(&dir.join("found"))).unwrap().added,
        Some(1)
    );
    let (code, message) = refused(&mut admin, text(&dir.join("found")));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        message.ends_with("cannot be left out: it is left out already, as number 1"),
        "{message}"
    );
    // And one more than the list takes.
    for number in 1..MAX_FOLDERS {
        let one = dir.join(format!("more-{number}"));
        fs::create_dir(&one).unwrap();
        assert_eq!(
            admin.exclude(text(&one)).unwrap().added,
            Some(number as u64 + 1)
        );
    }
    assert_eq!(service.system.marks_made(), MAX_FOLDERS as u64);
    let one_more = dir.join("one-more");
    fs::create_dir(&one_more).unwrap();
    let (code, message) = refused(&mut admin, text(&one_more));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        message.contains("the list has 64 folders, which is as many as it takes"),
        "{message}"
    );
    // A list that is full says so before it opens anything: the folder
    // that it did not take was given no mark, and a path that is not
    // there gets the same answer, not the one that says whether it is.
    assert_eq!(service.system.marks_made(), MAX_FOLDERS as u64);
    assert_eq!(service.system.mark_at(&one_more), None);
    let (code, message) = refused(&mut admin, text(&dir.join("not-there")));
    assert_eq!(code, ErrorCode::BadRequest, "{message}");
    assert!(
        message.contains("the list has 64 folders, which is as many as it takes"),
        "{message}"
    );
    let listed = admin.exclusions().unwrap();
    assert_eq!(listed.folders.len(), MAX_FOLDERS);
    assert_eq!(
        on_disk(&service.state)["folders"].as_array().unwrap().len(),
        MAX_FOLDERS
    );
    assert_eq!(admin.status().unwrap().exclusions, Some(MAX_FOLDERS as u64));
    // With all of them, a scan still does what it should.
    let report = scan(&mut admin, &dir);
    assert_eq!(report.stats.folders_left_out, MAX_FOLDERS as u64);
    assert_eq!(report.stats.files_scanned, 1);
}

#[test]
fn the_list_is_there_after_a_restart_and_a_file_that_cannot_be_used_leaves_nothing_out() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    tree(&dir, 1, 2);
    service.system.can_write("found", EVERYBODY);
    let named = service
        .administrator()
        .exclude(text(&dir.join("found")))
        .unwrap();

    // The file: every field of the entry, and the layout's number.
    let file = on_disk(&service.state);
    assert_eq!(file["layout"], json!(1));
    assert_eq!(file["next"], json!(2));
    let [entry] = file["folders"].as_array().unwrap().as_slice() else {
        panic!("{file}");
    };
    let place = service.system.place_at(&dir.join("found"));
    assert_eq!(entry["id"], json!(1));
    assert_eq!(entry["volume"], json!(place.volume));
    assert_eq!(entry["names"], json!(place.names));
    assert_eq!(entry["as"], json!(text(&dir.join("found"))));
    assert_eq!(entry["by"], json!(ADMINISTRATOR));
    for own in ["number", "owner", "mark"] {
        assert!(
            entry[own].as_str().is_some_and(|text| !text.is_empty()),
            "{own}: {entry}"
        );
    }
    // The mark is the one that the folder carries, which it was given
    // when it was named.
    assert_eq!(
        entry["mark"].as_str().map(str::to_owned),
        service.system.mark_at(&dir.join("found"))
    );
    assert_eq!(service.system.marks_made(), 1);
    assert_eq!(entry["below"], json!({"looked_at": 0, "all": true}));
    assert_eq!(
        entry.as_object().unwrap().len(),
        10,
        "a field that this test does not know of: {entry}"
    );
    for kept in kept_files(&service.state) {
        assert!(
            kept.starts_with(&service.state),
            "{} is not in the folder of the state",
            kept.display()
        );
    }
    assert!(kept_files(&service.state).contains(&service.state.join(EXCLUSIONS_FILE)));

    // Stopped and started: the list is as it was, and holds.
    service.started_again();
    let mut admin = service.administrator();
    assert_eq!(admin.exclusions().unwrap().folders, named.folders);
    assert_eq!(scan(&mut admin, &dir).stats.folders_left_out, 1);
    assert!(
        lines(&service.log).contains(&"exclusions: the list has 1 folder".to_owned()),
        "{:#?}",
        lines(&service.log)
    );
    drop(admin);

    // An entry that has lost its names. Read with a default, it would
    // be the top of its volume, and everything on that volume would be
    // left out. So the file is one that cannot be used, and then no
    // folder is left out.
    let mut damaged = file.clone();
    damaged["folders"][0]
        .as_object_mut()
        .unwrap()
        .remove("names");
    fs::write(
        service.state.join(EXCLUSIONS_FILE),
        serde_json::to_string_pretty(&damaged).unwrap(),
    )
    .unwrap();
    service.started_again();
    let (mut admin, mut user_) = (service.administrator(), service.user());
    let listed = admin.exclusions().unwrap();
    assert_eq!(listed.folders, []);
    let [note] = listed.notes.as_slice() else {
        panic!("{:?}", listed.notes);
    };
    assert!(
        note.starts_with(
            "a file of the exclusions that could not be used was put aside as \
             exclusions.json.broken-1: what it held is not in use"
        ),
        "{note}"
    );
    // Everybody is told, and how many folders are left out now.
    let status = user_.status().unwrap();
    assert_eq!(status.exclusions, Some(0));
    assert_eq!(status.notes, listed.notes);
    assert!(names(&service.state).contains(&"exclusions.json.broken-1".to_owned()));
    assert!(!names(&service.state).contains(&EXCLUSIONS_FILE.to_owned()));
    let report = scan(&mut user_, &dir);
    assert_eq!(report.stats.detections, 2);
    assert!(report.left_out.is_empty());
    // The log and the record say since when.
    let log = lines(&service.log);
    assert!(
        log.iter().any(|line| line.starts_with(
            "the exclusions that were found could not be used: it is not laid out as it should \
             be: missing field `names`"
        )),
        "{log:#?}"
    );
    let record = admin.changes(0).unwrap();
    let by_the_service = record.changes.last().unwrap();
    assert_eq!(by_the_service.by, By::Service);
    assert_eq!(by_the_service.what, "exclusions");
    assert_eq!(by_the_service.to, json!(0));
    assert!(
        by_the_service
            .reason
            .as_deref()
            .unwrap()
            .ends_with("it was put aside as exclusions.json.broken-1"),
        "{by_the_service:?}"
    );

    // Naming the folder again sees to the file that was put aside: the
    // note is gone, and the record says who made it go.
    let again = admin.exclude(text(&dir.join("found"))).unwrap();
    assert_eq!(again.added, Some(1));
    assert_eq!(again.notes, [""; 0]);
    assert_eq!(user_.status().unwrap().notes, [""; 0]);
    let record = admin.changes(0).unwrap();
    let seen_to = record.changes.last().unwrap();
    assert_eq!(seen_to.what, "exclusions.seen_to");
    assert_eq!(seen_to.who, ADMINISTRATOR);
    assert_eq!(seen_to.from, json!(["exclusions.json.broken-1"]));
}

#[test]
fn a_folder_that_is_gone_or_was_replaced_is_scanned_and_its_entry_is_taken_out() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    with_a_threat(&dir.join("other"), 2);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    admin.exclude(text(&games)).unwrap();
    assert_eq!(scan(&mut user_, &dir).stats.detections, 1);

    let stands = |admin: &mut Client<memory::Stream>| -> Exclusion {
        admin.exclusions().unwrap().folders.remove(0)
    };
    // A scan of `dir` for the user: its report, how many folders of the
    // list it did not leave out, and how many the service took out.
    let scanned = |user_: &mut Client<memory::Stream>| -> (ScanReport, u64, u64) {
        let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
        (
            serde_json::from_value(result.report).unwrap(),
            result.list_resting,
            result.list_taken_out,
        )
    };
    // The last line of the record of changes.
    let last_change =
        |admin: &mut Client<memory::Stream>| admin.changes(0).unwrap().changes.pop().unwrap();

    // The folder goes. Until a scan has seen that, the entry is in the
    // list, and the list says what is there and what comes of it.
    // Reading the list or the status changes nothing.
    fs::remove_dir_all(&games).unwrap();
    let entry = stands(&mut admin);
    assert_eq!(entry.stands, Stands::NotThere);
    assert_eq!(
        entry.notes,
        [
            "no folder is at its place: nothing is left out for this entry, and the next scan \
             takes it out of the list. A folder that is made there is another folder: name it, \
             if it is to be left out"
        ]
    );
    let status = admin.status().unwrap();
    assert_eq!(
        (status.exclusions, status.exclusions_resting),
        (Some(1), Some(1))
    );
    assert_eq!(admin.exclusions().unwrap().folders.len(), 1);

    // Somebody makes a folder under its name, which every user can do
    // in many places. It is another folder, and the list says so.
    with_a_threat(&games, 3);
    let entry = stands(&mut admin);
    assert_eq!(entry.stands, Stands::AnotherFolder);
    assert_eq!(
        entry.notes,
        [
            "there is another folder at its place now, which is scanned. The next scan takes \
             this entry out of the list: name the folder that is to be left out, if one is"
        ]
    );

    // A scan sees it, and it is a user's: the new folder is scanned,
    // the caller is told that a folder of the list was not left out and
    // that the service took one out of the list, and the entry is gone
    // from the list and from its file.
    let (report, resting, taken_out) = scanned(&mut user_);
    assert_eq!((resting, taken_out), (1, 1));
    assert!(report.left_out.is_empty());
    assert_eq!(report.stats.folders_left_out, 0);
    assert_eq!(report.stats.detections, 2);
    // The history keeps both numbers with the scan: the caller may be
    // gone before it is told.
    let told = user_.history(0).unwrap();
    let end = told.scans.last().unwrap().end.as_ref().unwrap();
    assert_eq!((end.list_resting, end.list_taken_out), (1, 1));
    assert!(
        report
            .detections
            .iter()
            .any(|detection| detection.path == games.join("threat.bin")),
        "{:?}",
        report.detections
    );
    assert_eq!(admin.exclusions().unwrap().folders, []);
    assert_eq!(user_.status().unwrap().exclusions, Some(0));
    assert_eq!(on_disk(&service.state)["folders"], json!([]));
    // The log has the scan's line, which says that the list has a
    // folder that is not left out, and the service's own about what it
    // did to the list.
    let log = lines(&service.log);
    assert!(
        log.iter().any(|line| line.contains(
            "with the caller's rights, 1 folder of the list not: it is not there, or is not \
             the folder that was named"
        )),
        "{log:#?}"
    );
    assert!(
        log.iter().any(|line| line
            .starts_with("exclusions: number 1 taken out of the list by the service: ")
            && line.contains("games: when scan ")
            && line.ends_with(" started, there was another folder at its place")),
        "{log:#?}"
    );
    // The record of changes has it as the service's own and nobody
    // else's, with what an administrator needs to name the folder
    // again: as what it was named, by whom and when.
    let ended = last_change(&mut admin);
    assert_eq!(ended.what, "exclusions.ended");
    assert_eq!(ended.by, By::Service);
    assert_eq!(ended.who, "");
    assert_eq!(ended.to, Value::Null);
    assert_eq!(ended.from["id"], json!(1));
    assert_eq!(ended.from["as"], json!(text(&games)));
    assert_eq!(ended.from["named_by"], json!(ADMINISTRATOR));
    assert!(ended.from["named_at"].as_str().unwrap().ends_with('Z'));
    assert!(ended.from["place"].as_str().unwrap().ends_with("games"));
    assert_eq!(ended.from.as_object().unwrap().len(), 5, "{}", ended.from);
    let reason = ended.reason.unwrap();
    assert!(reason.starts_with("when scan "), "{reason}");
    assert!(
        reason.ends_with(
            " started, there was another folder at its place. An entry is for the folder that \
             was named and for no other, so the service took it out of the list; nobody asked \
             for that. What is at that place is scanned. To leave a folder there out, name it"
        ),
        "{reason}"
    );
    // The next scan has nothing to say about the list, and the folder
    // is scanned when it is asked for by its name, too.
    let (_, resting, taken_out) = scanned(&mut user_);
    assert_eq!((resting, taken_out), (0, 0));
    let told = user_.history(0).unwrap();
    let end = told.scans.last().unwrap().end.as_ref().unwrap();
    assert_eq!((end.list_resting, end.list_taken_out), (0, 0));
    assert_eq!(scan(&mut user_, &games).stats.detections, 1);

    // If it is the new folder that is meant, it is named, and gets a
    // number of its own: a number is not given out twice.
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(2));
    assert_eq!(scan(&mut user_, &dir).stats.folders_left_out, 1);

    // A file under its name is no folder, and a link is none either.
    // Each ends the entry at the next scan, with its own reason.
    fs::remove_dir_all(&games).unwrap();
    fs::write(&games, "not a folder").unwrap();
    let entry = stands(&mut admin);
    assert_eq!(entry.stands, Stands::AnotherFolder);
    assert!(entry.notes[0].starts_with("there is a file at its place now"));
    let (_, resting, taken_out) = scanned(&mut user_);
    assert_eq!((resting, taken_out), (1, 1));
    let reason = last_change(&mut admin).reason.unwrap();
    assert!(
        reason.contains(" started, there was a file at its place. "),
        "{reason}"
    );
    fs::remove_file(&games).unwrap();

    // And so does nothing at all, at a place whose volume is there.
    with_a_threat(&games, 4);
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(3));
    fs::remove_dir_all(&games).unwrap();
    let (_, resting, taken_out) = scanned(&mut user_);
    assert_eq!((resting, taken_out), (1, 1));
    let ended = last_change(&mut admin);
    assert_eq!(ended.from["id"], json!(3));
    let reason = ended.reason.unwrap();
    assert!(
        reason.contains(" started, no folder was at its place. "),
        "{reason}"
    );
    assert_eq!(admin.exclusions().unwrap().folders, []);

    // A folder that the service cannot look at is not left out either,
    // and its entry stays, because nothing was seen: here, one of which
    // the system no longer says where it is.
    with_a_threat(&games, 5);
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(4));
    service.system.has_no_place("games");
    let listed = admin.exclusions().unwrap();
    assert_eq!(listed.folders[0].stands, Stands::NotLookedAt);
    assert_eq!(
        listed.folders[0].notes,
        [
            "the service could not look at the folder (the system does not say where it is: \
             the stand-in does not say): nothing is left out for this entry while that is so, \
             and the entry stays"
        ]
    );
    let (report, resting, taken_out) = scanned(&mut user_);
    assert_eq!((resting, taken_out), (1, 0));
    assert_eq!(report.stats.folders_left_out, 0);
    assert_eq!(report.stats.detections, 2);
    assert_eq!(admin.exclusions().unwrap().folders.len(), 1);
    assert_eq!(last_change(&mut admin).what, "exclusions.added");
}

/// A folder that was only written in other letters since it was named
/// is the same folder, and is left out where it is now. Windows opens a
/// folder by its name in any letters, and says of the open folder how
/// the name is written now.
#[cfg(windows)]
#[test]
fn a_folder_whose_name_is_written_in_other_letters_is_still_left_out() {
    let service = Service::new();
    let (_keep, dir) = folder();
    with_a_threat(&dir.join("games"), 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    let named = admin.exclude(text(&dir.join("games"))).unwrap();
    assert!(named.folders[0].place.ends_with("games"));

    fs::rename(dir.join("games"), dir.join("GAMES")).unwrap();
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::LeftOut);
    assert!(entry.place.ends_with("GAMES"), "{}", entry.place);
    let report = scan(&mut user_, &dir);
    assert_eq!(report.stats.folders_left_out, 1);
    assert!(report.detections.is_empty());
}

/// Elsewhere a name in other letters is another name: the folder is not
/// at its place any more. An entry is for a folder at its place and
/// does not follow it to another, so the folder is scanned, and the
/// scan that sees it takes the entry out. Under its old name again, it
/// is a folder that is in no list.
#[cfg(not(windows))]
#[test]
fn a_folder_that_was_renamed_is_not_at_its_place_and_is_scanned() {
    let service = Service::new();
    let (_keep, dir) = folder();
    with_a_threat(&dir.join("games"), 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    admin.exclude(text(&dir.join("games"))).unwrap();

    fs::rename(dir.join("games"), dir.join("GAMES")).unwrap();
    assert_eq!(
        admin.exclusions().unwrap().folders[0].stands,
        Stands::NotThere
    );
    // Back before a scan has seen it gone: nothing has happened.
    fs::rename(dir.join("GAMES"), dir.join("games")).unwrap();
    assert!(scan(&mut user_, &dir).detections.is_empty());
    // Away while a scan starts, which costs the entry, also when the
    // folder is back a moment later.
    fs::rename(dir.join("games"), dir.join("GAMES")).unwrap();
    let report = scan(&mut user_, &dir);
    assert!(report.left_out.is_empty());
    assert_eq!(report.stats.detections, 1);
    fs::rename(dir.join("GAMES"), dir.join("games")).unwrap();
    assert_eq!(admin.exclusions().unwrap().folders, []);
    assert_eq!(scan(&mut user_, &dir).stats.detections, 1);
}

#[test]
fn an_entry_says_who_else_can_write_there_and_what_the_folder_is() {
    let service = Service::with(Config {
        look_below: 4,
        ..Config::installed()
    });
    let (_keep, dir) = folder();
    for inner in [
        "open",
        "closed/mods/maps",
        "wide/a",
        "wide/b",
        "wide/c",
        "wide/d",
        "wide/e",
        "system/inner",
        "users/one",
        "near/a/saves",
        "near/b/b1/b2/b3",
        "partly/seen",
        "partly/unseen/hidden",
        "shut/s1",
        "shut/s2",
        "shut/s3",
        "shut/s4",
        "shut/s5",
        "shut/s6",
    ] {
        fs::create_dir_all(dir.join(inner)).unwrap();
    }
    let system = &service.system;
    system.can_write("open", EVERYBODY);
    system.can_write("open", "the group Players can put files into it");
    system.can_write("maps", EVERYBODY);
    system.can_write("saves", EVERYBODY);
    system.cannot_be_opened("unseen");
    for shut in ["s1", "s2", "s3", "s4", "s5", "s6"] {
        system.cannot_be_opened(shut);
    }
    let mut admin = service.administrator();
    let mut notes_of = |path: &Path| -> Vec<String> {
        let answer = admin.exclude(text(path)).unwrap();
        let number = answer.added.unwrap();
        answer
            .folders
            .into_iter()
            .find(|folder| folder.id == number)
            .unwrap()
            .notes
    };

    // Who else can write into the folder itself: asked every time the
    // list is read, and said as the system says it.
    assert_eq!(
        notes_of(&dir.join("open")),
        [
            EVERYBODY,
            "the group Players can put files into it",
            "when it was named, there was no folder below it"
        ]
    );

    // A folder that is closed itself, and open two steps further down:
    // what the look below it found is kept, with where.
    let separator = std::path::MAIN_SEPARATOR;
    assert_eq!(
        notes_of(&dir.join("closed")),
        [format!(
            "when it was named, a folder below it was open to others: in mods{separator}maps, \
             {EVERYBODY}"
        )]
    );
    // And that is in the file, because the look is not done again.
    let file = on_disk(&service.state);
    assert_eq!(
        file["folders"][1]["below"],
        json!({
            "looked_at": 2, "all": false,
            "open": {"folder": format!("mods{separator}maps"), "who": EVERYBODY}
        })
    );

    // A folder with more below it than the look takes: it says how far
    // it got, and that this was not all.
    assert_eq!(
        notes_of(&dir.join("wide")),
        [
            "when it was named, 4 folders below it were looked at, and none was found that \
             others can write into; not everything below it was looked at"
        ]
    );

    // What is near the top is looked at before what is deep: with the
    // same four folders, the open one two steps down is found, although
    // a chain of folders next to it goes deeper than the look does.
    assert_eq!(
        notes_of(&dir.join("near")),
        [format!(
            "when it was named, a folder below it was open to others: in a{separator}saves, \
             {EVERYBODY}"
        )]
    );
    // A folder below it that the service could not open was not looked
    // at, and neither was what is below that one: the entry counts the
    // one that was opened and asked, and says that the look did not get
    // everywhere.
    assert_eq!(
        notes_of(&dir.join("partly")),
        [
            "when it was named, 1 folder below it was looked at, and none was found that \
             others can write into; not everything below it was looked at"
        ]
    );

    // A folder with nothing below it that could be opened. The bound of
    // the look is on what it tried, so six folders that cannot be
    // opened cost four tries, and the entry does not say that none was
    // found among folders that nobody looked at.
    let refused = system.refused_to_open();
    assert_eq!(
        notes_of(&dir.join("shut")),
        ["when it was named, the folders below it were not looked at"]
    );
    assert_eq!(system.refused_to_open() - refused, 4);

    // The folder of the system itself, one in it, and the folder that
    // holds the users' folders: each is said by name. So is a folder
    // that another entry leaves out already.
    system.is_named(Named::System, system.place_at(&dir.join("system")));
    system.is_named(Named::Users, system.place_at(&dir.join("users")));
    let below = "when it was named, 1 folder below it was looked at, and none was found that \
                 others can write into";
    // What a folder is comes before everything else that is said of
    // it.
    assert_eq!(
        notes_of(&dir.join("system")),
        [
            format!("it is {SYSTEMS_FOLDER}: nothing of the system is scanned through the service"),
            below.to_owned()
        ]
    );
    assert_eq!(
        notes_of(&dir.join("system").join("inner")),
        [
            format!("it lies in {SYSTEMS_FOLDER}, where some folders are open to every user"),
            "when it was named, there was no folder below it".to_owned(),
            "it lies in number 7 of this list, which leaves it out already".to_owned()
        ]
    );
    assert_eq!(
        notes_of(&dir.join("users")),
        [
            "it holds the folders of this computer's users, and each of them can write into \
             their own",
            below
        ]
    );
    // The folder above all of them holds both, and the look below it
    // finds the open one at once.
    let all = notes_of(&dir);
    assert_eq!(
        all[..2],
        [
            format!(
                "it holds {SYSTEMS_FOLDER}: nothing of the system is scanned through the service"
            ),
            "it holds the folders of this computer's users, and each of them can write into \
             their own"
                .to_owned()
        ]
    );
    assert!(
        all[2].starts_with("when it was named, a folder below it was open to others: in "),
        "{all:?}"
    );
    assert_eq!(all.len(), 3, "{all:?}");
    // A drive that can be taken out is said of every folder on it.
    system.drives_can_be_taken_out();
    let listed = admin.exclusions().unwrap();
    assert_eq!(listed.folders.len(), 10);
    for folder in &listed.folders {
        assert_eq!(
            folder
                .notes
                .iter()
                .filter(|note| note.starts_with("it is on a drive that can be taken out"))
                .count(),
            1,
            "{folder:?}"
        );
        // What the folder is comes first, the drive among it: before
        // what was found below it.
        let at = |begins: &str| {
            folder
                .notes
                .iter()
                .position(|note| note.starts_with(begins))
                .unwrap()
        };
        assert!(
            at("it is on a drive that can be taken out") < at("when it was named, "),
            "{folder:?}"
        );
        assert!(folder.notes.len() <= 16);
    }
    // Every folder below the one above all says that it is left out
    // already, in one sentence however many folders of the list it
    // lies in, and as the last thing that it says.
    for folder in &listed.folders[..9] {
        assert_eq!(
            folder.notes.last().unwrap(),
            if folder.id == 8 {
                "it lies in numbers 7 and 10 of this list, which leave it out already"
            } else {
                "it lies in number 10 of this list, which leaves it out already"
            },
            "{folder:?}"
        );
    }
}

#[test]
fn a_folder_without_the_mark_of_the_one_that_was_named_is_not_left_out() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());

    // Named: the folder had no mark, and is given one. That is done
    // once, when it is named, and the entry keeps it.
    assert_eq!(service.system.mark_at(&games), None);
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(1));
    let mark = service.system.mark_at(&games).unwrap();
    assert_eq!(on_disk(&service.state)["folders"][0]["mark"], json!(mark));
    assert_eq!(service.system.marks_made(), 1);
    assert!(scan(&mut user_, &dir).detections.is_empty());

    // The folder at its place has the number and the owner, and not the
    // mark: one that was made to look like the folder that was named,
    // or that folder after somebody who may write to it took the mark
    // off. The list says what is there.
    service.system.is_marked(&games, None);
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::AnotherFolder);
    assert_eq!(
        entry.notes,
        [
            "there is a folder without the mark that the one that was named carries at its \
             place now, which is scanned. The next scan takes this entry out of the list: name \
             the folder that is to be left out, if one is"
        ]
    );
    service
        .system
        .is_marked(&games, Some("a mark of somebody's choosing"));
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::AnotherFolder);
    assert_eq!(
        entry.notes,
        [
            "there is a folder with another mark than the one that was named at its place \
             now, which is scanned. The next scan takes this entry out of the list: name the \
             folder that is to be left out, if one is"
        ]
    );
    // If the system does not say which mark the folder carries, the
    // service could not look. Nothing is left out for the entry, and it
    // stays, through a scan as well: no answer is not an answer.
    service.system.keeps_no_mark("games");
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::NotLookedAt);
    assert_eq!(
        entry.notes,
        [
            "the service could not look at the folder (the system does not say which mark it \
             carries: its file system (the stand-in's) keeps no mark for a folder): nothing \
             is left out for this entry while that is so, and the entry stays"
        ]
    );
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.detections, 1);
    assert_eq!(admin.exclusions().unwrap().folders.len(), 1);
    // Looking never gives a folder a mark: neither reading the list,
    // nor a scan, nor the status.
    admin.status().unwrap();
    assert_eq!(service.system.marks_made(), 1);
}

#[test]
fn a_mark_that_is_carried_away_and_back_does_not_bring_an_entry_back() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(1));
    let mark = service.system.mark_at(&games).unwrap();
    let scanned = |user_: &mut Client<memory::Stream>| -> (u64, u64, u64) {
        let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
        let report: ScanReport = serde_json::from_value(result.report).unwrap();
        (
            report.stats.detections,
            result.list_resting,
            result.list_taken_out,
        )
    };

    // Whoever may write into a folder can take its mark off and put it
    // back, and Windows carries a mark from one file to another for
    // whoever may write to both. If no scan sees the folder without its
    // mark, nothing has happened: it is the folder that was named.
    service.system.is_marked(&games, None);
    assert_eq!(
        admin.exclusions().unwrap().folders[0].stands,
        Stands::AnotherFolder
    );
    service.system.is_marked(&games, Some(&mark));
    assert_eq!(
        admin.exclusions().unwrap().folders[0].stands,
        Stands::LeftOut
    );
    assert_eq!(scanned(&mut user_), (0, 0, 0));

    // Carried away, and a scan sees the folder without it: the folder
    // is scanned, and the entry is over.
    service.system.is_marked(&games, None);
    assert_eq!(scanned(&mut user_), (1, 1, 1));
    assert_eq!(admin.exclusions().unwrap().folders, []);

    // Carried back. The folder has the number, the owner and the mark
    // of the one that was named, and there is no entry left that it
    // could count for: it is scanned, now and after the service was
    // stopped and started.
    service.system.is_marked(&games, Some(&mark));
    assert_eq!(scanned(&mut user_), (1, 0, 0));
    drop((admin, user_));
    service.started_again();
    let (mut admin, mut user_) = (service.administrator(), service.user());
    assert_eq!(admin.exclusions().unwrap().folders, []);
    assert_eq!(scanned(&mut user_), (1, 0, 0));

    // An administrator names it again, as what it is now. It carries a
    // mark, so it is given none, and it gets a number of its own.
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(2));
    assert_eq!(on_disk(&service.state)["folders"][0]["mark"], json!(mark));
    assert_eq!(service.system.marks_made(), 1);
    assert_eq!(scanned(&mut user_), (0, 0, 0));
    // And as that, it is in the list once.
    let (code, message) = refusal(admin.exclude(text(&games)));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        message.ends_with("it is left out already, as number 2"),
        "{message}"
    );
}

#[test]
fn a_folder_that_is_named_again_leaves_its_old_entry_to_the_next_look() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    let mut admin = service.administrator();
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(1));
    let first = service.system.mark_at(&games).unwrap();

    // Its mark is taken off, and before any scan has seen that, an
    // administrator names the folder again. It is given a new mark, and
    // is in the list as what it is now, next to the entry for what it
    // was: the same number and owner, and another mark.
    service.system.is_marked(&games, None);
    let named = admin.exclude(text(&games)).unwrap();
    assert_eq!(named.added, Some(2));
    assert_eq!(
        named
            .folders
            .iter()
            .map(|folder| folder.stands)
            .collect::<Vec<_>>(),
        [Stands::AnotherFolder, Stands::LeftOut]
    );
    let second = service.system.mark_at(&games).unwrap();
    assert_ne!(first, second);
    assert_eq!(service.system.marks_made(), 2);
    let file = on_disk(&service.state);
    assert_eq!(file["folders"][0]["mark"], json!(first));
    assert_eq!(file["folders"][1]["mark"], json!(second));
    assert_eq!(file["folders"][0]["number"], file["folders"][1]["number"]);
    assert_eq!(file["folders"][0]["owner"], file["folders"][1]["owner"]);

    // The old entry is what a mark that somebody kept would fit. The
    // service is stopped and started: it reads the list with both, as
    // one that it wrote, looks at the folders once, and takes the old
    // entry out before anybody asks for a scan.
    drop(admin);
    service.started_again();
    let (mut admin, mut user_) = (service.administrator(), service.user());
    let listed = admin.exclusions().unwrap();
    assert!(listed.notes.is_empty(), "{:?}", listed.notes);
    assert_eq!(
        listed
            .folders
            .iter()
            .map(|folder| (folder.id, folder.stands))
            .collect::<Vec<_>>(),
        [(2, Stands::LeftOut)]
    );
    let log = lines(&service.log);
    assert!(
        log.iter().any(|line| line
            .starts_with("exclusions: number 1 taken out of the list by the service: ")
            && line.ends_with(
                ": when the service started, there was a folder with another mark than the \
                 one that was named at its place"
            )),
        "{log:#?}"
    );
    let ended = admin.changes(0).unwrap().changes.pop().unwrap();
    assert_eq!(
        (ended.what.as_str(), ended.by),
        ("exclusions.ended", By::Service)
    );
    assert!(
        ended
            .reason
            .unwrap()
            .starts_with("when the service started, there was a folder with another mark"),
    );
    // The mark that was kept fits nothing now.
    service.system.is_marked(&games, Some(&first));
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    // The entry for what the folder is now has not that mark, and is
    // over in its turn: the folder is scanned.
    assert_eq!((result.list_resting, result.list_taken_out), (1, 1));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.detections, 1);
    assert_eq!(admin.exclusions().unwrap().folders, []);
}

#[test]
fn a_folder_on_a_drive_that_is_gone_rests_and_its_entry_stays_for_when_the_drive_is_back() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(1));

    // The drive is taken out. The entry rests, and does not say that
    // the folder is gone: it may be on the drive still.
    service.system.is_on_a_drive_that_is_gone("games");
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::NotThere);
    assert_eq!(
        entry.notes,
        [
            "the drive that it is on is not there: nothing is left out for this entry while \
             that is so, and the entry stays for when the drive is back"
        ]
    );
    let status = admin.status().unwrap();
    assert_eq!(
        (status.exclusions, status.exclusions_resting),
        (Some(1), Some(1))
    );
    // What a scan finds at that path meanwhile is scanned, and the
    // scan takes nothing out of the list: that the drive is away is no
    // answer about the folder. Neither does a start of the service.
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.detections, 1);
    drop((admin, user_));
    service.started_again();
    let (mut admin, mut user_) = (service.administrator(), service.user());
    assert_eq!(admin.exclusions().unwrap().folders.len(), 1);
    assert!(
        admin
            .changes(0)
            .unwrap()
            .changes
            .iter()
            .all(|change| change.what != "exclusions.ended")
    );

    // The drive is back, with the folder on it: left out as before.
    service.system.its_drive_is_back("games");
    assert_eq!(
        admin.exclusions().unwrap().folders[0].stands,
        Stands::LeftOut
    );
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (0, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(report.detections.is_empty());
    assert_eq!(report.stats.folders_left_out, 1);
}

/// A folder is left out where the system says that it is now, which
/// need not be, letter for letter, where its entry has it. A system
/// that takes two spellings of a name for the same finds a folder
/// whose name was written in other letters at its entry's place, and
/// says its name as it is written now. Linux tells the two spellings
/// apart, so the stand-in finds the folder for it here. Windows does
/// that by itself, in the test of a name in other letters.
#[test]
fn a_folder_is_left_out_where_the_system_says_that_it_is_now() {
    let service = Service::new();
    let (_keep, dir) = folder();
    with_a_threat(&dir.join("games"), 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    let named = admin.exclude(text(&dir.join("games"))).unwrap();
    assert!(named.folders[0].place.ends_with("games"));

    fs::rename(dir.join("games"), dir.join("GAMES")).unwrap();
    service.system.is_found_as("games", "GAMES");
    // The entry is for the same folder, and says where that is now.
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::LeftOut);
    assert!(entry.place.ends_with("GAMES"), "{}", entry.place);
    // And that is where a scan leaves it out. By the spelling that the
    // entry has, nothing that the scan comes to would be in a folder
    // of the list.
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (0, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.folders_left_out, 1);
    assert!(report.detections.is_empty());
    // The file of the list keeps the folder as it was named.
    let kept = fs::read_to_string(service.state.join("exclusions.json")).unwrap();
    assert!(kept.contains("games") && !kept.contains("GAMES"), "{kept}");
}

#[test]
fn another_medium_in_the_drive_ends_no_entry() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(1));

    // Another card is put into the card reader. Its volume is there,
    // under the name that the first one had, and nothing is at the
    // folder's place on it. The folder is where it was, on the card
    // that was taken out: here it is moved out of the way for that.
    let taken_out = dir.join("on the card that was taken out");
    fs::rename(&games, &taken_out).unwrap();
    service.system.has_another_medium_in_its_drive("games");
    let another_volume = "another volume is where the one was that it is on: another card or disk \
                          in the drive, or a volume that was made anew. Nothing is left out for \
                          this entry while that is so, and the entry stays for when its volume is \
                          back. Take it back if that volume will not be";
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::NotThere);
    assert_eq!(entry.notes, [another_volume]);
    // A scan takes nothing out of the list for it: that nothing is at
    // the place on this volume says nothing about the folder.
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 0));

    // The other card has a folder of that name. It is another folder,
    // and on another volume it is no answer either.
    with_a_threat(&games, 2);
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::NotThere);
    assert_eq!(entry.notes, [another_volume]);
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.detections, 2);
    // Nor does a start of the service take it out.
    drop((admin, user_));
    service.started_again();
    let (mut admin, mut user_) = (service.administrator(), service.user());
    assert_eq!(admin.exclusions().unwrap().folders.len(), 1);

    // If the system does not say which volume is there, nobody knows
    // what the answer is about: the entry rests, and stays.
    service.system.its_medium_is_back("games");
    service.system.does_not_say_which_volume_is_there("games");
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::NotLookedAt);
    assert_eq!(
        entry.notes,
        [
            "the service could not look at the folder (the system does not say whether the \
             volume at its place is the one that it was named on: the stand-in does not say): \
             nothing is left out for this entry while that is so, and the entry stays"
        ]
    );
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 0));
    assert!(
        admin
            .changes(0)
            .unwrap()
            .changes
            .iter()
            .all(|change| change.what != "exclusions.ended")
    );

    // The first card is back, with the folder on it: left out as
    // before, under the number that it had.
    service.system.says_which_volume_is_there_again("games");
    fs::remove_dir_all(&games).unwrap();
    fs::rename(&taken_out, &games).unwrap();
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!((entry.id, entry.stands), (1, Stands::LeftOut));
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (0, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(report.detections.is_empty());
    assert_eq!(report.stats.folders_left_out, 1);

    // And on its own volume, a folder that is gone ends its entry, as
    // it did before any of this.
    fs::remove_dir_all(&games).unwrap();
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 1));
    assert_eq!(admin.exclusions().unwrap().folders, []);
}

#[test]
fn a_medium_that_is_changed_for_the_moment_of_a_look_ends_no_entry() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(1));

    // Another card is in the drive at the moment of a look, and the
    // folder's own is back when the volume is asked: the look finds
    // nothing, and the volume says that it is the folder's. That "yes"
    // is about another medium than the look was. So the place is
    // looked at again, the folder is found, and it is left out.
    service.system.is_not_found_for("games", 1);
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (0, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(report.detections.is_empty());
    assert_eq!(report.stats.folders_left_out, 1);
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!((entry.id, entry.stands), (1, Stands::LeftOut));

    // Nothing there at both looks, on the folder's own volume, is an
    // answer: the entry ends.
    service.system.is_not_found_for("games", 2);
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 1));
    assert_eq!(admin.exclusions().unwrap().folders, []);
}

#[test]
fn a_service_that_starts_looks_at_its_list_when_it_is_told_to_and_not_before() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    let mut admin = service.administrator();
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(1));
    drop(admin);
    // The folder goes while no service runs.
    fs::remove_dir_all(&games).unwrap();

    // A service that starts reads its list from the file and opens no
    // folder for it: a disk that is slow to answer about a folder of
    // the list does not hold up the start.
    let opened = service.system.opened();
    let (server, log) = server_that_has_not_looked(
        scanner(),
        Config::installed(),
        &service.state,
        service.system.clone(),
    );
    assert_eq!(service.system.opened(), opened);
    let said = |what: &str| log.lock().unwrap().iter().any(|line| line.contains(what));
    assert!(said("exclusions: the list has 1 folder"), "{log:?}");
    assert!(!said("taken out of the list"), "{log:?}");
    // The entry is in the list, and says what a look will do with it.
    let mut admin = caller_from(&server, administrator(ADMINISTRATOR)).0;
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::NotThere);

    // The look, which the programs take beside their callers once they
    // listen.
    server.look_at_the_list();
    assert!(
        said("exclusions: number 1 taken out of the list by the service: ")
            && said(": when the service started, no folder was at its place"),
        "{log:?}"
    );
    assert_eq!(admin.exclusions().unwrap().folders, []);
    let record = admin.changes(0).unwrap().changes;
    assert_eq!(record.last().unwrap().what, "exclusions.ended");
    // With nothing in the list there is nothing to open.
    let opened = service.system.opened();
    server.look_at_the_list();
    assert_eq!(service.system.opened(), opened);
}

#[test]
fn a_folder_that_the_service_cannot_open_rests_and_its_entry_stays() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(1));

    // The look fails: the folder may be the one that was named, and
    // nobody can say. Nothing is left out for it, and nothing is taken
    // out of the list either.
    service.system.cannot_be_opened("games");
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::NotLookedAt);
    assert_eq!(
        entry.notes,
        [
            "the service could not look at the folder (the stand-in does not open it): nothing \
             is left out for this entry while that is so, and the entry stays"
        ]
    );
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.detections, 1);
    assert_eq!(admin.exclusions().unwrap().folders.len(), 1);

    // It opens again, and is left out again.
    service.system.can_be_opened_again("games");
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (0, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(report.detections.is_empty());
}

#[test]
fn an_entry_that_cannot_be_taken_out_of_the_list_rests_until_it_can() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    with_a_threat(&dir.join("other"), 2);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    assert_eq!(admin.exclude(text(&games)).unwrap().added, Some(1));
    let scanned = |user_: &mut Client<memory::Stream>| -> (u64, u64, u64) {
        let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
        let report: ScanReport = serde_json::from_value(result.report).unwrap();
        (
            report.stats.detections,
            result.list_resting,
            result.list_taken_out,
        )
    };

    // The folder is replaced, and something is in the way of the new
    // file of the list, as a disk that takes no more would be.
    fs::remove_dir_all(&games).unwrap();
    with_a_threat(&games, 3);
    let in_the_way = service.state.join(format!("{EXCLUSIONS_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();

    // The scan goes on and scans the folder. The entry could not be
    // taken out: it stays in the list and rests, the caller is not told
    // that anything was taken out, and the log says what was tried and
    // that it is tried again.
    assert_eq!(scanned(&mut user_), (2, 1, 0));
    let listed = admin.exclusions().unwrap();
    assert_eq!(listed.folders.len(), 1);
    assert_eq!(listed.folders[0].stands, Stands::AnotherFolder);
    assert_eq!(
        on_disk(&service.state)["folders"].as_array().unwrap().len(),
        1
    );
    let log = lines(&service.log);
    let tried: Vec<&String> = log
        .iter()
        .filter(|line| line.contains(" and could not be taken out of it: "))
        .collect();
    assert_eq!(tried.len(), 1, "{log:#?}");
    assert!(
        tried[0].starts_with("exclusions: number 1 of the list was over when scan ")
            && tried[0].contains(" started, and could not be taken out of it: ")
            && tried[0]
                .ends_with(". Nothing is left out for it, and it is tried again at the next look"),
        "{}",
        tried[0]
    );
    assert!(
        admin
            .changes(0)
            .unwrap()
            .changes
            .iter()
            .all(|change| change.what != "exclusions.ended")
    );

    // The way is free again: the next scan takes the entry out.
    fs::remove_dir(&in_the_way).unwrap();
    assert_eq!(scanned(&mut user_), (2, 1, 1));
    assert_eq!(admin.exclusions().unwrap().folders, []);
    assert_eq!(
        admin.changes(0).unwrap().changes.pop().unwrap().what,
        "exclusions.ended"
    );
}

#[test]
fn the_status_and_every_scan_say_how_the_list_stands_at_that_moment() {
    let service = Service::new();
    let (_keep, dir) = folder();
    for (name, number) in [("kept", 1), ("open", 2), ("away", 3), ("unasked", 4)] {
        with_a_threat(&dir.join(name), number);
    }
    let (mut admin, mut user_) = (service.administrator(), service.user());
    for (number, name) in ["kept", "open", "away", "unasked"].iter().enumerate() {
        assert_eq!(
            admin.exclude(text(&dir.join(name))).unwrap().added,
            Some(number as u64 + 1)
        );
    }
    // All four are left out, and nobody else can write into any.
    let status = admin.status().unwrap();
    assert_eq!(
        (
            status.exclusions,
            status.exclusions_resting,
            status.exclusions_open
        ),
        (Some(4), Some(0), Some(0))
    );
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (0, 0));
    assert!(
        lines(&service.log)
            .iter()
            .any(|line| line.ends_with(", leaving out 4 folders")),
        "{:?}",
        lines(&service.log)
    );

    // The drive of one is taken out, somebody else can write into
    // another now, and of a third the system does not say who can: that
    // one counts with the open ones, because nobody can say that it is
    // not.
    service.system.is_on_a_drive_that_is_gone("away");
    service.system.can_write("open", EVERYBODY);
    service.system.does_not_say_who_can_write("unasked");
    let status = admin.status().unwrap();
    assert_eq!(
        (
            status.exclusions,
            status.exclusions_resting,
            status.exclusions_open
        ),
        (Some(4), Some(1), Some(2))
    );
    // How long the list is, is told to everybody. How it stands is for
    // whoever may read it, and the folders are not even looked at for
    // anybody else.
    let status = user_.status().unwrap();
    assert_eq!(
        (
            status.exclusions,
            status.exclusions_resting,
            status.exclusions_open
        ),
        (Some(4), None, None)
    );
    // The entry of the third says that nobody looked.
    let listed = admin.exclusions().unwrap();
    assert_eq!(
        listed.folders[3].notes[0],
        "who else can write into it could not be looked at: the stand-in does not say who \
         can write"
    );

    // A scan says how many folders of the list it did not leave out:
    // to its caller with the report, in the history, and in the log at
    // its start and at its end. Whoever set the list has no other way
    // to find out that a folder is scanned after all.
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.folders_left_out, 3);
    assert_eq!(report.stats.detections, 1);
    let history = user_.history(1).unwrap();
    assert_eq!(history.scans[0].end.as_ref().unwrap().list_resting, 1);
    let log = lines(&service.log);
    let rests = ", 1 folder of the list not: it is not there, or is not the folder that was named";
    assert!(
        log.iter().any(|line| line.contains(": started, 1 path, ")
            && line.ends_with(&format!(
                ", leaving out 3 folders, into 2 of which others can write{rests}"
            ))),
        "{log:?}"
    );
    assert!(
        log.iter().any(|line| line.contains(": finished, ")
            && line.ends_with(&format!(", left out: 3 folders{rests}"))),
        "{log:?}"
    );

    // With one folder left out, and that one open, the log says it in
    // the singular.
    for number in [1, 3, 4] {
        admin.include(number).unwrap();
    }
    scan(&mut user_, &dir);
    assert!(
        lines(&service.log)
            .iter()
            .any(|line| line.ends_with(", leaving out 1 folder, into which others can write")),
        "{:?}",
        lines(&service.log)
    );
}

#[test]
fn a_folder_that_is_no_longer_the_same_when_a_scan_ends_is_in_the_log() {
    let service = Service::new();
    let (_keep, dir) = folder();
    for (name, number) in [("games", 1), ("mods", 2), ("maps", 3)] {
        with_a_threat(&dir.join(name), number);
    }
    let (mut admin, mut user_) = (service.administrator(), service.user());
    for name in ["games", "mods", "maps"] {
        admin.exclude(text(&dir.join(name))).unwrap();
    }
    let changed = |log: &Arc<Mutex<Vec<String>>>| -> Vec<String> {
        lines(log)
            .into_iter()
            .filter(|line| line.contains(" left out when the scan started, and when it ended "))
            .collect()
    };

    // A scan during which nothing changes says nothing of the kind.
    let report = scan(&mut user_, &dir);
    assert_eq!(report.stats.folders_left_out, 3);
    assert_eq!(changed(&service.log), [""; 0]);

    // One folder carries its mark when the scan starts and not when it
    // ends: somebody took it off, or put another folder there, while
    // the scan ran. The scan left the place out all the same, as it was
    // set to when it started, and whoever set the list finds out.
    service.system.loses_its_mark_after(&dir.join("mods"), 1);
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    // The scan left all three out, so none "was not left out by this
    // scan", and the caller is told that one was taken out of the list.
    assert_eq!((result.list_resting, result.list_taken_out), (0, 1));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.folders_left_out, 3);
    assert!(report.detections.is_empty());
    let said = changed(&service.log);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].ends_with(
            ": number 2 of the list was left out when the scan started, and when it ended it \
             was no longer the folder that was named, at the place where it was: what stood at \
             that place in between was not scanned"
        ),
        "{said:?}"
    );
    assert!(said[0].starts_with("scan "), "{said:?}");
    // The folder that is over leaves the list then and there, and not
    // only when the next scan starts: the record says when it was
    // seen.
    assert_eq!(
        admin
            .exclusions()
            .unwrap()
            .folders
            .iter()
            .map(|folder| folder.id)
            .collect::<Vec<_>>(),
        [1, 3]
    );
    let ended = admin.changes(0).unwrap().changes.pop().unwrap();
    assert_eq!(ended.what, "exclusions.ended");
    assert_eq!(ended.from["id"], json!(2));
    let reason = ended.reason.unwrap();
    assert!(
        reason.starts_with("when scan ")
            && reason.contains(
                " ended, there was a folder without the mark that the one that was named \
                 carries at its place. "
            ),
        "{reason}"
    );
    // The next scan does not leave it out, and has nothing to say about
    // a change: it never counted for that scan.
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (0, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.folders_left_out, 2);
    assert_eq!(report.stats.detections, 1);
    assert_eq!(changed(&service.log).len(), 1);

    // Two at once: one is gone when the scan ends, and one is at
    // another place.
    service.system.loses_its_mark_after(&dir.join("games"), 1);
    service.system.loses_its_mark_after(&dir.join("maps"), 1);
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (0, 2));
    assert_eq!(admin.exclusions().unwrap().folders, []);
    let said = changed(&service.log);
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said[1].ends_with(
            ": numbers 1 and 3 of the list were left out when the scan started, and when it \
             ended they were no longer the folder that was named, at the place where it was: \
             what stood at that place in between was not scanned"
        ),
        "{said:?}"
    );
}

#[test]
fn the_folder_is_opened_with_the_callers_rights_and_not_without_them() {
    let service = Service::new();
    let (_keep, dir) = folder();
    tree(&dir, 1, 1);

    // The caller's rights are taken on once, for the one opening of the
    // path that the caller wrote. Everything after that is asked of the
    // place, with the service's own.
    let rights = Counted::new();
    let (mut admin, _serving) = caller_lending(
        &service.server,
        administrator(ADMINISTRATOR),
        Lends::These(rights.clone()),
    );
    assert_eq!(
        admin.exclude(text(&dir.join("found"))).unwrap().added,
        Some(1)
    );
    assert_eq!(rights.taken(), 1);
    // Reading the list opens nothing as the caller.
    admin.exclusions().unwrap();
    assert_eq!(rights.taken(), 1);
    // A scan that leaves a folder out still reads with its caller's
    // rights: to ask whether the path is there, to list, and to open
    // the one file that is left to open.
    let report = scan(&mut admin, &dir);
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(report.stats.files_scanned, 1);
    assert_eq!(rights.taken(), 4);
    // And neither does taking a folder back.
    admin.include(1).unwrap();
    assert_eq!(rights.taken(), 4);

    // A caller whose rights are not to be had gets no folder opened
    // with the service's in their place.
    let (mut without, _serving) = caller_lending(
        &service.server,
        administrator(ADMINISTRATOR),
        Lends::Nothing,
    );
    let (code, message) = refusal(without.exclude(text(&dir.join("found"))));
    assert_eq!(code, ErrorCode::NotAllowed);
    assert!(
        message.contains("the service opens the folder with the caller's own rights"),
        "{message}"
    );
    assert_eq!(without.exclusions().unwrap().folders, []);

    // And rights that cannot be taken on at that moment.
    let (mut refused, _serving) = caller_lending(
        &service.server,
        administrator(ADMINISTRATOR),
        Lends::These(Counted::that_last(0)),
    );
    let (code, message) = refusal(refused.exclude(text(&dir.join("found"))));
    assert_eq!(code, ErrorCode::Internal);
    assert!(
        message.contains("the caller's rights could not be taken on")
            && message.contains("nothing is opened with the service's own instead"),
        "{message}"
    );
    assert_eq!(refused.exclusions().unwrap().folders, []);
}

#[test]
fn the_log_says_once_for_a_scan_that_the_system_did_not_tell_where_files_are() {
    let service = Service::new();
    let (_keep, dir) = folder();
    tree(&dir, 3, 2);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    admin.exclude(text(&dir.join("found"))).unwrap();
    // The system has no answer about two of the three files that the
    // scan opens.
    service.system.has_no_place("00000.bin");
    service.system.has_no_place("00001.bin");

    let report = scan(&mut user_, &dir);
    // They were scanned, and the folder was left out by its own answer.
    assert_eq!(report.stats.files_scanned, 3);
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(report.stats.places_not_told, 2);
    assert_eq!(
        report.place_not_told_because.as_deref(),
        Some("where it is: the stand-in does not say")
    );
    let said: Vec<String> = lines(&service.log)
        .into_iter()
        .filter(|line| line.contains("the system did not say where"))
        .collect();
    assert_eq!(
        said,
        [
            "scan 1: the system did not say where 2 files or folders are, and nothing of that \
             was left out; the first time: where it is: the stand-in does not say"
        ]
    );
    // A scan that asks nothing, because the list is empty, says nothing
    // of the kind.
    admin.include(1).unwrap();
    let report = scan(&mut user_, &dir);
    assert_eq!(report.stats.places_not_told, 0);
    assert_eq!(report.stats.detections, 2);
}

/// The same folder by another path is the same folder: the list goes by
/// where a folder is and which folder it is, and shows both the path
/// that was written and the place.
#[cfg(unix)]
#[test]
fn a_folder_that_is_named_through_a_link_is_left_out_where_it_really_is() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let dir = fs::canonicalize(dir).unwrap();
    with_a_threat(&dir.join("real").join("games"), 1);
    std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
    let (mut admin, mut user_) = (service.administrator(), service.user());

    let through_the_link = dir.join("link").join("games");
    let answer = admin.exclude(text(&through_the_link)).unwrap();
    let entry = &answer.folders[0];
    assert_eq!(entry.written, text(&through_the_link));
    assert_eq!(entry.place, text(&dir.join("real").join("games")));
    // By its real path it is in the list already.
    let (code, message) = refusal(admin.exclude(text(&dir.join("real").join("games"))));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        message.contains("it is left out already, as number 1"),
        "{message}"
    );

    // A scan leaves it out whichever way it comes.
    for root in [dir.join("real"), through_the_link.clone(), dir.join("link")] {
        let report = scan(&mut user_, &root);
        assert_eq!(report.stats.folders_left_out, 1, "{}", root.display());
        assert!(report.detections.is_empty());
    }
    // The link goes and a folder with another threat takes its name:
    // that is not the folder that was named, and it is not at its
    // place. It is scanned.
    fs::remove_file(dir.join("link")).unwrap();
    with_a_threat(&through_the_link, 2);
    let report = scan(&mut user_, &dir);
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(report.stats.detections, 1);
    assert_eq!(
        report.detections[0].path,
        through_the_link.join("threat.bin")
    );
}

/// A folder that was moved is still the same folder, and its old name
/// may still lead to it, through a link that was put where a folder
/// above it was. The service does not go through that link to see:
/// whoever may write above a folder of the list could send the service
/// anywhere in that way, and what is at the end of a link has been
/// spoken to by the time anybody can ask where it is. The entry rests
/// and says why, and the folder is scanned where it is now.
#[cfg(unix)]
#[test]
fn a_folder_that_is_reached_through_a_link_further_up_is_not_looked_at_and_is_scanned() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let dir = fs::canonicalize(dir).unwrap();
    with_a_threat(&dir.join("real").join("games"), 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    admin
        .exclude(text(&dir.join("real").join("games")))
        .unwrap();
    let above = service.system.place_at(&dir).names.len();

    fs::rename(dir.join("real"), dir.join("moved")).unwrap();
    std::os::unix::fs::symlink(dir.join("moved"), dir.join("real")).unwrap();
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::NotLookedAt);
    assert_eq!(
        entry.notes,
        [format!(
            "the service could not look at the folder (there is a link on the way to it, at \
             name {} of {} from the top, and the service does not go through a link to see \
             what is behind it): nothing is left out for this entry while that is so, and the \
             entry stays",
            above + 1,
            above + 2
        )]
    );
    // The folder is scanned, where a scan comes to it, and nothing is
    // taken out of the list: a link on the way is no answer about the
    // folder.
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.detections, 1);
    assert_eq!(report.left_out, []);
    assert_eq!(report.stats.links_not_followed, 1);

    // The link is gone and the folder is back where it was: left out
    // as before, under its number.
    fs::remove_file(dir.join("real")).unwrap();
    fs::rename(dir.join("moved"), dir.join("real")).unwrap();
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!((entry.id, entry.stands), (1, Stands::LeftOut));
    let report = scan(&mut user_, &dir);
    assert!(report.detections.is_empty());
    assert_eq!(
        report.left_out,
        [LeftOut {
            path: dir.join("real").join("games"),
            folder: true,
            root: false
        }]
    );
}

/// A path that is long is shown without its middle, in an answer and in
/// the record, and is kept whole in the file. A place that is longer
/// than the list takes is refused: its own path is too long to be
/// named in a request, and a link to it is not.
#[cfg(unix)]
#[test]
fn a_long_path_is_shown_without_its_middle_and_a_place_that_is_too_long_is_refused() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let dir = fs::canonicalize(dir).unwrap();
    let mut long = dir.clone();
    for level in 0..6 {
        long.push(format!("{}{level}", "n".repeat(200)));
    }
    fs::create_dir_all(&long).unwrap();
    assert!(text(&long).len() > 1200 && text(&long).len() < 2000);
    let mut admin = service.administrator();

    let answer = admin.exclude(text(&long)).unwrap();
    let entry = &answer.folders[0];
    assert!(entry.written.len() <= 600, "{}", entry.written.len());
    assert!(entry.written.contains("[...]"));
    assert!(entry.written.starts_with(&text(&dir)));
    assert!(entry.written.ends_with("n5"));
    assert_eq!(entry.place, entry.written);
    // The file has it whole.
    assert_eq!(
        on_disk(&service.state)["folders"][0]["as"],
        json!(text(&long))
    );
    // The record has it in a line that fits, and has the line.
    let record = admin.changes(0).unwrap();
    assert_eq!(record.notes, [""; 0]);
    for field in ["as", "place"] {
        let recorded = record.changes[0].to[field].as_str().unwrap();
        assert!(
            recorded.len() <= 300 && recorded.contains("[...]"),
            "{recorded}"
        );
        assert!(recorded.ends_with("n5"));
    }
    // And a scan leaves it out.
    assert_eq!(scan(&mut admin, &dir).stats.folders_left_out, 1);

    let mut longer = long.clone();
    for level in 0..5 {
        longer.push(format!("{}{level}", "m".repeat(200)));
    }
    fs::create_dir_all(&longer).unwrap();
    std::os::unix::fs::symlink(&longer, dir.join("short")).unwrap();
    // By its own path it cannot even be asked for.
    let (code, message) = refusal(admin.exclude(text(&longer)));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(message.contains("is named in at most 2000"), "{message}");
    // By the link it can, and then the place is what is measured.
    let (code, message) = refusal(admin.exclude(text(&dir.join("short"))));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        message.contains("the place where it really is takes ")
            && message.contains(" bytes to write, and the list takes a place of at most 2000"),
        "{message}"
    );
    assert_eq!(admin.exclusions().unwrap().folders.len(), 1);
}

/// A folder below whose name is not text has no place, so nobody can go
/// on from it: the look below did not get everywhere, and says so.
#[cfg(unix)]
#[test]
fn a_folder_below_that_has_no_place_is_not_looked_at_and_the_entry_says_so() {
    use std::os::unix::ffi::OsStrExt;

    let service = Service::new();
    let (_keep, dir) = folder();
    fs::create_dir_all(dir.join("odd").join("plain")).unwrap();
    fs::create_dir(dir.join("odd").join(std::ffi::OsStr::from_bytes(&[0xff]))).unwrap();
    let answer = service
        .administrator()
        .exclude(text(&dir.join("odd")))
        .unwrap();
    assert_eq!(
        answer.folders[0].notes,
        [
            "when it was named, 1 folder below it was looked at, and none was found that \
             others can write into; not everything below it was looked at"
        ]
    );
}

/// A folder below that cannot be listed was looked at itself, and what
/// is below it was not. The entry says that this is not everything.
#[test]
fn a_folder_below_that_cannot_be_listed_leaves_the_look_incomplete_and_the_entry_says_so() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let top = dir.join("top");
    fs::create_dir_all(top.join("plain")).unwrap();
    fs::create_dir_all(top.join("unlisted").join("inner")).unwrap();
    service.system.cannot_be_listed("unlisted");
    let answer = service.administrator().exclude(text(&top)).unwrap();
    assert_eq!(
        answer.folders[0].notes,
        [
            "when it was named, 2 folders below it were looked at, and none was found that \
             others can write into; not everything below it was looked at"
        ]
    );
    assert_eq!(
        on_disk(&service.state)["folders"][0]["below"],
        serde_json::json!({"looked_at": 2, "all": false})
    );
}

/// A folder is known by its number, by who owns it and by its mark. A
/// file system may give the number of a folder that is gone to a new
/// one, and somebody who makes folders and removes them often enough
/// can bring that about. Such a folder has the number and, if its
/// maker is not the owner of the one that was named, not the owner. No
/// test can make a number come round, so the stand-in says of the
/// folder, which has its number and its mark, that it belongs to
/// somebody else now.
#[test]
fn a_folder_with_the_number_of_the_one_that_was_named_and_another_owner_is_not_left_out() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    let games = dir.join("games");
    with_a_threat(&games, 1);
    let (mut admin, mut user_) = (service.administrator(), service.user());
    admin.exclude(text(&games)).unwrap();
    // Who owns it is in the file, as the system writes it.
    let owner = on_disk(&service.state)["folders"][0]["owner"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(scan(&mut user_, &dir).detections.is_empty());

    // If the system does not say whose it is, the service could not
    // look. Nothing is left out for the entry, and it stays, through a
    // scan as well.
    service.system.is_owned_by("games", None);
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::NotLookedAt);
    assert_eq!(
        entry.notes,
        [
            "the service could not look at the folder (the system does not say who owns it: \
             the stand-in does not say whose it is): nothing is left out for this entry while \
             that is so, and the entry stays"
        ]
    );
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 0));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.detections, 1);

    // With its owner again, it is the folder that was named.
    service.system.is_owned_by("games", Some(&owner));
    assert_eq!(
        admin.exclusions().unwrap().folders[0].stands,
        Stands::LeftOut
    );
    assert!(scan(&mut user_, &dir).detections.is_empty());

    // The number, the mark, and another owner: the list says what is
    // there, and the next scan reads the folder and takes the entry
    // out.
    service.system.is_owned_by("games", Some("somebody else"));
    let entry = admin.exclusions().unwrap().folders.remove(0);
    assert_eq!(entry.stands, Stands::AnotherFolder);
    assert_eq!(
        entry.notes,
        [
            "there is a folder with another owner at its place now, which is scanned. The \
             next scan takes this entry out of the list: name the folder that is to be left \
             out, if one is"
        ]
    );
    let result = user_.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!((result.list_resting, result.list_taken_out), (1, 1));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(report.left_out.is_empty());
    assert_eq!(report.stats.detections, 1);
    assert!(
        lines(&service.log)
            .iter()
            .any(|line| line.contains(", 1 folder of the list not: ")),
        "{:?}",
        lines(&service.log)
    );
    assert_eq!(admin.exclusions().unwrap().folders, []);
    let reason = admin
        .changes(0)
        .unwrap()
        .changes
        .pop()
        .unwrap()
        .reason
        .unwrap();
    assert!(
        reason.contains(" started, there was a folder with another owner at its place. "),
        "{reason}"
    );
    // With the owner that it had, it is not left out either: no entry
    // is left for it.
    service.system.is_owned_by("games", Some(&owner));
    assert_eq!(scan(&mut user_, &dir).stats.detections, 1);

    // A folder that changed hands for good is named again, as what it
    // is now.
    service.system.is_owned_by("games", Some("somebody else"));
    let named = admin.exclude(text(&games)).unwrap();
    assert_eq!(named.added, Some(2));
    assert_eq!(named.folders.len(), 1);
    assert_eq!(named.folders[0].stands, Stands::LeftOut);
    assert_eq!(
        on_disk(&service.state)["folders"][0]["owner"],
        "somebody else"
    );
    assert!(scan(&mut user_, &dir).detections.is_empty());
    // And as that, it is in the list once.
    let (code, message) = refusal(admin.exclude(text(&games)));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        message.ends_with("it is left out already, as number 2"),
        "{message}"
    );
    // The next start reads the list and finds the folder as it was
    // named.
    drop((admin, user_));
    service.started_again();
    let (mut admin, mut user_) = (service.administrator(), service.user());
    let listed = admin.exclusions().unwrap();
    assert_eq!(listed.folders.len(), 1);
    assert!(listed.notes.is_empty(), "{:?}", listed.notes);
    assert!(scan(&mut user_, &dir).detections.is_empty());

    // A folder of which the system does not say whose it is cannot be
    // named.
    with_a_threat(&dir.join("nobodys"), 2);
    service.system.is_owned_by("nobodys", None);
    let (code, message) = refusal(admin.exclude(text(&dir.join("nobodys"))));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        message.contains(
            "the system does not say who owns it (the stand-in does not say whose it is), and \
             a folder is known by that, its number and its mark"
        ),
        "{message}"
    );
}
