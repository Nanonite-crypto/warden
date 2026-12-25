//! The service's settings: who reads them, who changes them, what a scan
//! makes of them, and what is still there after the service was stopped
//! and started.
//!
//! The service's side is the real one, and the connection is two ends in
//! the same process, so these tests run the same way on every system. A
//! caller is who the test says it is. The same with two real users of a
//! Windows and the installed service is in `installed.rs`.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use warden_engine::{ArchiveOptions, HashDetector, ScanOptions, ScanReport, Scanner};
use warden_ipc::frame::{read_frame, write_frame};
use warden_ipc::{
    By, Change, Client, ClientError, ClientMessage, ErrorCode, PROTOCOL,
    REVOCATION_LISTS_BY_DEFAULT, ScanEvent, ServerMessage, Setting, Settings, memory,
};
use warden_service::state::KeptVetting;
use warden_service::{Config, RECORD_FILE, kept_files};

use common::{
    administrator, caller_from, connection_from, folder, scanner, server, server_keeping,
    slow_scanner, text, threat, tree, user, zip_of,
};

/// The file of the settings in the folder of the state.
const SETTINGS_FILE: &str = "settings.json";

/// A user of the computer without an administrator's rights, and one
/// with them, by names as Windows writes users.
const USER: &str = "S-1-5-21-7-7-7-1001";
const ADMINISTRATOR: &str = "S-1-5-21-7-7-7-500";

/// Long enough for anything that should happen at once, on a machine
/// that is busy with other tests.
const SOON: Duration = Duration::from_secs(20);

/// The code and the words of a request that the service refused.
fn refusal<T>(answer: Result<T, ClientError>) -> (ErrorCode, String) {
    match answer {
        Err(ClientError::Service { code, message }) => (code, message),
        Err(other) => panic!("not a refusal by the service: {other}"),
        Ok(_) => panic!("the request was carried out"),
    }
}

/// A scan of `dir` for `client`, and its report.
fn scan(client: &mut Client<memory::Stream>, dir: &Path) -> ScanReport {
    let result = client.scan(vec![text(dir)], &mut |_| {}).unwrap();
    serde_json::from_value(result.report).unwrap()
}

/// What the file of the settings holds.
fn on_disk(state: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(state.join(SETTINGS_FILE)).unwrap()).unwrap()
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

fn lines(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().unwrap().clone()
}

/// The settings while a file of them cannot be used, and until an
/// administrator has set them again: as the program comes, but for the
/// lists of revoked certificates. Somebody may have switched those off
/// in the file, and what the file held is not known, so they are off.
fn in_place_of_a_file() -> Settings {
    Settings {
        revocation_lists: false,
        ..Settings::default()
    }
}

/// What the log says at a start with such settings, where the program
/// comes with the lists on: what is not as the program comes.
const LISTS_NOT_FETCHED: &str = "settings: lists of revoked certificates are not fetched";

#[test]
fn a_service_without_a_folder_has_the_defaults_and_they_stay() {
    let server = server(scanner(), Config::installed());
    let (mut client, service) = caller_from(&server, administrator(ADMINISTRATOR));

    assert_eq!(client.settings().unwrap(), (Settings::default(), vec![]));
    assert!(Settings::default().archives);

    // Not even an administrator changes what is not kept: a setting that
    // the next start forgets would be worse than none.
    let (code, message) = refusal(client.set(Setting::Archives(false)));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(
        message.contains("without a folder for its state"),
        "{message}"
    );
    let (code, message) = refusal(client.changes(0));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(message.contains("keeps no record"), "{message}");

    // Nothing was changed, and the connection goes on.
    assert_eq!(client.settings().unwrap(), (Settings::default(), vec![]));
    assert!(client.status().unwrap().notes.is_empty());

    drop(client);
    service.join().unwrap();
}

#[test]
fn an_administrator_changes_a_setting_and_a_user_reads_it_and_is_refused_the_change() {
    let (_keep, state) = folder();
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    // Every caller reads the settings.
    assert_eq!(user_.settings().unwrap(), (Settings::default(), vec![]));

    // A caller without an administrator's rights is refused the change,
    // by a code of its own, and is not told who changed what either.
    let (code, message) = refusal(user_.set(Setting::Archives(false)));
    assert_eq!(code, ErrorCode::NeedsAdministrator);
    assert!(message.contains("nothing was changed"), "{message}");
    let (code, _) = refusal(user_.changes(0));
    assert_eq!(code, ErrorCode::NeedsAdministrator);

    // Nothing was changed by that: not what a caller is told, not the
    // disk, not the record. And the connection goes on.
    assert_eq!(user_.settings().unwrap().0, Settings::default());
    assert!(!state.join(SETTINGS_FILE).exists());
    assert_eq!(admin.changes(0).unwrap().changes, []);

    // An administrator changes it, and is answered with the settings as
    // they are now.
    let before = OffsetDateTime::now_utc() - time::Duration::seconds(2);
    assert_eq!(
        admin.set(Setting::Archives(false)).unwrap(),
        (
            Settings {
                archives: false,
                ..Settings::default()
            },
            vec![]
        )
    );
    let after = OffsetDateTime::now_utc() + time::Duration::seconds(2);

    // The user reads the change, and so does the disk, with the number
    // of the file's layout and nothing else beside the file.
    assert_eq!(
        user_.settings().unwrap().0,
        Settings {
            archives: false,
            ..Settings::default()
        }
    );
    assert_eq!(
        on_disk(&state),
        json!({"archives": false, "revocation_lists": true, "layout": 2})
    );
    assert_eq!(names(&state), [RECORD_FILE, SETTINGS_FILE]);

    // Who changed what, and when, is written down for administrators.
    let record = admin.changes(0).unwrap();
    assert_eq!(record.omitted, 0);
    assert_eq!(record.notes, Vec::<String>::new());
    let [change] = record.changes.as_slice() else {
        panic!("not one change: {:?}", record.changes);
    };
    assert_eq!((change.by, change.who.as_str()), (By::User, ADMINISTRATOR));
    assert_eq!(change.reason, None);
    assert_eq!(change.what, "settings.archives");
    assert_eq!((&change.from, &change.to), (&json!(true), &json!(false)));
    let at = OffsetDateTime::parse(&change.at, &Rfc3339).unwrap();
    assert!(before <= at && at <= after, "{}", change.at);
    // The file has it as one line of JSON.
    let file = fs::read_to_string(state.join(RECORD_FILE)).unwrap();
    assert_eq!(file.lines().count(), 1);
    assert_eq!(
        serde_json::from_str::<Change>(file.trim_end()).unwrap(),
        *change
    );
    // And the service's log says it too.
    assert!(
        lines(&log).contains(&format!(
            "settings.archives changed from true to false by {ADMINISTRATOR}"
        )),
        "{:?}",
        lines(&log)
    );

    // Setting it to what it is already is no change.
    assert_eq!(
        admin.set(Setting::Archives(false)).unwrap().0,
        Settings {
            archives: false,
            ..Settings::default()
        }
    );
    assert_eq!(admin.changes(0).unwrap().changes.len(), 1);

    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn what_was_set_is_still_there_when_the_service_was_stopped_and_started() {
    let (_keep, state) = folder();
    {
        let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
        let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
        admin.set(Setting::Archives(false)).unwrap();
        drop(admin);
        service.join().unwrap();
    }

    // Another service with the same folder: the one after a restart.
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    assert_eq!(
        user_.settings().unwrap(),
        (
            Settings {
                archives: false,
                ..Settings::default()
            },
            vec![]
        )
    );
    // What is not the default is in the log of the start.
    assert_eq!(lines(&log), ["settings: archives are not unpacked"]);
    // The record of changes was kept as well, and goes on.
    admin.set(Setting::Archives(true)).unwrap();
    let changes = admin.changes(0).unwrap().changes;
    assert_eq!(
        changes
            .iter()
            .map(|change| (change.from.clone(), change.to.clone()))
            .collect::<Vec<_>>(),
        [(json!(true), json!(false)), (json!(false), json!(true))]
    );

    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();
}

/// A folder with a few harmless files and one archive that holds what
/// the test database calls a threat.
fn with_a_packed_threat(dir: &Path) {
    tree(dir, 3, 0);
    fs::write(
        dir.join("packed.zip"),
        zip_of(&[("inside/payload.bin", &threat(7))]),
    )
    .unwrap();
}

#[test]
fn a_scan_unpacks_archives_or_leaves_them_closed_as_the_setting_says() {
    let (_keep, state) = folder();
    let (_keep_too, dir) = folder();
    with_a_packed_threat(&dir);
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    // As it is installed, the service looks inside archives.
    let found = scan(&mut user_, &dir);
    assert!(found.archives);
    assert_eq!(found.stats.detections, 1);
    assert_eq!(found.detections[0].path, dir.join("packed.zip"));
    assert_eq!(found.stats.archives_unpacked, 1);

    // Switched off, the same scan by the same user finds nothing, and
    // its report says why that means little: nobody looked.
    admin.set(Setting::Archives(false)).unwrap();
    let missed = scan(&mut user_, &dir);
    assert!(!missed.archives);
    assert_eq!(missed.stats.detections, 0);
    assert_eq!(missed.stats.files_scanned, found.stats.files_scanned);
    assert_eq!(missed.stats.archives_unpacked, 0);
    // The same signatures: the setting changed nothing else.
    assert_eq!(missed.detectors, found.detectors);

    // And on again.
    admin.set(Setting::Archives(true)).unwrap();
    let again = scan(&mut user_, &dir);
    assert!(again.archives);
    assert_eq!(again.detections, found.detections);

    // The log has with each scan whether it unpacked.
    let started: Vec<String> = lines(&log)
        .into_iter()
        .filter(|line| line.contains(": started"))
        .collect();
    assert_eq!(
        started,
        [
            "scan 1: started, 1 path, with the caller's rights",
            "scan 2: started, 1 path, with the caller's rights, archives not unpacked",
            "scan 3: started, 1 path, with the caller's rights",
        ]
    );

    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn a_scan_goes_by_the_setting_as_it_was_when_the_scan_started() {
    // Thirty archives with a threat in each, and a scanner with one
    // worker that takes a moment over every file and every member: a
    // scan of three seconds, long enough to change the setting under it.
    const ARCHIVES: u32 = 30;
    let (_keep, state) = folder();
    let (_keep_too, dir) = folder();
    for number in 0..ARCHIVES {
        fs::write(
            dir.join(format!("{number:02}.zip")),
            zip_of(&[("payload.bin", &threat(number))]),
        )
        .unwrap();
    }
    let (server, _log) = server_keeping(
        slow_scanner(Duration::from_millis(50)),
        Config::installed(),
        &state,
    );
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    // The scan runs on a thread of its own and says when it was taken.
    let (accepted, was_accepted) = std::sync::mpsc::channel();
    let root = text(&dir);
    let scanning = thread::spawn(move || {
        let result = user_
            .scan(vec![root], &mut |event| {
                if let ScanEvent::Accepted { job } = event {
                    accepted.send(job).unwrap();
                }
            })
            .unwrap();
        (user_, result)
    });
    let job = was_accepted.recv_timeout(SOON).unwrap();

    // While it runs, archives are switched off.
    admin.set(Setting::Archives(false)).unwrap();
    assert_eq!(
        admin.status().unwrap().jobs,
        [job],
        "the scan was over before the setting was changed, and the test shows nothing"
    );

    // The scan that was running goes on as it began: it unpacks them
    // all, and says that it did.
    let (mut user_, result) = scanning.join().unwrap();
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(report.archives);
    assert_eq!(report.stats.detections, u64::from(ARCHIVES));

    // The next one does not.
    let next = scan(&mut user_, &dir);
    assert!(!next.archives);
    assert_eq!(next.stats.detections, 0);

    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn a_file_of_settings_that_cannot_be_understood_is_put_aside_and_that_is_said_until_they_are_set() {
    let (_keep, state) = folder();
    // What half a file looks like, or one that somebody edited by hand.
    fs::write(state.join(SETTINGS_FILE), "{\"archives\": fal").unwrap();

    let aside = format!("{SETTINGS_FILE}.broken-1");
    let saying = |notes: &[String]| {
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains(&format!("put aside as {aside}"))
                && notes[0].contains("until an administrator has set the settings again"),
            "{notes:?}"
        );
    };

    // Twice: the second service is the one after a restart, and it has
    // to say the same, from the file that is still there. A note that
    // was only in memory would be gone.
    for start in 1..=2 {
        let (server, log) = server_keeping(scanner(), Config::installed(), &state);
        let (mut user_, service) = caller_from(&server, user(USER));
        // The service runs, with what stands in for a file that
        // cannot be used: the defaults, but for the lists of revoked
        // certificates, which somebody may have switched off in it.
        let (settings, notes) = user_.settings().unwrap();
        assert_eq!(settings, in_place_of_a_file());
        saying(&notes);
        saying(&user_.status().unwrap().notes);
        // The log has the same, and at the start that found the file
        // also what was wrong with it. And what is not as the program
        // comes, as at every start.
        let logged = lines(&log);
        saying(&logged[..1]);
        if start == 1 {
            assert_eq!(logged.len(), 3, "{logged:?}");
            assert!(
                logged[1]
                    .starts_with("the settings that were found could not be used: it is not JSON"),
                "{logged:?}"
            );
        } else {
            assert_eq!(logged.len(), 2, "{logged:?}");
        }
        assert_eq!(logged.last().unwrap(), LISTS_NOT_FETCHED);
        // The file was moved and not written over, and not moved twice.
        assert_eq!(
            fs::read_to_string(state.join(&aside)).unwrap(),
            "{\"archives\": fal"
        );
        assert_eq!(names(&state), [RECORD_FILE.to_owned(), aside.clone()]);
        // A caller without the rights cannot make the note go away.
        let (code, _) = refusal(user_.set(Setting::Archives(true)));
        assert_eq!(code, ErrorCode::NeedsAdministrator, "start {start}");
        drop(user_);
        service.join().unwrap();
    }

    // The record has it once, as what the service did, at the start
    // that found the file: that is when the settings stopped holding.
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
    let changes = admin.changes(0).unwrap().changes;
    let [lost] = changes.as_slice() else {
        panic!("not one line: {changes:?}");
    };
    assert_eq!(
        (lost.by, lost.who.as_str(), lost.what.as_str()),
        (By::Service, "", "settings")
    );
    // What holds since, and why: the settings that stand in for the
    // file, and the name under which the file is to be found.
    assert_eq!(
        (&lost.from, &lost.to),
        (
            &Value::Null,
            &json!({"archives": true, "revocation_lists": false})
        )
    );
    let reason = lost.reason.as_deref().unwrap();
    assert!(
        reason.starts_with("the file could not be used (it is not JSON: ")
            && reason.ends_with(&format!("); it was put aside as {aside}")),
        "{reason}"
    );

    // An administrator sets the settings again, here to what they are:
    // that is the word that somebody has seen to it. What the change
    // did not name is written as it stood, the lists off.
    assert_eq!(
        admin.set(Setting::Archives(true)).unwrap(),
        (in_place_of_a_file(), vec![])
    );
    assert!(admin.status().unwrap().notes.is_empty());
    assert_eq!(
        on_disk(&state),
        json!({"archives": true, "revocation_lists": false, "layout": 2})
    );
    // Nothing was changed by that, and the record still says who made
    // the note go away: the one who has seen to the file.
    let changes = admin.changes(0).unwrap().changes;
    assert_eq!(changes.len(), 2, "{changes:?}");
    let seen = &changes[1];
    assert_eq!(
        (seen.by, seen.who.as_str(), seen.what.as_str()),
        (By::User, ADMINISTRATOR, "settings.seen_to")
    );
    assert_eq!((&seen.from, &seen.to), (&json!([aside]), &Value::Null));
    // Set once more, there is nothing left to see to, and no line.
    admin.set(Setting::Archives(true)).unwrap();
    assert_eq!(admin.changes(0).unwrap().changes.len(), 2);
    // What was put aside is kept, under a name that says it was seen.
    assert_eq!(
        names(&state),
        [
            RECORD_FILE.to_owned(),
            SETTINGS_FILE.to_owned(),
            format!("{aside}.seen")
        ]
    );
    drop(admin);
    service.join().unwrap();

    // And the next start has nothing to say about a file. The settings
    // are somebody's again, as that administrator's change wrote them:
    // the lists are off, which the log says at every start, as it says
    // whatever is not as the program comes.
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut user_, service) = caller_from(&server, user(USER));
    assert_eq!(user_.settings().unwrap(), (in_place_of_a_file(), vec![]));
    assert_eq!(lines(&log), [LISTS_NOT_FETCHED]);
    drop(user_);
    service.join().unwrap();
}

/// A look at the files of the state that finds those whose names are on
/// a list open to the users of the computer, in the words of Windows'
/// own look, and passes every other.
fn refusing(names: &Arc<Mutex<Vec<&'static str>>>) -> KeptVetting {
    let names = Arc::clone(names);
    Arc::new(move |file: &Path| {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        Ok(if names.lock().unwrap().contains(&name.as_str()) {
            Err("its access rights give S-1-5-32-545 the rights 0x1301bf".to_owned())
        } else {
            Ok(())
        })
    })
}

#[test]
fn settings_that_a_caller_could_have_written_are_not_the_settings() {
    // The installed service runs as the system, in a folder that users
    // are kept out of. A file in it has access rights of its own, and
    // one that an administrator moved there brought them along. Here a
    // file of settings is there that says "do not unpack archives",
    // well formed, and that a user could have written.
    let (_keep, state) = folder();
    let planted = "{\"archives\": false, \"layout\": 1}\n";
    fs::write(state.join(SETTINGS_FILE), planted).unwrap();
    let open = Arc::new(Mutex::new(vec![SETTINGS_FILE]));
    let vet = refusing(&open);

    let aside = format!("{SETTINGS_FILE}.broken-1");
    {
        let (server, log) =
            common::server_keeping_closed(scanner(), Config::installed(), &state, &vet);
        let (mut user_, user_service) = caller_from(&server, user(USER));
        let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

        // It is not read: archives are unpacked.
        let (settings, notes) = user_.settings().unwrap();
        assert_eq!(settings, in_place_of_a_file());
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].contains(&format!("put aside as {aside}")),
            "{notes:?}"
        );
        // The file is there to be looked at, as it was found.
        assert_eq!(fs::read_to_string(state.join(&aside)).unwrap(), planted);
        assert!(!state.join(SETTINGS_FILE).exists());
        // Why, in the log and in the record.
        let why = "it is not closed to the users of this computer: its access rights give \
                   S-1-5-32-545 the rights 0x1301bf";
        assert!(
            lines(&log).contains(&format!(
                "the settings that were found could not be used: {why}"
            )),
            "{:?}",
            lines(&log)
        );
        let changes = admin.changes(0).unwrap().changes;
        assert_eq!(changes.len(), 1);
        assert_eq!(
            (changes[0].by, changes[0].what.as_str()),
            (By::Service, "settings")
        );
        assert_eq!(
            changes[0].reason,
            Some(format!(
                "the file could not be used ({why}); it was put aside as {aside}"
            ))
        );

        // An administrator sets them. The file that the service writes
        // is one of its own making.
        admin.set(Setting::Archives(false)).unwrap();
        drop((user_, admin));
        user_service.join().unwrap();
        admin_service.join().unwrap();
    }

    // The file that the service wrote passes the look, and holds.
    open.lock().unwrap().clear();
    let (server, _log) =
        common::server_keeping_closed(scanner(), Config::installed(), &state, &vet);
    let (mut user_, service) = caller_from(&server, user(USER));
    assert_eq!(
        user_.settings().unwrap(),
        (
            Settings {
                archives: false,
                ..in_place_of_a_file()
            },
            vec![]
        )
    );
    drop(user_);
    service.join().unwrap();
}

#[test]
fn a_record_that_a_caller_could_have_written_is_put_aside_and_the_new_one_says_so() {
    let (_keep, state) = folder();
    // A record with a line that never happened, in a file that a user
    // could have written, and the record before it likewise.
    let forged = serde_json::to_string(&Change {
        at: "2026-12-01T00:00:00Z".to_owned(),
        by: By::User,
        who: ADMINISTRATOR.to_owned(),
        what: "settings.archives".to_owned(),
        from: json!(true),
        to: json!(false),
        reason: None,
    })
    .unwrap();
    let before = format!("{RECORD_FILE}.1");
    fs::write(state.join(RECORD_FILE), format!("{forged}\n")).unwrap();
    fs::write(state.join(&before), format!("{forged}\n")).unwrap();
    let open = Arc::new(Mutex::new(vec![RECORD_FILE, "changes.jsonl.1"]));
    let vet = refusing(&open);

    let (server, log) = common::server_keeping_closed(scanner(), Config::installed(), &state, &vet);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));

    // Neither is read back. The new record begins with what the service
    // did, once for each file.
    let record = admin.changes(0).unwrap();
    assert_eq!(record.notes, Vec::<String>::new());
    assert_eq!(record.changes.len(), 2, "{:?}", record.changes);
    for (change, name) in record.changes.iter().zip([RECORD_FILE, before.as_str()]) {
        assert_eq!(
            (change.by, change.who.as_str(), change.what.as_str()),
            (By::Service, "", "record")
        );
        assert_eq!((&change.from, &change.to), (&Value::Null, &Value::Null));
        let reason = change.reason.as_deref().unwrap();
        assert!(
            reason.contains("not closed to the users of this computer")
                && reason.ends_with(&format!(
                    "it was put aside as {name}.broken-1, and the record goes on in a new file"
                )),
            "{reason}"
        );
    }
    assert_eq!(
        lines(&log)
            .iter()
            .filter(|line| line.starts_with("a record of changes was put aside as "))
            .count(),
        2
    );
    // The files are there as they were found, and all of them are on
    // the list of what the state can leave.
    assert_eq!(
        names(&state),
        [
            RECORD_FILE.to_owned(),
            format!("{before}.broken-1"),
            format!("{RECORD_FILE}.broken-1"),
        ]
    );
    assert_eq!(
        fs::read_to_string(state.join(format!("{RECORD_FILE}.broken-1"))).unwrap(),
        format!("{forged}\n")
    );
    // And the record goes on from here.
    admin.set(Setting::Archives(false)).unwrap();
    assert_eq!(admin.changes(0).unwrap().changes.len(), 3);
    drop(admin);
    service.join().unwrap();
    drop(server);
    for file in kept_files(&state) {
        let _ = fs::remove_file(file);
    }
    assert_eq!(names(&state), Vec::<String>::new());
}

#[test]
fn a_file_that_cannot_be_looked_at_is_neither_read_nor_written_over() {
    // The look itself fails: the file is held by another program, say.
    // Then nothing is known about it, and it is left where it is.
    let (_keep, state) = folder();
    let there = "{\"archives\": false, \"layout\": 1}\n";
    fs::write(state.join(SETTINGS_FILE), there).unwrap();
    let vet: KeptVetting = Arc::new(|file: &Path| {
        if file.ends_with(SETTINGS_FILE) {
            Err(std::io::Error::other("the stand-in cannot look"))
        } else {
            Ok(Ok(()))
        }
    });
    let (server, _log) =
        common::server_keeping_closed(scanner(), Config::installed(), &state, &vet);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));

    let (settings, notes) = admin.settings().unwrap();
    assert_eq!(settings, in_place_of_a_file());
    assert_eq!(notes.len(), 1);
    assert!(
        notes[0].contains("the settings could not be read (the stand-in cannot look)")
            && notes[0].contains(
                ": the defaults are in use, with the lists of revoked certificates switched \
                 off, the file settings.json is left as it is"
            ),
        "{notes:?}"
    );
    let (code, message) = refusal(admin.set(Setting::Archives(true)));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(
        message.contains("could not be read when the service started"),
        "{message}"
    );
    assert_eq!(
        fs::read_to_string(state.join(SETTINGS_FILE)).unwrap(),
        there
    );
    assert_eq!(names(&state), [RECORD_FILE, SETTINGS_FILE]);

    drop(admin);
    service.join().unwrap();
}

#[test]
fn the_settings_file_of_every_layout_that_was_ever_written_is_still_read() {
    // One file of each layout that a Warden has written, kept as it was
    // written. A program that changes the layout has to go on reading
    // these: what an administrator set before an update is set after
    // it. There are two layouts so far. The file of the first was
    // written by the service of the commit that brought the settings,
    // and the file of the second by the one that brought the second
    // setting.
    let layout_1 = include_str!("data/settings-layout-1.json");
    let layout_2 = include_str!("data/settings-layout-2.json");

    // Layout 1 says how archives are handled. About lists of revoked
    // certificates it says nothing, and no service fetched any then:
    // that setting is what the program comes with, as on a computer
    // that has no file of settings.
    let (_keep, state) = folder();
    fs::write(state.join(SETTINGS_FILE), layout_1).unwrap();
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut user_, service) = caller_from(&server, user(USER));
    assert_eq!(
        user_.settings().unwrap(),
        (
            Settings {
                archives: false,
                revocation_lists: REVOCATION_LISTS_BY_DEFAULT,
            },
            vec![]
        )
    );
    assert_eq!(lines(&log), ["settings: archives are not unpacked"]);
    // Reading it changes nothing on the disk.
    assert_eq!(
        fs::read_to_string(state.join(SETTINGS_FILE)).unwrap(),
        layout_1
    );
    // The first change writes the file in the layout of today, with
    // both settings: the one that the old file had, and the other as
    // it was read.
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    admin.set(Setting::Archives(false)).unwrap();
    assert_eq!(
        on_disk(&state),
        json!({
            "archives": false,
            "revocation_lists": REVOCATION_LISTS_BY_DEFAULT,
            "layout": 2
        })
    );
    drop((user_, admin));
    service.join().unwrap();
    admin_service.join().unwrap();

    // Layout 2 has both.
    let (_keep, state) = folder();
    fs::write(state.join(SETTINGS_FILE), layout_2).unwrap();
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut user_, service) = caller_from(&server, user(USER));
    assert_eq!(
        user_.settings().unwrap(),
        (
            Settings {
                archives: false,
                revocation_lists: false,
            },
            vec![]
        )
    );
    // What is not as the program comes is said when the service
    // starts.
    assert_eq!(
        lines(&log),
        [if REVOCATION_LISTS_BY_DEFAULT {
            "settings: archives are not unpacked, lists of revoked certificates are not fetched"
        } else {
            "settings: archives are not unpacked"
        }]
    );
    // And it is what this program writes for the same settings today,
    // byte for byte: when that stops being so, the layout has changed,
    // and a file of the new one belongs beside these two.
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    admin.set(Setting::Archives(true)).unwrap();
    admin.set(Setting::Archives(false)).unwrap();
    assert_eq!(
        fs::read_to_string(state.join(SETTINGS_FILE)).unwrap(),
        layout_2
    );
    drop((user_, admin));
    service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn a_file_of_settings_from_a_newer_warden_is_left_as_it_is() {
    let (_keep, state) = folder();
    let newer = "{\"archives\": false, \"cloud\": true, \"layout\": 3}\n";
    fs::write(state.join(SETTINGS_FILE), newer).unwrap();
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));

    // What stands in for a file that cannot be used holds: the
    // defaults, with the lists of revoked certificates off. Everybody
    // who asks is told why.
    let (settings, notes) = admin.settings().unwrap();
    assert_eq!(settings, in_place_of_a_file());
    assert_eq!(notes.len(), 1);
    assert!(
        notes[0].contains("written by a newer Warden (layout 3, and this one reads 2)")
            && notes[0].contains(
                ": the defaults are in use, with the lists of revoked certificates switched \
                 off, and the file settings.json is left as it is"
            ),
        "{notes:?}"
    );
    assert_eq!(lines(&log), [notes[0].as_str(), LISTS_NOT_FETCHED]);

    // This one does not write over what it cannot read.
    let (code, message) = refusal(admin.set(Setting::Archives(false)));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(message.contains("newer Warden"), "{message}");
    assert_eq!(
        fs::read_to_string(state.join(SETTINGS_FILE)).unwrap(),
        newer
    );
    assert_eq!(names(&state), [RECORD_FILE, SETTINGS_FILE]);
    assert_eq!(admin.changes(0).unwrap().changes, []);

    drop(admin);
    service.join().unwrap();
}

#[test]
fn at_a_service_in_a_terminal_whoever_may_call_it_may_set_it() {
    // A service in a terminal has one user, who started it and gave it
    // its folder. That user needs no administrator's rights to set what
    // is the user's own.
    let (_keep, state) = folder();
    let (server, _log) = server_keeping(scanner(), Config::default(), &state);
    let (mut owner, service) = caller_from(&server, user(USER));

    assert_eq!(
        owner.set(Setting::Archives(false)).unwrap().0,
        Settings {
            archives: false,
            ..Settings::default()
        }
    );
    let changes = owner.changes(0).unwrap().changes;
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].who, USER);

    drop(owner);
    service.join().unwrap();
}

#[test]
fn the_record_gives_the_newest_changes_and_says_what_it_leaves_out() {
    let (_keep, state) = folder();
    // A record as an earlier run left it: three hundred changes, with a
    // line among them that is none, and a last line that was cut off.
    let mut record = String::new();
    for number in 0..300 {
        let change = Change {
            at: "2026-12-22T16:00:00Z".to_owned(),
            by: By::User,
            who: ADMINISTRATOR.to_owned(),
            what: "settings.archives".to_owned(),
            from: json!(number),
            to: json!(number + 1),
            reason: None,
        };
        record.push_str(&serde_json::to_string(&change).unwrap());
        record.push('\n');
        if number == 10 {
            record.push_str("this is no change\n");
        }
    }
    record.push_str("{\"at\":\"2026-12-22T16:0");
    fs::write(state.join(RECORD_FILE), &record).unwrap();

    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));

    // One change more, after the line that was cut off.
    admin.set(Setting::Archives(false)).unwrap();

    // The newest two, and how many there are before them.
    let newest = admin.changes(2).unwrap();
    assert_eq!(newest.changes.len(), 2);
    assert_eq!(newest.changes[0].to, json!(300));
    assert_eq!(newest.changes[1].to, json!(false));
    assert_eq!(newest.omitted, 299);
    // What could not be read is counted and said.
    assert_eq!(
        newest.notes,
        ["2 lines of the record could not be read as changes and were passed over"]
    );

    // Without a number: as many as one answer holds, the newest.
    let most = admin.changes(0).unwrap();
    assert_eq!(most.changes.len(), 256);
    assert_eq!(most.omitted, 45);
    assert_eq!(most.changes.last().unwrap().to, json!(false));
    assert_eq!(most.changes[0].to, json!(46));
    // A number that is larger than that gives no more.
    assert_eq!(admin.changes(u32::MAX).unwrap().changes.len(), 256);

    drop(admin);
    service.join().unwrap();
}

#[test]
fn a_record_that_cannot_be_opened_at_the_start_is_tried_again_with_every_change() {
    // Another program holds the file of the record when the service
    // starts. That is no refusal, and it may be over in a moment.
    let (_keep, state) = folder();
    let holder = common::Held::at(&state.join(RECORD_FILE));
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    let not_opened = |notes: &[String]| {
        notes.iter().any(|note| {
            note.starts_with("the file of the record of who changed what could not be opened (")
                && note.ends_with(
                    "It is tried again with every change, and until it opens, changes are made \
                     all the same and are written to the service's log only",
                )
        })
    };
    let lacks_one = "1 line since the service started could not be written to the record of who \
                     changed what: the service's log has it";
    assert!(not_opened(&lines(&log)), "{:?}", lines(&log));
    assert!(not_opened(&admin.status().unwrap().notes));
    // The record is the administrators' to read, and so is what there is
    // to know about it. The settings themselves are as they should be.
    assert_eq!(user_.status().unwrap().notes, Vec::<String>::new());
    assert_eq!(admin.settings().unwrap().1, Vec::<String>::new());

    // A change is made all the same, and the log has it. The record
    // cannot take its line, and says so.
    assert_eq!(
        admin.set(Setting::Archives(false)).unwrap().0,
        Settings {
            archives: false,
            ..Settings::default()
        }
    );
    assert_eq!(
        user_.settings().unwrap().0,
        Settings {
            archives: false,
            ..Settings::default()
        }
    );
    assert!(lines(&log).contains(&format!(
        "settings.archives changed from true to false by {ADMINISTRATOR}"
    )));
    let record = admin.changes(0).unwrap();
    assert_eq!(record.changes, []);
    assert!(not_opened(&record.notes), "{:?}", record.notes);
    assert!(
        record.notes.iter().any(|note| note == lacks_one),
        "{:?}",
        record.notes
    );

    // The other program lets go. The next change opens the file: the
    // record begins with a line that says one is missing, and nothing
    // says any more that it could not be opened.
    drop(holder);
    admin.set(Setting::Archives(true)).unwrap();
    let record = admin.changes(0).unwrap();
    let whats: Vec<&str> = record
        .changes
        .iter()
        .map(|change| change.what.as_str())
        .collect();
    assert_eq!(whats, ["record.gap", "settings.archives"]);
    assert_eq!(record.notes, [lacks_one]);
    assert_eq!(admin.status().unwrap().notes, [lacks_one]);

    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn a_record_that_cannot_be_looked_at_is_not_kept_for_this_run() {
    // The look at the file of the record fails, for a reason that is
    // no refusal, each of the times that it is tried. Then nothing is
    // known about the file, it is neither added to nor read, and
    // administrators are told.
    let (_keep, state) = folder();
    let there = "a line that nobody has looked at\n";
    fs::write(state.join(RECORD_FILE), there).unwrap();
    let vet: KeptVetting = Arc::new(|file: &Path| {
        if file.ends_with(RECORD_FILE) {
            Err(std::io::Error::other("the stand-in cannot look"))
        } else {
            Ok(Ok(()))
        }
    });
    let (server, log) = common::server_keeping_closed(scanner(), Config::installed(), &state, &vet);
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    let says_so = |notes: &[String]| {
        notes
            == [
                "the record of who changed what could not be opened (the stand-in cannot look): \
                 changes are made all the same, and are written to the service's log only",
            ]
    };
    assert!(says_so(&lines(&log)), "{:?}", lines(&log));
    assert!(says_so(&admin.status().unwrap().notes));
    assert_eq!(user_.status().unwrap().notes, Vec::<String>::new());

    assert_eq!(
        admin.set(Setting::Archives(false)).unwrap().0,
        Settings {
            archives: false,
            ..Settings::default()
        }
    );
    let record = admin.changes(0).unwrap();
    assert_eq!(record.changes, []);
    assert!(says_so(&record.notes), "{:?}", record.notes);
    assert_eq!(fs::read_to_string(state.join(RECORD_FILE)).unwrap(), there);

    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn a_change_that_cannot_be_written_is_refused_and_the_settings_stay() {
    let (_keep, state) = folder();
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
    // Something is in the way of the new file, as a disk that takes no
    // more would be.
    fs::create_dir(state.join(format!("{SETTINGS_FILE}.new"))).unwrap();

    let (code, message) = refusal(admin.set(Setting::Archives(false)));
    assert_eq!(code, ErrorCode::Internal);
    assert!(
        message.starts_with("the settings could not be written: "),
        "{message}"
    );
    // Nothing was changed, nothing is in the record, and the log has
    // why.
    assert_eq!(admin.settings().unwrap(), (Settings::default(), vec![]));
    assert!(!state.join(SETTINGS_FILE).exists());
    assert_eq!(admin.changes(0).unwrap().changes, []);
    assert_eq!(lines(&log), [message]);

    drop(admin);
    service.join().unwrap();
}

#[test]
fn a_change_that_the_record_cannot_take_is_made_and_said_to_be_missing_there() {
    // A line of the record has a longest length. A caller whose name
    // alone is longer cannot be written there: no system names a user
    // so, and it stands in for a line that the disk does not take. The
    // change is made, and the record says that it lacks one.
    let (_keep, state) = folder();
    let (server, log) = server_keeping(scanner(), Config::installed(), &state);
    let nameless = "S-1-5-21-".to_owned() + &"7".repeat(3000);
    let (mut long, long_service) = caller_from(&server, administrator(&nameless));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    let (mut user_, user_service) = caller_from(&server, user(USER));

    assert_eq!(
        long.set(Setting::Archives(false)).unwrap().0,
        Settings {
            archives: false,
            ..Settings::default()
        }
    );
    assert_eq!(
        on_disk(&state),
        json!({"archives": false, "revocation_lists": true, "layout": 2})
    );

    let says_so = |notes: &[String]| {
        notes
            == [
                "1 line since the service started could not be written to the record of who \
                 changed what: the service's log has it",
            ]
    };
    let record = admin.changes(0).unwrap();
    assert_eq!(record.changes, []);
    assert!(says_so(&record.notes), "{:?}", record.notes);
    assert!(says_so(&admin.status().unwrap().notes));
    // The record is the administrators', and so is what it lacks.
    assert_eq!(user_.status().unwrap().notes, Vec::<String>::new());
    // The log has the change, as much of it as a line of the log takes,
    // and why the record does not.
    let logged = lines(&log);
    assert_eq!(logged.len(), 2, "{logged:?}");
    assert!(
        logged[0].starts_with("settings.archives changed from true to false by S-1-5-21-7"),
        "{logged:?}"
    );
    assert!(
        logged[1].starts_with(
            "a line could not be written to the record of who changed what (it does not fit \
             a line of the file as it is): {\"at\":\""
        ),
        "{logged:?}"
    );

    // The next change is written. Before it the record gets a line of
    // the service's own which says that one is missing there: the count
    // above is gone with the next start, and the gap would be too.
    admin.set(Setting::Archives(true)).unwrap();
    let record = admin.changes(0).unwrap();
    assert!(says_so(&record.notes), "{:?}", record.notes);
    let [gap, change] = record.changes.as_slice() else {
        panic!("not two lines: {:?}", record.changes);
    };
    assert_eq!((gap.by, gap.what.as_str()), (By::Service, "record.gap"));
    assert_eq!(
        gap.reason.as_deref(),
        Some("1 line before this one could not be written here; the service's log has it")
    );
    assert_eq!(
        (change.what.as_str(), &change.from, &change.to),
        ("settings.archives", &json!(false), &json!(true))
    );
    // Said once: the next line has no such line before it.
    admin.set(Setting::Archives(false)).unwrap();
    assert_eq!(admin.changes(0).unwrap().changes.len(), 3);

    // After a restart nothing in memory says that a line is missing,
    // and the record still does.
    drop((long, admin, user_));
    long_service.join().unwrap();
    admin_service.join().unwrap();
    user_service.join().unwrap();
    drop(server);
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    let record = admin.changes(0).unwrap();
    assert_eq!(record.notes, Vec::<String>::new());
    assert_eq!(record.changes.len(), 3);
    assert_eq!(record.changes[0].what, "record.gap");
    drop(admin);
    admin_service.join().unwrap();
}

#[test]
fn a_record_that_is_full_and_cannot_be_put_aside_loses_nothing_and_says_so() {
    // A record as long as it is meant to get, and something in the way
    // where it goes when it is full: a folder with a file in it, which
    // stands in for a file that another program holds. A log in that
    // place is emptied, because its size counts for more than its old
    // lines. The record is what its lines are there for.
    let (_keep, state) = folder();
    let line = serde_json::to_string(&Change {
        at: "2026-12-22T16:00:00Z".to_owned(),
        by: By::User,
        who: ADMINISTRATOR.to_owned(),
        what: "settings.archives".to_owned(),
        from: json!(true),
        to: json!(false),
        reason: None,
    })
    .unwrap();
    let before = 256 * 1024 / (line.len() + 1);
    fs::write(state.join(RECORD_FILE), format!("{line}\n").repeat(before)).unwrap();
    let in_the_way = state.join(format!("{RECORD_FILE}.1"));
    fs::create_dir(&in_the_way).unwrap();
    fs::write(in_the_way.join("held"), "").unwrap();

    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    let (mut user_, user_service) = caller_from(&server, user(USER));

    // The change that takes the record over its size.
    admin.set(Setting::Archives(false)).unwrap();
    let kept = fs::read_to_string(state.join(RECORD_FILE)).unwrap();
    assert_eq!(kept.lines().count(), before + 1);
    assert!(kept.len() > 256 * 1024);

    let record = admin.changes(1).unwrap();
    assert_eq!(record.changes.len(), 1);
    assert_eq!(record.omitted, before as u64);
    let over = |notes: &[String]| {
        notes.iter().any(|note| {
            note.starts_with(
                "the record of who changed what is longer than it is meant to get: the file \
                 before it was not replaced (",
            ) && note.ends_with("Nothing was dropped, and it is tried again with the next line")
        })
    };
    assert!(over(&record.notes), "{:?}", record.notes);
    // What is in the way cannot be read as a file of the record either,
    // and that is said too, and not passed over.
    assert!(
        record.notes.iter().any(|note| note.starts_with(&format!(
            "a file of the record could not be read ({RECORD_FILE}.1: "
        ))),
        "{:?}",
        record.notes
    );
    assert!(over(&admin.status().unwrap().notes));
    assert_eq!(user_.status().unwrap().notes, Vec::<String>::new());

    // Once the way is clear, the next line puts the record aside whole.
    fs::remove_file(in_the_way.join("held")).unwrap();
    fs::remove_dir(&in_the_way).unwrap();
    admin.set(Setting::Archives(true)).unwrap();
    assert!(in_the_way.is_file());
    assert_eq!(
        fs::read_to_string(&in_the_way).unwrap().lines().count(),
        before + 1
    );
    let record = admin.changes(1).unwrap();
    assert_eq!(record.notes, Vec::<String>::new());
    assert_eq!(record.omitted, before as u64 + 1);

    drop((admin, user_));
    admin_service.join().unwrap();
    user_service.join().unwrap();
}

#[test]
fn lines_that_the_record_lacks_are_said_once_each() {
    // Two changes in a row that the record cannot take. Before the
    // second one the record gets its line about the first, and that
    // line is written. The first is then spoken for, whatever becomes
    // of the second.
    let (_keep, state) = folder();
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let nameless = "S-1-5-21-".to_owned() + &"7".repeat(3000);
    let (mut long, long_service) = caller_from(&server, administrator(&nameless));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    long.set(Setting::Archives(false)).unwrap();
    long.set(Setting::Archives(true)).unwrap();
    admin.set(Setting::Archives(false)).unwrap();

    let record = admin.changes(0).unwrap();
    let whats: Vec<&str> = record
        .changes
        .iter()
        .map(|change| change.what.as_str())
        .collect();
    assert_eq!(whats, ["record.gap", "record.gap", "settings.archives"]);
    for gap in &record.changes[..2] {
        assert_eq!(
            gap.reason.as_deref(),
            Some("1 line before this one could not be written here; the service's log has it")
        );
    }
    // How many are missing since the start is counted apart from that.
    assert_eq!(
        record.notes,
        [
            "2 lines since the service started could not be written to the record of who \
             changed what: the service's log has them"
        ]
    );

    drop((long, admin));
    long_service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn the_line_about_files_that_were_seen_to_names_the_newest_and_counts_the_older() {
    // More files of settings were put aside than a line of the record
    // has room to name: one for every start that found one, with nobody
    // setting the settings in between.
    let (_keep, state) = folder();
    for number in 1..=13 {
        fs::write(
            state.join(format!("{SETTINGS_FILE}.broken-{number}")),
            "not settings",
        )
        .unwrap();
    }
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));

    let (_, notes) = admin.settings().unwrap();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].contains("settings.json.broken-13 and 3 older ones: "),
        "{notes:?}"
    );

    // Set to what they are: that sees to the files, and changes nothing
    // else.
    assert_eq!(
        admin.set(Setting::Archives(true)).unwrap(),
        (in_place_of_a_file(), vec![])
    );
    let record = admin.changes(0).unwrap();
    let [seen] = record.changes.as_slice() else {
        panic!("not one line: {:?}", record.changes);
    };
    assert_eq!(
        (seen.by, seen.who.as_str(), seen.what.as_str()),
        (By::User, ADMINISTRATOR, "settings.seen_to")
    );
    let named: Vec<String> = (4..=13)
        .map(|number| format!("{SETTINGS_FILE}.broken-{number}"))
        .collect();
    assert_eq!(seen.from, json!(named));
    assert_eq!(seen.reason.as_deref(), Some("and 3 older ones"));
    // The newest three are kept, under the name that says they were
    // seen to.
    assert_eq!(
        names(&state),
        [
            RECORD_FILE.to_owned(),
            SETTINGS_FILE.to_owned(),
            format!("{SETTINGS_FILE}.broken-11.seen"),
            format!("{SETTINGS_FILE}.broken-12.seen"),
            format!("{SETTINGS_FILE}.broken-13.seen"),
        ]
    );

    drop(admin);
    service.join().unwrap();
}

/// A look that the service is refused for the file of this name, as
/// Windows refuses it a file whose access rights give the system
/// nothing, and that passes every other file.
fn refused_the_look_at(name: &'static str) -> KeptVetting {
    Arc::new(move |file: &Path| {
        if file.file_name().unwrap().to_string_lossy() == name {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        } else {
            Ok(Ok(()))
        }
    })
}

/// Makes the file `name` in `state` one that cannot be put aside: the
/// last number that a file put aside can have is taken. It stands in
/// for a file that Windows does not let the service move. Returns the
/// name of the file that takes the number.
fn cannot_be_put_aside(state: &Path, name: &str) -> String {
    let last = format!("{name}.broken-{}", u32::MAX);
    fs::write(state.join(&last), "").unwrap();
    last
}

#[test]
fn settings_that_are_in_the_way_are_replaced_by_an_administrators_change_and_by_nothing_else() {
    // A file of settings that the service is refused the look at, and
    // cannot move away: what CI's Windows showed for a file whose
    // access rights give the system nothing. It says "do not unpack
    // archives", and the service has not read that.
    let (_keep, state) = folder();
    let there = "{\"archives\": false, \"layout\": 1}\n";
    fs::write(state.join(SETTINGS_FILE), there).unwrap();
    let last = cannot_be_put_aside(&state, SETTINGS_FILE);
    let vet = refused_the_look_at(SETTINGS_FILE);
    let in_the_way = |notes: &[String]| {
        notes.iter().any(|note| {
            note.starts_with(
                "the file of the settings could not be used (the service itself may not open \
                 it (",
            ) && note.ends_with(
                "the defaults are in use, with the lists of revoked certificates switched \
                 off. The next change that an administrator makes to the settings tries to \
                 put a new file in the place of settings.json, and what that file holds is \
                 then gone",
            )
        })
    };

    {
        let (server, log) =
            common::server_keeping_closed(scanner(), Config::installed(), &state, &vet);
        let (mut user_, user_service) = caller_from(&server, user(USER));
        let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

        // What stands in for the file is in use, every caller is told
        // why, and the log has it.
        let (settings, notes) = user_.settings().unwrap();
        assert_eq!(settings, in_place_of_a_file());
        assert!(in_the_way(&notes), "{notes:?}");
        assert!(in_the_way(&admin.status().unwrap().notes));
        assert!(in_the_way(&lines(&log)), "{:?}", lines(&log));
        // The service did nothing to the file by itself, and wrote
        // nothing about it into the record.
        assert_eq!(
            fs::read_to_string(state.join(SETTINGS_FILE)).unwrap(),
            there
        );
        assert_eq!(admin.changes(0).unwrap().changes, []);

        // A user's change is refused as it always is, and the file
        // stays.
        let (code, _) = refusal(user_.set(Setting::Archives(false)));
        assert_eq!(code, ErrorCode::NeedsAdministrator);
        assert_eq!(
            fs::read_to_string(state.join(SETTINGS_FILE)).unwrap(),
            there
        );

        // An administrator's change whose new file cannot even be made:
        // a folder where it is to be made stands in for a disk that
        // takes no more. That is a change that could not be written,
        // and nobody is told to remove the file that is in the way,
        // which would not help.
        fs::create_dir(state.join(format!("{SETTINGS_FILE}.new"))).unwrap();
        let (code, message) = refusal(admin.set(Setting::Archives(false)));
        assert_eq!(code, ErrorCode::Internal);
        assert!(
            message.starts_with("the settings could not be written: "),
            "{message}"
        );
        assert_eq!(admin.settings().unwrap().0, in_place_of_a_file());
        assert_eq!(
            fs::read_to_string(state.join(SETTINGS_FILE)).unwrap(),
            there
        );
        assert_eq!(admin.changes(0).unwrap().changes, []);
        fs::remove_dir(state.join(format!("{SETTINGS_FILE}.new"))).unwrap();

        // An administrator says what the settings are to be: here, what
        // they are. The new file takes the place of the one in the way.
        let (settings, notes) = admin.set(Setting::Archives(true)).unwrap();
        assert_eq!(settings, in_place_of_a_file());
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(
            on_disk(&state),
            json!({"archives": true, "revocation_lists": false, "layout": 2})
        );
        assert_eq!(user_.settings().unwrap(), (in_place_of_a_file(), vec![]));

        // The record says who made the old file go and what was the
        // matter with it. No setting changed, so no line says that one
        // did.
        let record = admin.changes(0).unwrap();
        let [replaced, seen] = record.changes.as_slice() else {
            panic!("not two lines: {:?}", record.changes);
        };
        assert_eq!(
            (replaced.by, replaced.who.as_str(), replaced.what.as_str()),
            (By::User, ADMINISTRATOR, "settings.replaced")
        );
        // It has all the settings as they are from here on: what the
        // old file said about them is not known.
        assert_eq!(
            (&replaced.from, &replaced.to),
            (
                &Value::Null,
                &json!({"archives": true, "revocation_lists": false})
            )
        );
        let reason = replaced.reason.as_deref().unwrap();
        assert!(
            reason.starts_with(
                "the file of the settings was one that the service could not use (the service \
                 itself may not open it ("
            ) && reason.ends_with(
                ", and the defaults were in use, with the lists of revoked certificates \
                 switched off, while it was there; a new file was put in its place, and what \
                 the old one held is gone"
            ),
            "{reason}"
        );
        // The stand-in for what keeps the file from being moved counts
        // as a file that was put aside, and as seen to by this.
        assert_eq!(
            (seen.what.as_str(), &seen.from),
            ("settings.seen_to", &json!([last]))
        );
        assert!(
            lines(&log).iter().any(|line| line.starts_with(&format!(
                "the settings were set by {ADMINISTRATOR}, and the new file took the place of \
                 one that the service could not use: the service itself may not open it ("
            ))),
            "{:?}",
            lines(&log)
        );

        // And a change after that is a change like any other.
        admin.set(Setting::Archives(false)).unwrap();
        let record = admin.changes(0).unwrap();
        assert_eq!(record.changes.len(), 3);
        assert_eq!(record.changes[2].what, "settings.archives");

        drop((user_, admin));
        user_service.join().unwrap();
        admin_service.join().unwrap();
    }

    // The next start, which may look at the file that the service wrote,
    // reads it.
    let passes: KeptVetting = Arc::new(|_: &Path| Ok(Ok(())));
    let (server, _log) =
        common::server_keeping_closed(scanner(), Config::installed(), &state, &passes);
    let (mut user_, service) = caller_from(&server, user(USER));
    assert_eq!(
        user_.settings().unwrap(),
        (
            Settings {
                archives: false,
                ..in_place_of_a_file()
            },
            vec![]
        )
    );
    drop(user_);
    service.join().unwrap();
}

#[test]
fn settings_in_the_way_that_cannot_be_replaced_either_say_what_is_to_be_done() {
    // Where the service's reach ends: a file that it can neither use
    // nor move away, and that no new file can be put in the place of.
    // On Windows that is a file which gives the system nothing and is
    // marked read-only besides. Here a folder with something in it is
    // where the file of the settings should be, which no file takes the
    // place of on any system, and the service is refused the look at it.
    let (_keep, state) = folder();
    let in_the_way = state.join(SETTINGS_FILE);
    fs::create_dir(&in_the_way).unwrap();
    fs::write(in_the_way.join("something"), "").unwrap();
    cannot_be_put_aside(&state, SETTINGS_FILE);
    let vet = refused_the_look_at(SETTINGS_FILE);

    let (server, log) = common::server_keeping_closed(scanner(), Config::installed(), &state, &vet);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));

    // What stands in for the file, and a note that speaks of a try.
    let (settings, notes) = admin.settings().unwrap();
    assert_eq!(settings, in_place_of_a_file());
    assert!(
        notes.iter().any(|note| note.contains(
            "The next change that an administrator makes to the settings tries to put a new \
             file in the place of settings.json"
        )),
        "{notes:?}"
    );

    // The change is refused. That is nothing wrong with the service,
    // and the answer says what an administrator has to do. So does the
    // log.
    let (code, message) = refusal(admin.set(Setting::Archives(false)));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(
        message.starts_with(
            "the settings were not changed: the file settings.json is one that the service \
             can neither use nor replace (the service itself may not open it ("
        ) && message.contains("; and a new file could not be put in its place: ")
            && message.ends_with(
                "An administrator has to remove that file, which may be marked read-only, and \
                 the defaults are in use, with the lists of revoked certificates switched \
                 off until then"
            ),
        "{message}"
    );
    assert!(lines(&log).contains(&message), "{:?}", lines(&log));
    // Nothing was changed: not what a caller is told, not what is in
    // the way, not the record. And the new file that was not put in
    // place is not left there.
    assert_eq!(admin.settings().unwrap().0, in_place_of_a_file());
    assert!(in_the_way.join("something").exists());
    assert!(!state.join(format!("{SETTINGS_FILE}.new")).exists());
    assert_eq!(admin.changes(0).unwrap().changes, []);

    // Once an administrator has removed it, a change is a change. What
    // it does not name is written as it stood while the file was in
    // the way.
    fs::remove_file(in_the_way.join("something")).unwrap();
    fs::remove_dir(&in_the_way).unwrap();
    assert_eq!(
        admin.set(Setting::Archives(false)).unwrap().0,
        Settings {
            archives: false,
            ..in_place_of_a_file()
        }
    );
    assert_eq!(
        on_disk(&state),
        json!({"archives": false, "revocation_lists": false, "layout": 2})
    );
    let record = admin.changes(0).unwrap();
    let whats: Vec<&str> = record
        .changes
        .iter()
        .map(|change| change.what.as_str())
        .collect();
    // No file was replaced by that, and no line says that one was.
    assert_eq!(whats, ["settings.archives", "settings.seen_to"]);

    drop(admin);
    service.join().unwrap();
}

#[test]
fn a_record_before_this_one_that_is_in_the_way_is_neither_read_nor_written_over() {
    // The record before the current one is a file that the service is
    // refused the look at and cannot move away. It holds a well-formed
    // line, which here could even be read.
    let (_keep, state) = folder();
    let before = format!("{RECORD_FILE}.1");
    let line = |who: &str| {
        serde_json::to_string(&Change {
            at: "2026-12-22T16:00:00Z".to_owned(),
            by: By::User,
            who: who.to_owned(),
            what: "settings.archives".to_owned(),
            from: json!(true),
            to: json!(false),
            reason: None,
        })
        .unwrap()
    };
    let theirs = format!("{}\n", line("S-1-5-21-9-9-9-500"));
    fs::write(state.join(&before), &theirs).unwrap();
    cannot_be_put_aside(&state, &before);
    // The current record is the service's own, and nearly full.
    let ours = line(ADMINISTRATOR);
    let count = 256 * 1024 / (ours.len() + 1);
    fs::write(state.join(RECORD_FILE), format!("{ours}\n").repeat(count)).unwrap();
    let vet = refused_the_look_at("changes.jsonl.1");

    let (server, log) = common::server_keeping_closed(scanner(), Config::installed(), &state, &vet);
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    let (mut user_, user_service) = caller_from(&server, user(USER));

    // The service starts, keeps its record, and says in its log what it
    // found.
    assert!(
        lines(&log).iter().any(|line| line.starts_with(
            "changes.jsonl.1, the record of changes before the current one, is left as it is: \
             the service itself may not open it ("
        )),
        "{:?}",
        lines(&log)
    );
    // Its lines are not shown, and whoever reads the record is told
    // that they are missing.
    let missing = |notes: &[String]| {
        notes.iter().any(|note| {
            note.starts_with(
                "a file of the record could not be read (changes.jsonl.1: the service itself \
                 may not open it (",
            ) && note.ends_with("the changes in it are missing here")
        })
    };
    let record = admin.changes(0).unwrap();
    assert!(missing(&record.notes), "{:?}", record.notes);
    assert_eq!(record.omitted + record.changes.len() as u64, count as u64);
    assert!(
        record
            .changes
            .iter()
            .all(|change| change.who == ADMINISTRATOR)
    );

    // The change that takes the record over its size: it is written,
    // and the file before it is not written over.
    admin.set(Setting::Archives(false)).unwrap();
    assert_eq!(fs::read_to_string(state.join(&before)).unwrap(), theirs);
    let kept = fs::read_to_string(state.join(RECORD_FILE)).unwrap();
    assert_eq!(kept.lines().count(), count + 1);
    assert!(kept.len() > 256 * 1024);
    let held = |notes: &[String]| {
        notes.iter().any(|note| {
            note.starts_with(
                "the record of who changed what is longer than it is meant to get: the file \
                 before it was not replaced (it is not the service's to write over: the \
                 service itself may not open it (",
            )
        })
    };
    let record = admin.changes(1).unwrap();
    assert!(held(&record.notes), "{:?}", record.notes);
    assert!(missing(&record.notes), "{:?}", record.notes);
    assert!(held(&admin.status().unwrap().notes));
    // The record is the administrators', and so is what is known about
    // it.
    assert_eq!(user_.status().unwrap().notes, Vec::<String>::new());

    // Once an administrator has removed the file, the next line puts
    // the record in its place, whole, and nothing is missing any more.
    fs::remove_file(state.join(&before)).unwrap();
    admin.set(Setting::Archives(true)).unwrap();
    assert_eq!(
        fs::read_to_string(state.join(&before))
            .unwrap()
            .lines()
            .count(),
        count + 1
    );
    let record = admin.changes(1).unwrap();
    assert_eq!(record.notes, Vec::<String>::new());
    assert_eq!(record.omitted, count as u64 + 1);

    drop((admin, user_));
    admin_service.join().unwrap();
    user_service.join().unwrap();
}

#[test]
fn a_record_that_is_in_the_way_is_not_replaced_and_administrators_are_told_what_to_do() {
    // The current record itself is a file that the service is refused
    // and cannot move away. A log like that is replaced. A record is
    // lines that somebody may want to read, and the service does not
    // make them go.
    let (_keep, state) = folder();
    let theirs = "a record that the service may not read\n";
    fs::write(state.join(RECORD_FILE), theirs).unwrap();
    cannot_be_put_aside(&state, RECORD_FILE);
    let vet = refused_the_look_at(RECORD_FILE);

    let (server, log) = common::server_keeping_closed(scanner(), Config::installed(), &state, &vet);
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    let (mut user_, user_service) = caller_from(&server, user(USER));

    let says_so = |notes: &[String]| {
        notes.iter().any(|note| {
            note.starts_with(
                "the record of who changed what could not be opened (the service itself may \
                 not open it (",
            ) && note.ends_with(
                "changes are made all the same, and are written to the service's log only. \
                 The service does not replace a record that it cannot read: once an \
                 administrator has removed changes.jsonl, the next start of the service \
                 begins a new one",
            )
        })
    };
    assert!(says_so(&lines(&log)), "{:?}", lines(&log));
    assert!(says_so(&admin.status().unwrap().notes));
    assert_eq!(user_.status().unwrap().notes, Vec::<String>::new());

    // A change is made, and the file is as it was.
    admin.set(Setting::Archives(false)).unwrap();
    assert_eq!(
        user_.settings().unwrap().0,
        Settings {
            archives: false,
            ..Settings::default()
        }
    );
    assert_eq!(fs::read_to_string(state.join(RECORD_FILE)).unwrap(), theirs);
    let record = admin.changes(0).unwrap();
    assert_eq!(record.changes, []);
    assert!(says_so(&record.notes), "{:?}", record.notes);

    drop((admin, user_));
    admin_service.join().unwrap();
    user_service.join().unwrap();
}

#[test]
fn status_says_what_the_service_scans_with() {
    let (_keep, dir) = folder();
    tree(&dir, 2, 1);
    let server = server(scanner(), Config::installed());
    let (mut client, service) = caller_from(&server, user(USER));

    // The same as a report of a scan through this service has it.
    let report = scan(&mut client, &dir);
    let status = client.status().unwrap();
    assert_eq!(
        status.runs_with,
        Some(json!({
            "detectors": serde_json::to_value(&report.detectors).unwrap(),
            "trust_check": serde_json::to_value(&report.trust_check).unwrap(),
        }))
    );
    // The test's scanner has one detector, with the test's signatures.
    let detectors = &status.runs_with.as_ref().unwrap()["detectors"];
    assert_eq!(detectors[0]["id"], "hash");
    assert_eq!(
        detectors[0]["details"]["database_signatures"],
        u64::from(common::THREATS)
    );

    drop(client);
    service.join().unwrap();
}

#[test]
fn a_service_that_was_started_without_archives_says_so_with_its_settings() {
    // The service in a terminal can be started so that it never unpacks.
    // The setting cannot switch on what the service does not have, and
    // must not read as if it had.
    let (_keep, state) = folder();
    let (_keep_too, dir) = folder();
    with_a_packed_threat(&dir);
    let never: Scanner = Scanner::builder()
        .detector(HashDetector::with_database(Arc::new(
            warden_sigdb::SigDb::from_bytes(common::database_bytes()).unwrap(),
        )))
        .options(ScanOptions {
            archives: ArchiveOptions {
                enabled: false,
                ..ArchiveOptions::default()
            },
            ..ScanOptions::default()
        })
        .build();
    let (server, log) = server_keeping(never, Config::default(), &state);
    let (mut owner, service) = caller_from(&server, user(USER));

    let says_so = |notes: &[String]| {
        notes.len() == 1 && notes[0].contains("started without the unpacking of archives")
    };
    let (settings, notes) = owner.settings().unwrap();
    assert!(settings.archives);
    assert!(says_so(&notes), "{notes:?}");
    assert!(says_so(&owner.status().unwrap().notes));
    assert!(says_so(&lines(&log)), "{:?}", lines(&log));
    assert!(says_so(&owner.set(Setting::Archives(true)).unwrap().1));

    let report = scan(&mut owner, &dir);
    assert!(!report.archives);
    assert_eq!(report.stats.detections, 0);

    drop(owner);
    service.join().unwrap();
}

#[test]
fn a_setting_that_the_service_does_not_know_changes_nothing() {
    let (_keep, state) = folder();
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut near, service) = connection_from(&server, administrator(ADMINISTRATOR));

    // By hand, as a program of a later version would send it.
    let send = |stream: &mut memory::Stream, message: &Value| {
        write_frame(stream, &serde_json::to_vec(message).unwrap()).unwrap();
    };
    let receive = |stream: &mut memory::Stream| -> ServerMessage {
        let mut frame = Vec::new();
        read_frame(stream, &mut frame).unwrap();
        serde_json::from_slice(&frame).unwrap()
    };
    send(
        &mut near,
        &serde_json::to_value(ClientMessage::Hello {
            protocol: PROTOCOL,
            client: "test".to_owned(),
        })
        .unwrap(),
    );
    assert!(matches!(receive(&mut near), ServerMessage::Hello { .. }));

    for request in [
        json!({"type": "set", "id": 1, "setting": {"cloud": true}}),
        json!({"type": "set", "id": 2, "setting": {"archives": "off"}}),
        json!({"type": "set", "id": 3, "setting": {"archives": false, "cloud": true}}),
        json!({"type": "set", "id": 4}),
    ] {
        send(&mut near, &request);
        match receive(&mut near) {
            ServerMessage::Error { code, .. } => assert_eq!(code, ErrorCode::Protocol),
            other => panic!("{request} was answered with {other:?}"),
        }
    }
    // Not half of one either: the third named a setting that is known.
    send(&mut near, &json!({"type": "settings", "id": 5}));
    assert_eq!(
        receive(&mut near),
        ServerMessage::Settings {
            id: 5,
            settings: Settings::default(),
            notes: vec![],
        }
    );
    assert!(!state.join(SETTINGS_FILE).exists());

    drop(near);
    service.join().unwrap();
}

#[test]
fn two_callers_that_change_at_once_leave_a_whole_file_and_a_whole_record() {
    // Four administrators' programs switch the setting back and forth at
    // the same time. Whatever the order, the file is one of the two
    // values and whole, and the record has every change that was made,
    // each from what the one before it left.
    const EACH: usize = 25;
    let (_keep, state) = folder();
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let started = Instant::now();
    let callers: Vec<_> = (0..4)
        .map(|number| {
            let server = Arc::clone(&server);
            thread::spawn(move || {
                let (mut admin, service) =
                    caller_from(&server, administrator(&format!("S-1-5-21-7-7-7-{number}")));
                for round in 0..EACH {
                    admin
                        .set(Setting::Archives((round + number) % 2 == 0))
                        .unwrap();
                }
                drop(admin);
                service.join().unwrap();
            })
        })
        .collect();
    for caller in callers {
        caller.join().unwrap();
    }
    assert!(started.elapsed() < Duration::from_secs(120));

    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
    let (settings, notes) = admin.settings().unwrap();
    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(
        on_disk(&state),
        json!({"archives": settings.archives, "revocation_lists": true, "layout": 2})
    );
    assert_eq!(names(&state), [RECORD_FILE, SETTINGS_FILE]);

    let record = admin.changes(0).unwrap();
    assert_eq!(record.notes, Vec::<String>::new());
    assert!(!record.changes.is_empty());
    // A chain: every change starts from what the last one made, the
    // first from the default, and the last made what is set now.
    let mut value = json!(true);
    for change in &record.changes {
        assert_eq!(change.from, value, "{change:?}");
        assert_ne!(change.to, value, "{change:?}");
        value = change.to.clone();
    }
    assert_eq!(value, json!(settings.archives));

    drop(admin);
    service.join().unwrap();
}

#[test]
fn the_files_of_the_state_are_all_named_for_whoever_removes_it() {
    // Whoever takes the service off a computer removes what it kept, by
    // name, and a folder is removed only when it is empty. So every
    // file that the state can leave has to be on the list.
    let (_keep, state) = folder();
    fs::write(state.join(SETTINGS_FILE), "not the settings").unwrap();
    {
        let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
        let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
        admin.set(Setting::Archives(false)).unwrap();
        drop(admin);
        service.join().unwrap();
    }
    // A second file that cannot be understood, for a second one put
    // aside, and what the end of the program in the middle of a change
    // leaves.
    fs::write(state.join(SETTINGS_FILE), "nor this").unwrap();
    fs::write(state.join(format!("{RECORD_FILE}.1")), "").unwrap();
    drop(server_keeping(scanner(), Config::installed(), &state));
    fs::write(state.join(format!("{SETTINGS_FILE}.new")), "half").unwrap();
    assert_eq!(
        names(&state),
        [
            RECORD_FILE.to_owned(),
            format!("{RECORD_FILE}.1"),
            format!("{SETTINGS_FILE}.broken-1.seen"),
            format!("{SETTINGS_FILE}.broken-2"),
            format!("{SETTINGS_FILE}.new"),
        ]
    );

    for file in kept_files(&state) {
        match fs::remove_file(&file) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("{}: {error}", file.display()),
        }
    }
    assert_eq!(names(&state), Vec::<String>::new());
}
