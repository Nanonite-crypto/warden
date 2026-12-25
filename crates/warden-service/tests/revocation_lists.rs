//! The second setting: whether the check of who signed a file fetches
//! lists of revoked certificates.
//!
//! A service that is installed for a whole computer has two ways to ask
//! about a signature: its scanner's own check, which asks nobody, and a
//! second check beside it, which fetches the lists of listed
//! publishers. The setting says which way a scan goes, when it starts.
//! A service with one way goes that way whatever the setting says, and
//! says so where the two differ.
//!
//! The service's side is the real one. The two checks are stand-ins
//! that vouch for every file or for none and count how often they were
//! asked: nothing is asked of anybody, and no certificate is in any of
//! this. What the real check asks, and of whom, is tried where Windows
//! is, in the crate of that check; the installed service with the real
//! check is in `installed_schedules.rs`.
//!
//! Nothing here is malware. The detector reacts to a marker in a few
//! bytes of text, and its finding gives way to a signature, as the
//! match of a published rule does.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use warden_engine::{NetworkUse, ScanOptions, ScanReport, Scanner, TrustAnswer};
use warden_ipc::{
    By, Client, ClientError, ErrorCode, REVOCATION_LISTS_BY_DEFAULT, Setting, Settings, memory,
};
use warden_service::state::KeptVetting;
use warden_service::{Config, Server};

use common::{GivesWay, PUBLISHED, Says, administrator, caller_from, folder, text, user, zip_of};

const USER: &str = "S-1-5-21-7-7-7-1001";
const ADMINISTRATOR: &str = "S-1-5-21-7-7-7-500";

/// Long enough for anything that should happen at once, on a machine
/// that is busy with other tests.
const SOON: Duration = Duration::from_secs(20);

fn refusal<T>(answer: Result<T, ClientError>) -> (ErrorCode, String) {
    match answer {
        Err(ClientError::Service { code, message }) => (code, message),
        Err(other) => panic!("not a refusal by the service: {other}"),
        Ok(_) => panic!("the request was carried out"),
    }
}

fn scan(client: &mut Client<memory::Stream>, dir: &Path) -> ScanReport {
    let result = client.scan(vec![text(dir)], &mut |_| {}).unwrap();
    serde_json::from_value(result.report).unwrap()
}

fn lines(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    log.lock().unwrap().clone()
}

/// A scanner with one thread, whose finding gives way to a signature
/// and whose check of who signed a file is `check`, if there is one.
fn scanner_with(check: Option<Says>) -> Scanner {
    let builder = Scanner::builder().detector(GivesWay).options(ScanOptions {
        threads: 1,
        ..ScanOptions::default()
    });
    match check {
        Some(check) => builder.trust(check).build(),
        None => builder.build(),
    }
}

/// A service as it is installed for a whole computer, with two ways to
/// ask about a signature: `own`, the check of its scanner, and
/// `fetching` beside it. It keeps its state in `state`.
fn with_two_ways(
    own: &Says,
    fetching: &Says,
    state: &Path,
) -> (Arc<Server>, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    let server = Arc::new(
        Server::new(
            scanner_with(Some(own.clone())),
            Config::installed(),
            Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
        )
        .fetching_lists_with(fetching.clone())
        .keeping_state_in(state),
    );
    (server, log)
}

/// A service with the one way of its scanner.
fn with_one_way(check: Option<Says>, state: &Path) -> (Arc<Server>, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    let server = Arc::new(
        Server::new(
            scanner_with(check),
            Config::installed(),
            Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
        )
        .keeping_state_in(state),
    );
    (server, log)
}

/// The two checks of these tests: one that asks nobody and vouches for
/// nothing, as a check does that has nothing stored about a
/// certificate, and one that fetches lists and vouches for every file.
fn the_two() -> (Says, Says) {
    (
        Says::new(NetworkUse::Never, false),
        Says::new(NetworkUse::ListedSigners, true),
    )
}

/// A folder with one file that the detector finds.
fn a_tool() -> (tempfile::TempDir, std::path::PathBuf) {
    let (keep, dir) = folder();
    fs::write(dir.join("tool.bin"), PUBLISHED).unwrap();
    (keep, dir)
}

fn on(lists: bool) -> Settings {
    Settings {
        archives: true,
        revocation_lists: lists,
    }
}

#[test]
fn the_setting_says_which_of_the_two_checks_a_scan_asks() {
    let (_keep, state) = folder();
    let (nobody, fetching) = the_two();
    let (server, log) = with_two_ways(&nobody, &fetching, &state);
    let (_tool, dir) = a_tool();
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));

    // As the program comes, and nothing to be said about it: this
    // service has both ways.
    assert_eq!(
        user_.settings().unwrap(),
        (on(REVOCATION_LISTS_BY_DEFAULT), vec![])
    );
    // Set, so that what follows does not go by how the program comes.
    assert_eq!(
        admin.set(Setting::RevocationLists(true)).unwrap(),
        (on(true), vec![])
    );

    // Switched on: the scan asks the check that fetches lists, and not
    // the scanner's own. Its report says whom its check asks, and so
    // does the status, of the scan that would start now.
    let report = scan(&mut user_, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (0, 1));
    assert!(report.is_clean(), "{:?}", report.detections);
    assert_eq!(report.stats.files_trusted, 1);
    assert_eq!(
        report.trust_check.as_ref().unwrap().network,
        NetworkUse::ListedSigners
    );
    let runs_with = user_.status().unwrap().runs_with.unwrap();
    assert_eq!(runs_with["trust_check"]["network"], "listed_signers");
    assert_eq!(runs_with["detectors"][0]["id"], "gives-way");

    // A caller without an administrator's rights does not change it:
    // whom a service of the whole computer asks over the network is
    // not one user's to say.
    let (code, message) = refusal(user_.set(Setting::RevocationLists(false)));
    assert_eq!(code, ErrorCode::NeedsAdministrator);
    assert!(message.contains("nothing was changed"), "{message}");
    assert_eq!(user_.settings().unwrap().0, on(true));

    // An administrator switches it off. The next scan asks the
    // scanner's own check, which asks nobody, and the check that
    // fetches is not asked about anything: its count stays.
    assert_eq!(
        admin.set(Setting::RevocationLists(false)).unwrap(),
        (on(false), vec![])
    );
    let report = scan(&mut user_, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (1, 1));
    assert_eq!(report.stats.detections, 1);
    assert_eq!(report.stats.files_trusted, 0);
    assert_eq!(
        report.trust_check.as_ref().unwrap().network,
        NetworkUse::Never
    );
    // The finding says why the signature did not count.
    assert!(
        matches!(
            &report.detections[0].trust,
            Some(TrustAnswer::NotTrusted { reason, .. }) if reason == "revocation_unknown"
        ),
        "{:?}",
        report.detections[0].trust
    );
    let status = user_.status().unwrap();
    assert_eq!(status.runs_with.unwrap()["trust_check"]["network"], "never");
    assert_eq!(status.settings, Some(on(false)));
    assert!(status.notes.is_empty(), "{:?}", status.notes);

    // Who changed it is in the record, by the setting's name, and in
    // the log.
    let record = admin.changes(0).unwrap();
    let last = record.changes.last().unwrap();
    assert_eq!(
        (last.by, last.who.as_str(), last.what.as_str()),
        (By::User, ADMINISTRATOR, "settings.revocation_lists")
    );
    assert_eq!((&last.from, &last.to), (&json!(true), &json!(false)));
    assert!(
        lines(&log).contains(&format!(
            "settings.revocation_lists changed from true to false by {ADMINISTRATOR}"
        )),
        "{:#?}",
        lines(&log)
    );

    // The two settings do not get in each other's way: a scan that
    // does not unpack archives still asks the check that the other
    // setting names.
    fs::write(dir.join("packed.zip"), zip_of(&[("inside.bin", PUBLISHED)])).unwrap();
    admin.set(Setting::Archives(false)).unwrap();
    admin.set(Setting::RevocationLists(true)).unwrap();
    let report = scan(&mut user_, &dir);
    assert!(!report.archives);
    assert_eq!((nobody.asked(), fetching.asked()), (1, 2));
    assert_eq!(
        report.trust_check.as_ref().unwrap().network,
        NetworkUse::ListedSigners
    );
    assert_eq!(
        user_.settings().unwrap().0,
        Settings {
            archives: false,
            revocation_lists: true,
        }
    );

    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();
}

#[test]
fn what_was_set_is_still_there_when_the_service_was_stopped_and_started() {
    let (_keep, state) = folder();
    let (_tool, dir) = a_tool();
    {
        let (nobody, fetching) = the_two();
        let (server, _log) = with_two_ways(&nobody, &fetching, &state);
        let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
        admin
            .set(Setting::RevocationLists(!REVOCATION_LISTS_BY_DEFAULT))
            .unwrap();
        drop(admin);
        service.join().unwrap();
    }
    // Another service with the same folder, as after a restart, and
    // with checks of its own.
    let (nobody, fetching) = the_two();
    let (server, log) = with_two_ways(&nobody, &fetching, &state);
    let (mut user_, service) = caller_from(&server, user(USER));
    assert_eq!(
        user_.settings().unwrap(),
        (on(!REVOCATION_LISTS_BY_DEFAULT), vec![])
    );
    // What is not as the program comes is said when the service
    // starts.
    assert_eq!(
        lines(&log),
        [if REVOCATION_LISTS_BY_DEFAULT {
            "settings: lists of revoked certificates are not fetched"
        } else {
            "settings: lists of revoked certificates are fetched"
        }]
    );
    scan(&mut user_, &dir);
    assert_eq!(
        (nobody.asked(), fetching.asked()),
        if REVOCATION_LISTS_BY_DEFAULT {
            (1, 0)
        } else {
            (0, 1)
        }
    );
    drop(user_);
    service.join().unwrap();
}

/// A scan reads the settings once, when it starts. One that is in the
/// middle of asking when an administrator switches the lists off goes
/// on with the check that it started with, to its last file, and its
/// report says that check: half a scan that asked one way and half
/// that asked the other would be a report that nobody could read.
#[test]
fn a_scan_goes_one_way_from_its_start_to_its_end() {
    let (_keep, state) = folder();
    let (nobody, fetching) = the_two();
    let (server, _log) = with_two_ways(&nobody, &fetching, &state);
    let (_keep, dir) = folder();
    for name in ["a.bin", "b.bin", "c.bin"] {
        fs::write(dir.join(name), PUBLISHED).unwrap();
    }
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    admin.set(Setting::RevocationLists(true)).unwrap();

    // The scan starts, and waits in its first question.
    fetching.hold();
    let scanning = {
        let dir = dir.clone();
        thread::spawn(move || {
            let report = scan(&mut user_, &dir);
            (report, user_)
        })
    };
    let began = Instant::now();
    while fetching.asked() == 0 {
        assert!(began.elapsed() < SOON, "the scan asked nobody");
        thread::sleep(Duration::from_millis(10));
    }

    // Switched off under it. A scan that started now would ask nobody,
    // and whoever switched it off is told at that moment that the scan
    // which runs is not such a one: it can run for hours yet.
    assert_eq!(
        admin.set(Setting::RevocationLists(false)).unwrap(),
        (
            on(false),
            vec![
                "1 scan that runs now started before this change and goes on as it started, to \
                 its end: a scan goes by the settings as they are when it starts"
                    .to_owned()
            ]
        )
    );
    // That was the answer to the change, and is said nowhere else.
    assert_eq!(admin.settings().unwrap(), (on(false), vec![]));
    assert_eq!(
        admin.status().unwrap().runs_with.unwrap()["trust_check"]["network"],
        "never"
    );

    // The scan that runs goes on as it started: all three files are
    // asked about of the check that fetches.
    fetching.let_go();
    let (report, mut user_) = scanning.join().unwrap();
    assert_eq!((nobody.asked(), fetching.asked()), (0, 3));
    assert!(report.is_clean(), "{:?}", report.detections);
    assert_eq!(report.stats.trust_checks, 3);
    assert_eq!(
        report.trust_check.as_ref().unwrap().network,
        NetworkUse::ListedSigners
    );

    // And the next one goes the other way, from its first file.
    let report = scan(&mut user_, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (3, 3));
    assert_eq!(report.stats.detections, 3);
    assert_eq!(
        report.trust_check.as_ref().unwrap().network,
        NetworkUse::Never
    );

    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();
}

/// A file of the settings that cannot be used is not the same as no
/// file. Where there never was one, nobody chose anything, and the
/// program's own choice holds. Where there was one, somebody may have
/// switched the lists off in it, and what it held is not known. A
/// request that goes out against such a word cannot be taken back, and
/// a list that is not fetched costs some reports. So what stands in
/// for such a file has the lists off: shown as off, off for every
/// scan, and written as off by a change that does not name them. They
/// are on again when an administrator switches them on, and by nothing
/// else.
#[test]
fn a_file_of_settings_that_cannot_be_used_leaves_the_lists_switched_off() {
    // The test is about a program that comes with the lists on. One
    // that comes with them off has nothing to hold back.
    if !REVOCATION_LISTS_BY_DEFAULT {
        return;
    }
    let off = "the lists of revoked certificates are switched off until an administrator \
               switches them on: what the file held is not known, and it may have said that \
               none is to be fetched";
    let stay_off = "the lists of revoked certificates stay switched off, as they have been \
                    since a file of the settings could not be used. Switching them on is a \
                    change of its own, of the setting revocation_lists";
    let (_tool, dir) = a_tool();

    // A file that cannot be understood is put aside when the service
    // starts. Twice: the second service is the one after a restart,
    // which finds no file of the settings and the one that was put
    // aside, and has to hold the lists back as the first did.
    let (_keep, state) = folder();
    fs::write(state.join("settings.json"), "an administrator had set this").unwrap();
    for start in 1..=2 {
        let (nobody, fetching) = the_two();
        let (server, log) = with_two_ways(&nobody, &fetching, &state);
        let (mut user_, service) = caller_from(&server, user(USER));
        // What a caller is shown is what holds: the lists are off.
        // Two sentences say why: that a file was put aside, and what
        // follows from that for the lists.
        let (settings, notes) = user_.settings().unwrap();
        assert_eq!(settings, on(false), "start {start}");
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(
            notes[0].contains("was put aside as settings.json.broken-1"),
            "{notes:?}"
        );
        assert_eq!(notes[1], off);
        assert!(lines(&log).contains(&off.to_owned()), "{:#?}", lines(&log));
        // The status says the same, and that a scan's check asks
        // nobody; and a scan asks the check that asks nobody.
        let status = user_.status().unwrap();
        assert_eq!(status.settings, Some(on(false)));
        assert_eq!(status.runs_with.unwrap()["trust_check"]["network"], "never");
        let report = scan(&mut user_, &dir);
        assert_eq!((nobody.asked(), fetching.asked()), (1, 0), "start {start}");
        assert_eq!(
            report.trust_check.as_ref().unwrap().network,
            NetworkUse::Never
        );
        drop(user_);
        service.join().unwrap();
    }

    // An administrator sets another setting. That is the word that
    // somebody has seen to the file, and nothing is said of the file
    // from here on. It is not the word that lists are to be fetched:
    // nobody said so, and the word that may have been lost was "off".
    // The lists stay off, the file is written so, and the answer to
    // this change is the last place that says why.
    let (nobody, fetching) = the_two();
    let (server, _log) = with_two_ways(&nobody, &fetching, &state);
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    let unpacked_or_not = Settings {
        archives: false,
        revocation_lists: false,
    };
    assert_eq!(
        admin.set(Setting::Archives(false)).unwrap(),
        (unpacked_or_not, vec![stay_off.to_owned()])
    );
    assert_eq!(user_.settings().unwrap(), (unpacked_or_not, vec![]));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            &fs::read_to_string(state.join("settings.json")).unwrap()
        )
        .unwrap(),
        json!({"archives": false, "revocation_lists": false, "layout": 2})
    );
    scan(&mut user_, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (1, 0));
    // The record has the change that was made, and no change of the
    // lists: nobody changed them.
    let record = admin.changes(0).unwrap();
    assert!(
        record
            .changes
            .iter()
            .all(|change| change.what != "settings.revocation_lists"),
        "{:?}",
        record.changes
    );
    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();

    // The same after a restart: the file is the service's own now, and
    // says "off".
    let (nobody, fetching) = the_two();
    let (server, _log) = with_two_ways(&nobody, &fetching, &state);
    let (mut user_, user_service) = caller_from(&server, user(USER));
    let (mut admin, admin_service) = caller_from(&server, administrator(ADMINISTRATOR));
    assert_eq!(user_.settings().unwrap(), (unpacked_or_not, vec![]));
    scan(&mut user_, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (1, 0));
    // Switched on by an administrator, the lists are on, as a change
    // of its own, which the record has.
    assert_eq!(
        admin.set(Setting::RevocationLists(true)).unwrap(),
        (
            Settings {
                archives: false,
                revocation_lists: true,
            },
            vec![]
        )
    );
    scan(&mut user_, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (1, 1));
    let record = admin.changes(0).unwrap();
    let last = record.changes.last().unwrap();
    assert_eq!(last.what, "settings.revocation_lists");
    assert_eq!((&last.from, &last.to), (&json!(false), &json!(true)));
    drop((user_, admin));
    user_service.join().unwrap();
    admin_service.join().unwrap();

    // Switching the lists on is also what ends it at once, while the
    // file that was put aside has not been seen to: that is somebody's
    // word about the lists, and it sees to the file.
    let (_keep, state) = folder();
    fs::write(state.join("settings.json"), "an administrator had set this").unwrap();
    let (nobody, fetching) = the_two();
    let (server, _log) = with_two_ways(&nobody, &fetching, &state);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
    assert_eq!(admin.settings().unwrap().0, on(false));
    assert_eq!(
        admin.set(Setting::RevocationLists(true)).unwrap(),
        (on(true), vec![])
    );
    scan(&mut admin, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (0, 1));
    drop(admin);
    service.join().unwrap();

    // A file of a newer Warden is left where it is, and cannot be set
    // over: the lists are off for as long as it is there, and the
    // sentence does not speak of a change that would be refused.
    let (_keep, state) = folder();
    fs::write(
        state.join("settings.json"),
        "{\"archives\": true, \"revocation_lists\": true, \"more\": 1, \"layout\": 99}\n",
    )
    .unwrap();
    let (nobody, fetching) = the_two();
    let (server, _log) = with_two_ways(&nobody, &fetching, &state);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
    let (settings, notes) = admin.settings().unwrap();
    assert_eq!(settings, on(false));
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(notes[0].contains("written by a newer Warden"), "{notes:?}");
    assert_eq!(
        notes[1],
        "the lists of revoked certificates are switched off while that is so: what the file \
         held is not known, and it may have said that none is to be fetched"
    );
    scan(&mut admin, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (1, 0));
    let (code, _) = refusal(admin.set(Setting::RevocationLists(true)));
    assert_eq!(code, ErrorCode::Unavailable);
    scan(&mut admin, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (2, 0));
    drop(admin);
    service.join().unwrap();

    // A service with one way shows the same value, which changes
    // nothing there, and says of the file what every service says.
    let (_keep, state) = folder();
    fs::write(state.join("settings.json"), "an administrator had set this").unwrap();
    let (server, _log) = with_one_way(Some(Says::new(NetworkUse::Never, false)), &state);
    let (mut user_, service) = caller_from(&server, user(USER));
    let (settings, notes) = user_.settings().unwrap();
    assert_eq!(settings, on(false));
    assert_eq!(notes.len(), 1, "{notes:?}");
    drop(user_);
    service.join().unwrap();

    // And where there never was a file, the program's own choice
    // holds: nobody chose anything.
    let (_keep, state) = folder();
    let (nobody, fetching) = the_two();
    let (server, _log) = with_two_ways(&nobody, &fetching, &state);
    let (mut user_, service) = caller_from(&server, user(USER));
    assert_eq!(user_.settings().unwrap(), (on(true), vec![]));
    scan(&mut user_, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (0, 1));
    drop(user_);
    service.join().unwrap();
}

/// The same for a file that is in the way: one that the service is
/// refused the look at and cannot move away, which is what CI's Windows
/// showed for a file whose access rights give the system nothing.
/// Nothing was put aside, and the service has not read the file. The
/// lists are off, an administrator's change of the other setting puts
/// a new file in its place that says "off", and the record has all the
/// settings as they are from then on.
///
/// The stand-ins: a look that is refused for the file of the settings,
/// and the last number that a file put aside can have, taken, so that
/// the file cannot be put aside.
#[test]
fn settings_in_the_way_leave_the_lists_switched_off_too() {
    if !REVOCATION_LISTS_BY_DEFAULT {
        return;
    }
    let off = "the lists of revoked certificates are switched off until an administrator \
               switches them on: what the file held is not known, and it may have said that \
               none is to be fetched";
    let stay_off = "the lists of revoked certificates stay switched off, as they have been \
                    since a file of the settings could not be used. Switching them on is a \
                    change of its own, of the setting revocation_lists";
    let (_tool, dir) = a_tool();
    let (_keep, state) = folder();
    let there = "{\"archives\": false, \"revocation_lists\": true, \"layout\": 2}\n";
    fs::write(state.join("settings.json"), there).unwrap();
    fs::write(state.join(format!("settings.json.broken-{}", u32::MAX)), "").unwrap();
    let refused: KeptVetting = Arc::new(|file: &Path| {
        if file.file_name().unwrap().to_string_lossy() == "settings.json" {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        } else {
            Ok(Ok(()))
        }
    });
    let passes: KeptVetting = Arc::new(|_: &Path| Ok(Ok(())));
    let closed = |own: &Says, fetching: &Says, vet: &KeptVetting| {
        Arc::new(
            Server::new(
                scanner_with(Some(own.clone())),
                Config::installed(),
                Box::new(|_| {}),
            )
            .fetching_lists_with(fetching.clone())
            .keeping_closed_state_in(&state, Arc::clone(vet)),
        )
    };

    let (nobody, fetching) = the_two();
    let server = closed(&nobody, &fetching, &refused);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
    // The file says that lists are fetched, and that is not read: the
    // file is not the service's to go by, whatever it says.
    let (settings, notes) = admin.settings().unwrap();
    assert_eq!(settings, on(false));
    assert!(
        notes[0].starts_with("the file of the settings could not be used (")
            && notes[0].contains(
                "the defaults are in use, with the lists of revoked certificates switched off. \
                 The next change that an administrator makes to the settings tries to put a \
                 new file in the place of settings.json"
            ),
        "{notes:?}"
    );
    assert_eq!(notes.last().unwrap(), off, "{notes:?}");
    scan(&mut admin, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (1, 0));
    assert_eq!(
        fs::read_to_string(state.join("settings.json")).unwrap(),
        there
    );

    // The change of the other setting puts a new file in the place of
    // the one in the way. The lists are off in it, and the answer says
    // that they stay off.
    let before = admin.changes(0).unwrap().changes.len();
    assert_eq!(
        admin.set(Setting::Archives(false)).unwrap(),
        (
            Settings {
                archives: false,
                revocation_lists: false,
            },
            vec![stay_off.to_owned()]
        )
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            &fs::read_to_string(state.join("settings.json")).unwrap()
        )
        .unwrap(),
        json!({"archives": false, "revocation_lists": false, "layout": 2})
    );
    let record = admin.changes(0).unwrap();
    let replaced = &record.changes[before];
    assert_eq!(replaced.what, "settings.replaced");
    assert_eq!(
        replaced.to,
        json!({"archives": false, "revocation_lists": false})
    );
    let reason = replaced.reason.as_deref().unwrap();
    assert!(
        reason.ends_with(
            ", and the defaults were in use, with the lists of revoked certificates switched \
             off, while it was there; a new file was put in its place, and what the old one \
             held is gone"
        ),
        "{reason}"
    );
    assert!(admin.status().unwrap().notes.is_empty());
    scan(&mut admin, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (2, 0));
    drop(admin);
    service.join().unwrap();

    // The next start reads the file that the service wrote, without a
    // word, and an administrator switches the lists on.
    let (nobody, fetching) = the_two();
    let server = closed(&nobody, &fetching, &passes);
    let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
    assert_eq!(
        admin.settings().unwrap(),
        (
            Settings {
                archives: false,
                revocation_lists: false,
            },
            vec![]
        )
    );
    assert_eq!(
        admin.set(Setting::Archives(true)).unwrap(),
        (on(false), vec![])
    );
    assert_eq!(
        admin.set(Setting::RevocationLists(true)).unwrap(),
        (on(true), vec![])
    );
    scan(&mut admin, &dir);
    assert_eq!((nobody.asked(), fetching.asked()), (0, 1));
    drop(admin);
    service.join().unwrap();
}

/// A service with one way to ask about a signature goes that way. A
/// caller who reads the setting must not take such a service for one
/// that fetches lists when it asks nobody, or for one that asks nobody
/// when Windows asks for it: where the setting says another thing than
/// the service does, the service says so, to every caller, in the
/// settings, in the status and in its log when it starts. Where the
/// two agree there is nothing to say, and neither is there about a
/// service that checks no signature at all.
#[test]
fn a_service_with_one_way_says_so_where_the_setting_says_another() {
    let nobody = "this service was started so that its check of who signed a file asks nobody: \
                  no list of revoked certificates is fetched, whatever the setting says";
    let windows = "this service was started so that Windows itself asks about a certificate as \
                   it sees fit: that goes on, whatever the setting for the lists of revoked \
                   certificates says";
    let fetches = "this service was started so that its check of who signed a file fetches \
                   lists of revoked certificates: that goes on, whatever the setting says";
    // The service's one check, the setting, and what is to be said.
    let cases: [(Option<Says>, bool, Option<&str>); 10] = [
        (
            Some(Says::new(NetworkUse::Never, false)),
            true,
            Some(nobody),
        ),
        (Some(Says::new(NetworkUse::Never, false)), false, None),
        (
            Some(Says::new(NetworkUse::AsTheSystemSeesFit, true)),
            false,
            Some(windows),
        ),
        (
            Some(Says::new(NetworkUse::AsTheSystemSeesFit, true)),
            true,
            None,
        ),
        (
            Some(Says::new(NetworkUse::ListedSigners, true)),
            false,
            Some(fetches),
        ),
        (Some(Says::new(NetworkUse::ListedSigners, true)), true, None),
        // A check that cannot check anything on this system asks
        // nobody about anything.
        (
            Some(Says::new(NetworkUse::AsTheSystemSeesFit, true).nowhere()),
            false,
            None,
        ),
        (
            Some(Says::new(NetworkUse::Never, false).nowhere()),
            true,
            None,
        ),
        // And a service without a check looks at no signature.
        (None, true, None),
        (None, false, None),
    ];
    for (check, lists, said) in cases {
        let label = format!(
            "{:?}, lists {lists}",
            check.as_ref().map(|check| check.describe_for_a_test())
        );
        let (_keep, state) = folder();
        let (_tool, dir) = a_tool();
        // Set by a service that has run here before, as an
        // administrator left it.
        {
            let (server, _log) = with_one_way(check.clone(), &state);
            let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
            let (settings, notes) = admin.set(Setting::RevocationLists(lists)).unwrap();
            assert_eq!(settings, on(lists), "{label}");
            // The answer to the change says it too.
            assert_eq!(notes, said.into_iter().collect::<Vec<_>>(), "{label}");
            drop(admin);
            service.join().unwrap();
        }
        let (server, log) = with_one_way(check.clone(), &state);
        let (mut user_, service) = caller_from(&server, user(USER));
        let expected: Vec<&str> = said.into_iter().collect();
        assert_eq!(
            user_.settings().unwrap(),
            (on(lists), strings(&expected)),
            "{label}"
        );
        assert_eq!(user_.status().unwrap().notes, expected, "{label}");
        let logged = lines(&log);
        assert_eq!(
            logged
                .iter()
                .filter(|line| line.starts_with("this service was started"))
                .collect::<Vec<_>>(),
            expected,
            "{label}: {logged:#?}"
        );
        // Whatever the setting says, a scan asks the one check that
        // there is, if it can be asked.
        let asked_before = check.as_ref().map_or(0, Says::asked);
        let report = scan(&mut user_, &dir);
        if let Some(check) = &check {
            let available = check.describe_for_a_test().0;
            assert_eq!(
                check.asked() - asked_before,
                usize::from(available),
                "{label}"
            );
            assert_eq!(
                report.trust_check.as_ref().unwrap().network,
                check.describe_for_a_test().1,
                "{label}"
            );
        } else {
            assert!(report.trust_check.is_none(), "{label}");
        }
        drop(user_);
        service.join().unwrap();
    }
}

fn strings(of: &[&str]) -> Vec<String> {
    of.iter().map(|one| (*one).to_owned()).collect()
}

/// The same switch with nothing standing in for anything but the
/// connection to the service: the real check, Windows itself, and a
/// listener of the test's own at the address that the certificates of
/// a test chain name.
///
/// The file is one that CI makes on a machine that is thrown away
/// afterwards (`.github/scripts/signed-test-files.ps1`), signed under a
/// chain whose certificates say that their lists are at an address of
/// this machine, and `WARDEN_SIGNED_FIXTURES` points at it. Without
/// the variable the test passes with a note, unless
/// `WARDEN_REQUIRE_SIGNED_FIXTURES` is `1`, as it is in CI. What the
/// check itself does with a list is tested in the crate of the check,
/// against the same file.
#[cfg(windows)]
mod with_the_real_check {
    // A test that says why it was skipped may print.
    #![allow(clippy::disallowed_macros)]

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;

    use warden_engine::{
        Confidence, Detector, DetectorError, FileView, Finding, Session, ThreatCategory,
    };
    use warden_trust::{Found, Network, Options, Route, TrustList, Verifier};

    use super::*;

    /// Where the certificates of the test chain say that their lists
    /// are, and the two lists.
    const PORT: u16 = 47921;
    const PUBLISHERS: &str = "/publisher.crl";
    const AUTHORITYS: &str = "/authority.crl";

    /// The folder with the signed test files, or nothing, with a note,
    /// where there is none and none is required.
    fn fixtures() -> Option<PathBuf> {
        let required = std::env::var("WARDEN_REQUIRE_SIGNED_FIXTURES").is_ok_and(|is| is == "1");
        match std::env::var_os("WARDEN_SIGNED_FIXTURES") {
            Some(folder) if Path::new(&folder).join("listed.exe").exists() => {
                Some(PathBuf::from(folder))
            }
            _ if required => {
                panic!("WARDEN_SIGNED_FIXTURES does not point at a folder with listed.exe")
            }
            _ => {
                eprintln!("skipped: WARDEN_SIGNED_FIXTURES is not set, see docs/TESTING.md");
                None
            }
        }
    }

    /// A detector whose finding is in every file and gives way to a
    /// signature: it stands in for a published rule that is wrong
    /// about a clean file.
    struct EveryFile;

    impl Detector for EveryFile {
        fn id(&self) -> &'static str {
            "every-file"
        }

        fn needs_content(&self) -> bool {
            false
        }

        fn session(&self) -> Box<dyn Session + '_> {
            Box::new(self)
        }
    }

    impl Session for &EveryFile {
        fn inspect(&mut self, _: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
            Ok(vec![
                Finding::new(
                    "every-file",
                    "Test.Every_File",
                    ThreatCategory::Malware,
                    Confidence::High,
                    vec!["is a file".to_owned()],
                )
                .yielding_to_trust(),
            ])
        }
    }

    /// A listener at the address that the test chain's certificates
    /// name. It answers a call for one of `lists` with that list, and
    /// keeps the path of every call that it gets.
    fn listening(lists: Vec<(&'static str, Vec<u8>)>) -> Arc<Mutex<Vec<String>>> {
        let listener = TcpListener::bind(("127.0.0.1", PORT)).unwrap_or_else(|error| {
            panic!(
                "the test cannot listen at 127.0.0.1:{PORT}, where the test chain says its \
                 lists are: {error}"
            )
        });
        let heard: Arc<Mutex<Vec<String>>> = Arc::default();
        let kept = Arc::clone(&heard);
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut request = Vec::new();
                let mut piece = [0u8; 1024];
                while !request.windows(4).any(|four| four == b"\r\n\r\n")
                    && request.len() < 16 * 1024
                {
                    match stream.read(&mut piece) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&piece[..read]),
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
                let list = lists.iter().find(|(of, _)| *of == path);
                kept.lock().unwrap().push(path);
                let _ = match list {
                    Some((_, list)) => stream
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n\
                                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                                list.len()
                            )
                            .as_bytes(),
                        )
                        .and_then(|()| stream.write_all(list)),
                    None => stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    ),
                };
            }
        });
        heard
    }

    #[test]
    fn the_setting_is_the_difference_between_a_request_and_none() {
        let Some(fixtures) = fixtures() else {
            return;
        };
        let file = fixtures.join("listed.exe");
        let list = |name: &str| {
            fs::read(fixtures.join("lists").join(name))
                .unwrap_or_else(|error| panic!("lists\\{name}: {error}"))
        };
        let heard = listening(vec![
            (PUBLISHERS, list("publisher-good.crl")),
            (AUTHORITYS, list("authority-good.crl")),
        ]);
        let heard_since = || std::mem::take(&mut *heard.lock().unwrap());

        // Who signed the file, as Windows says by itself: the trust
        // list of this test names that chain's root, the file, and
        // this machine as the computer to ask.
        let by_itself = Verifier::new(
            TrustList::builtin().unwrap(),
            Options {
                network: Network::Never,
            },
        )
        .examine(&file, None, true);
        let Some(Found::Valid { signer, .. }) = by_itself
            .routes
            .iter()
            .find(|report| report.route == Route::Embedded)
            .map(|report| &report.found)
        else {
            panic!("no valid signature in listed.exe: {by_itself:?}");
        };
        assert!(
            signer.accepted,
            "Windows on this machine turns a signature down when it cannot find out whether a \
             certificate was revoked, so the check asks nobody, and this test has nothing to \
             show"
        );
        let root = signer.chain.last().unwrap().sha256.clone();
        let sha256 = by_itself.sha256.clone().expect("the file's SHA-256");
        let trust_list = || {
            TrustList::parse(&format!(
                r#"
[[publisher]]
name = "Warden Test Listed Publisher"
common_name = "Warden Test Listed Publisher"
organization = "Warden Test"
anchor = "sha256:{root}"
revocation_hosts = ["127.0.0.1:{PORT}"]
signs = "One test file of this project's own making."
reason = "For the test of the setting that says whether lists are fetched."
added = 2026-12-25

[[publisher.evidence]]
file = 'listed.exe'
sha256 = "{sha256}"
route = "embedded"
seen = 2026-12-25
machine = "a machine of this project's CI"
"#
            ))
            .expect("the test's trust list")
        };
        let check = |network| Verifier::new(trust_list(), Options { network });

        // The service as its program puts it together for a whole
        // computer: a scanner whose own check asks nobody, and the
        // check that fetches lists beside it.
        let (_keep, state) = folder();
        let scanner = Scanner::builder()
            .detector(EveryFile)
            .trust(check(Network::Never))
            .options(ScanOptions {
                threads: 1,
                ..ScanOptions::default()
            })
            .build();
        let server = Arc::new(
            Server::new(scanner, Config::installed(), Box::new(|_| {}))
                .fetching_lists_with(check(Network::AboutListed))
                .keeping_state_in(&state),
        );
        let (_keep, dir) = folder();
        fs::copy(&file, dir.join("listed.exe")).unwrap();
        let (mut admin, service) = caller_from(&server, administrator(ADMINISTRATOR));
        let unknown = |report: &ScanReport| {
            assert_eq!(report.stats.trust_checks, 1);
            assert_eq!(report.stats.files_trusted, 0);
            assert!(
                matches!(
                    &report.detections[0].trust,
                    Some(TrustAnswer::NotTrusted { reason, .. }) if reason == "revocation_unknown"
                ),
                "{:?}",
                report.detections
            );
        };

        // Switched off: Windows says that the signature holds, and
        // does not know whether a certificate was revoked. The file is
        // reported, and nobody was asked: the listener, which is where
        // the certificates say to ask, hears nothing.
        admin.set(Setting::RevocationLists(false)).unwrap();
        let report = scan(&mut admin, &dir);
        unknown(&report);
        assert_eq!(
            report.trust_check.as_ref().unwrap().network,
            NetworkUse::Never
        );
        thread::sleep(Duration::from_millis(300));
        assert_eq!(heard_since(), Vec::<String>::new());

        // Switched on: the same scan fetches the two lists, the
        // publisher's first, Windows judges them, and the file is
        // vouched for.
        admin.set(Setting::RevocationLists(true)).unwrap();
        let report = scan(&mut admin, &dir);
        assert!(report.is_clean(), "{:?}", report.detections);
        assert_eq!(report.stats.files_trusted, 1);
        assert!(
            matches!(
                &report.recorded[0].trust,
                Some(TrustAnswer::Trusted { publisher, route, .. })
                    if publisher == "Warden Test Listed Publisher" && route == "embedded"
            ),
            "{:?}",
            report.recorded
        );
        assert_eq!(
            report.trust_check.as_ref().unwrap().network,
            NetworkUse::ListedSigners
        );
        assert_eq!(heard_since(), [PUBLISHERS, AUTHORITYS]);

        // Switched off again: nothing more is heard, and the file is
        // reported as before. What the check that fetches has learned
        // is its own; the check that asks nobody knows none of it, and
        // neither does Windows.
        admin.set(Setting::RevocationLists(false)).unwrap();
        let report = scan(&mut admin, &dir);
        unknown(&report);
        thread::sleep(Duration::from_millis(300));
        assert_eq!(heard_since(), Vec::<String>::new());

        drop(admin);
        service.join().unwrap();
    }
}
