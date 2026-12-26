//! Scans that are set for a time of day: who sets one and takes it
//! back, who is told what about them, what the service keeps of a
//! schedule and what it remembers about it, and what is still there
//! after the service was stopped and started.
//!
//! These tests are about the requests and about the two files. How a
//! schedule comes due and what its scan does is in `scheduled.rs`.
//!
//! The service's side is the real one, and the connection is two ends in
//! the same process. A caller is who the test says it is. Where a folder
//! really is, is the answer of the computer that the tests run on. The
//! clock is one that the test turns, and what no real folder says on
//! demand is the test's to say.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use warden_ipc::{
    By, Client, ClientError, Days, ErrorCode, Runs, Scheduled, TimeOfDay, ToScan, memory,
};
use warden_service::schedules::{MAX_FOLDERS, MAX_SCHEDULES};
use warden_service::{Config, SERVICE_VERSION, Server, kept_files};

use common::{
    Asked, Counted, Lends, Turned, administrator, caller_from, caller_lending, folder, scanner,
    server_by_the_clock, text, user,
};

/// The two files in the folder of the state.
const SCHEDULES_FILE: &str = "schedules.json";
const SERVED_FILE: &str = "served.json";

/// A user of the computer without an administrator's rights, and one
/// with them, by names as Windows writes users.
const USER: &str = "S-1-5-21-7-7-7-1001";
const ADMINISTRATOR: &str = "S-1-5-21-7-7-7-500";

/// What a service that is in order has to say about its schedules:
/// nothing.
const NOTHING: [&str; 0] = [];

/// What every caller is told about the scans of a schedule that has
/// never run: up to which moment it counts as served.
fn never_run(served: &str) -> Runs {
    Runs {
        served: served.to_owned(),
        running: false,
        last: None,
        all_scanned: None,
        rests_until: None,
    }
}

/// The code and the words of a request that the service refused.
fn refusal<T>(answer: Result<T, ClientError>) -> (ErrorCode, String) {
    match answer {
        Err(ClientError::Service { code, message }) => (code, message),
        Err(other) => panic!("not a refusal by the service: {other}"),
        Ok(_) => panic!("the request was carried out"),
    }
}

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

/// The names in the folder of the state, sorted.
fn names(state: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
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

/// A service as it is installed for a whole computer, with a folder for
/// its state, the stand-in for the system's answers about folders, and
/// a clock that the test turns. The clock shows the 24th of December
/// 2026, a Thursday, at noon, until a test says otherwise.
struct Service {
    _keep: tempfile::TempDir,
    state: PathBuf,
    system: Arc<Asked>,
    clock: Arc<Turned>,
    server: Arc<Server>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Service {
    fn new() -> Self {
        Self::with(Config::installed())
    }

    fn with(config: Config) -> Self {
        let (keep, state) = folder();
        Self::keeping(keep, state, config)
    }

    /// A service that finds what is in `state` when it starts.
    fn keeping(keep: tempfile::TempDir, state: PathBuf, config: Config) -> Self {
        let system = Asked::new();
        let clock = Turned::at("2026-12-24 12:00");
        let (server, log) =
            server_by_the_clock(scanner(), config, &state, system.clone(), clock.clone());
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
        // Stopped first: a service that has ended has let go of what
        // it held, the folder of its quarantine among it.
        self.server.stop();
        let (server, log) = server_by_the_clock(
            scanner(),
            Config::installed(),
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
}

#[test]
fn an_administrator_sets_a_schedule_and_takes_it_back_and_a_user_is_refused_both() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");

    let mut user = service.user();
    let (code, said) = refusal(user.schedule(Days::Sunday, at("03:00"), folders(&[&games])));
    assert_eq!(code, ErrorCode::NeedsAdministrator);
    assert!(
        said.contains("setting a scan for a time of day takes an administrator's rights")
            && said.contains("nothing was changed"),
        "{said}"
    );
    // Nothing was written, and nothing was set.
    assert!(
        names(&service.state)
            .iter()
            .all(|name| { !name.starts_with(SCHEDULES_FILE) && !name.starts_with(SERVED_FILE) })
    );
    assert!(user.schedules().unwrap().schedules.is_empty());

    let mut admin = service.administrator();
    let set = admin
        .schedule(Days::Sunday, at("03:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(set.added, Some(1));
    assert_eq!(set.removed, None);
    let [one] = set.schedules.as_slice() else {
        panic!("{:?}", set.schedules);
    };
    assert_eq!(
        (one.id, one.days, one.at, one.everything, one.folders),
        (1, Days::Sunday, at("03:00"), false, 1)
    );
    let named = one.named.as_ref().unwrap();
    assert_eq!(named.len(), 1);
    assert_eq!(named[0].written, text(&games));
    assert_eq!(one.by.as_deref(), Some(ADMINISTRATOR));
    assert!(one.set.as_deref().is_some_and(|when| when.ends_with('Z')));
    assert!(service.state.join(SCHEDULES_FILE).is_file());
    // A service whose two files are in order has nothing to say about
    // how its schedules are kept: not with the schedules, and not in
    // the status.
    assert_eq!(set.notes, NOTHING);
    assert_eq!(user.schedules().unwrap().notes, NOTHING);
    assert_eq!(user.status().unwrap().notes, NOTHING);
    assert!(lines(&service.log).iter().any(|line| line
        == &format!("schedules: number 1 set by {ADMINISTRATOR}: sunday at 03:00, 1 folder")));

    // The user may not take it back either, and it stays.
    let (code, said) = refusal(user.unschedule(1));
    assert_eq!(code, ErrorCode::NeedsAdministrator);
    assert!(
        said.contains(
            "taking back a scan that is set for a time of day takes an administrator's rights"
        ) && said.contains("nothing was changed"),
        "{said}"
    );
    assert_eq!(admin.schedules().unwrap().schedules.len(), 1);

    // The administrator takes it back, and it is gone: for a second
    // request too.
    let taken = admin.unschedule(1).unwrap();
    assert_eq!(taken.added, None);
    assert!(taken.notes.is_empty(), "{:?}", taken.notes);
    assert!(user.status().unwrap().notes.is_empty());
    assert_eq!(taken.removed.as_ref().map(|schedule| schedule.id), Some(1));
    assert_eq!(
        taken.removed.as_ref().unwrap().named.as_ref().unwrap()[0].written,
        text(&games)
    );
    assert!(taken.schedules.is_empty());
    assert!(lines(&service.log).iter().any(|line| line
        == &format!(
            "schedules: number 1 taken back by {ADMINISTRATOR}: sunday at 03:00, 1 folder"
        )));
    let (code, said) = refusal(admin.unschedule(1));
    assert_eq!(code, ErrorCode::NotFound);
    assert!(
        said.contains("no schedule has the number 1") && said.contains("nothing was changed"),
        "{said}"
    );
    assert_eq!(
        on_disk(&service.state, SCHEDULES_FILE)["schedules"],
        json!([])
    );
}

#[test]
fn at_a_service_that_is_its_users_own_that_user_sets_a_schedule() {
    // A service in a terminal, for the user who started it: whoever may
    // call it may change it.
    let service = Service::with(Config::default());
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let mut user = service.user();
    let set = user
        .schedule(Days::Daily, at("23:59"), folders(&[&games]))
        .unwrap();
    assert_eq!(set.added, Some(1));
    // And is told which folders, being one who may set them.
    assert_eq!(
        set.schedules[0].named.as_ref().unwrap()[0].written,
        text(&games)
    );
    assert_eq!(set.schedules[0].by.as_deref(), Some(USER));
    assert!(user.unschedule(1).unwrap().schedules.is_empty());
}

#[test]
fn every_caller_is_told_when_a_schedule_runs_and_only_one_who_may_set_it_which_folders() {
    let service = Service::new();
    service.system.has_drives_from_now_on();
    let (_keep, dir) = folder();
    let private = a_folder(&dir, "what-somebody-expects-something-in");
    let other = a_folder(&dir, "another-folder-of-the-same-schedule");
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("04:30"), ToScan::Everything)
        .unwrap();
    admin
        .schedule(Days::Sunday, at("03:00"), folders(&[&private, &other]))
        .unwrap();

    // What a user is told: when each runs and how much it scans.
    let mut user = service.user();
    let told = user.schedules().unwrap();
    assert_eq!(
        told.schedules,
        [
            Scheduled {
                id: 1,
                days: Days::Daily,
                at: at("04:30"),
                everything: true,
                folders: 0,
                named: None,
                set: None,
                by: None,
                // Up to which moment it counts as served is every
                // caller's to know, with how its scans have gone: none
                // has run.
                runs: Some(never_run("2026-12-24 04:30")),
            },
            Scheduled {
                id: 2,
                days: Days::Sunday,
                at: at("03:00"),
                everything: false,
                folders: 2,
                named: None,
                set: None,
                by: None,
                runs: Some(never_run("2026-12-20 03:00")),
            },
        ]
    );
    // Nothing of the folders, or of who set them and when, is in the
    // answer under any name.
    let as_sent = serde_json::to_string(&told).unwrap();
    for word in [
        "what-somebody",
        "another-folder",
        ADMINISTRATOR,
        "named",
        "\"set\"",
        "\"by\"",
    ] {
        assert!(!as_sent.contains(word), "{word} is in {as_sent}");
    }

    // What an administrator is told has them.
    let told = admin.schedules().unwrap();
    assert_eq!(told.schedules[0].named, None);
    assert_eq!(told.schedules[0].by.as_deref(), Some(ADMINISTRATOR));
    let named = told.schedules[1].named.as_ref().unwrap();
    assert_eq!(
        named
            .iter()
            .map(|folder| folder.written.clone())
            .collect::<Vec<_>>(),
        [text(&private), text(&other)]
    );
    // Where each really is, is written as the system writes a place.
    for (folder, path) in named.iter().zip([&private, &other]) {
        assert_eq!(
            folder.place,
            warden_service::exclusions::shown(&warden_service::places::System::written(
                &*service.system,
                &service.system.place_at(path)
            ))
        );
    }

    // How many there are is in the status of both.
    assert_eq!(user.status().unwrap().schedules, Some(2));
    assert_eq!(admin.status().unwrap().schedules, Some(2));
}

#[test]
fn a_schedule_keeps_where_its_folder_really_is_and_each_place_once() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let music = a_folder(&dir, "music");
    let link = dir.join("link-to-games");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&games, &link).unwrap();
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&games)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    let mut admin = service.administrator();
    // By the link, by the folder itself, and another folder after the
    // two.
    let set = admin
        .schedule(Days::Daily, at("03:00"), folders(&[&link, &games, &music]))
        .unwrap();
    // The same place by two paths is one folder of the schedule, under
    // the path that came first.
    assert_eq!(set.schedules[0].folders, 2);
    let named = set.schedules[0].named.as_ref().unwrap();
    assert_eq!(
        named
            .iter()
            .map(|folder| folder.written.clone())
            .collect::<Vec<_>>(),
        [text(&link), text(&music)]
    );
    // What the file keeps is the place of the folder that the link
    // leads to, as the system says it, and the path as it was written.
    let kept = on_disk(&service.state, SCHEDULES_FILE);
    let real = service.system.place_at(&games);
    assert_eq!(
        kept["schedules"][0]["what"]["folders"][0],
        json!({"volume": real.volume, "names": real.names, "as": text(&link)})
    );
    assert_eq!(real.names.last().map(String::as_str), Some("games"));
    let real = service.system.place_at(&music);
    assert_eq!(
        kept["schedules"][0]["what"]["folders"][1],
        json!({"volume": real.volume, "names": real.names, "as": text(&music)})
    );
    assert_eq!(
        kept["schedules"][0]["what"]["folders"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // The record has a line for each folder that was kept, each with
    // its own place: the path that was dropped has none, and does not
    // shift the others.
    let place = |path: &Path| {
        warden_service::exclusions::in_the_record(&warden_service::places::System::written(
            &*service.system,
            &service.system.place_at(path),
        ))
    };
    let lines: Vec<Value> = admin
        .changes(0)
        .unwrap()
        .changes
        .iter()
        .filter(|change| change.what == "schedules.added.folder")
        .map(|change| change.to.clone())
        .collect();
    assert_eq!(
        lines,
        [
            json!({"id": 1, "as": text(&link), "place": place(&games)}),
            json!({"id": 1, "as": text(&music), "place": place(&music)}),
        ]
    );
    assert_ne!(place(&games), place(&music));
}

/// A place that takes more bytes to write than a schedule keeps is
/// refused when it is named, and not found out when the file is read
/// at the next start; one that is exactly as long as a schedule keeps
/// is taken, and is read back. Paths that long are made with the
/// system's own calls, which take one on Linux as it is.
#[cfg(unix)]
#[test]
fn a_place_of_as_many_bytes_as_a_schedule_keeps_is_taken_and_one_more_byte_is_refused() {
    let mut service = Service::new();
    let (_keep, dir) = folder();
    // A folder below `dir` whose place takes exactly so many bytes to
    // write: nine names of 200 bytes, and one that makes up the rest.
    // A name counts one more than its length, and the place has the
    // volume's own name besides.
    let with_a_place_of = |bytes: usize| -> PathBuf {
        let mut deep = dir.clone();
        for _ in 0..9 {
            deep.push("n".repeat(200));
        }
        fs::create_dir_all(&deep).unwrap();
        let so_far = service.system.place_at(&deep).bytes();
        deep.push("l".repeat(bytes - so_far - 1));
        fs::create_dir(&deep).unwrap();
        assert_eq!(service.system.place_at(&deep).bytes(), bytes);
        // As a request names it, the path is no longer than a request
        // may be: what is refused below is refused for the place.
        assert!(text(&deep).len() <= 2000);
        deep
    };
    let just_fits = with_a_place_of(2000);
    let one_more = with_a_place_of(2001);

    let mut admin = service.administrator();
    let (code, said) = refusal(admin.schedule(Days::Daily, at("03:00"), folders(&[&one_more])));
    assert_eq!(code, ErrorCode::BadRequest, "{said}");
    assert!(
        said.contains(
            "the place where it really is takes 2001 bytes to write, and a schedule takes a \
             place of at most 2000"
        ),
        "{said}"
    );
    assert!(admin.schedules().unwrap().schedules.is_empty());
    let set = admin
        .schedule(Days::Daily, at("03:00"), folders(&[&just_fits]))
        .unwrap();
    assert_eq!(set.added, Some(1));
    // And the file that holds it is one that the next start reads.
    service.started_again();
    let told = service.administrator().schedules().unwrap();
    assert_eq!(told.schedules.len(), 1);
    assert_eq!(told.notes, NOTHING);
}

#[test]
fn what_cannot_be_scanned_on_a_schedule_is_refused_with_its_reason() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let file = dir.join("a-file");
    fs::write(&file, b"not a folder").unwrap();
    let closed = a_folder(&dir, "not-for-the-service");
    service
        .system
        .is_not_opened_to_be_listed("not-for-the-service");

    let mut admin = service.administrator();
    let mut refused = |what: ToScan, code: ErrorCode, why: &str| {
        let (was, said) = refusal(admin.schedule(Days::Daily, at("03:00"), what));
        assert_eq!(was, code, "{said}");
        assert!(said.contains(why), "{said:?} does not say {why:?}");
    };
    refused(
        folders(&[&file]),
        ErrorCode::BadRequest,
        "a schedule names folders, and this is a file",
    );
    refused(
        folders(&[&dir.join("not-there")]),
        ErrorCode::NotFound,
        "it could not be opened as this caller",
    );
    refused(
        ToScan::Folders(vec!["games".to_owned()]),
        ErrorCode::BadRequest,
        "",
    );
    refused(
        ToScan::Folders(Vec::new()),
        ErrorCode::BadRequest,
        "a schedule names at least one folder, or everything",
    );
    // One folder that cannot be scanned refuses the schedule as a
    // whole: a schedule of fewer folders is not the one that was asked
    // for.
    refused(
        folders(&[&games, &file]),
        ErrorCode::BadRequest,
        "a schedule names folders, and this is a file",
    );
    refused(
        folders(&[&closed]),
        ErrorCode::BadRequest,
        "the service itself cannot open it at its place (the stand-in does not open it to be \
         listed), so no scan on a schedule could read it",
    );
    // Seventeen folders, of which sixteen would do.
    let many: Vec<PathBuf> = (0..=MAX_FOLDERS)
        .map(|n| a_folder(&dir, &format!("f{n}")))
        .collect();
    let paths: Vec<&Path> = many.iter().map(PathBuf::as_path).collect();
    refused(
        folders(&paths),
        ErrorCode::BadRequest,
        "a schedule names 16 folders at the most",
    );
    // And seventeen paths to one place: more paths than a schedule has
    // folders are not opened to see whether they are fewer places.
    refused(
        folders(&[games.as_path(); 17]),
        ErrorCode::BadRequest,
        "a schedule names 16 folders at the most",
    );
    // A folder that is another one by the time the service opens its
    // place: somebody swapped it between the two openings.
    let swapped = a_folder(&dir, "swapped");
    service
        .system
        .is_another_folder_when_it_is_listed("swapped", &games);
    refused(
        folders(&[&swapped]),
        ErrorCode::BadRequest,
        "what is at its place changed while it was looked at; nothing was set",
    );
    // "Everything" on a system that has no drives to find.
    refused(
        ToScan::Everything,
        ErrorCode::BadRequest,
        "on this system a schedule names the folders that it scans",
    );
    // Every refusal names the path that it is about, where it is about
    // one, and says that nothing was set.
    let (_, said) = refusal(admin.schedule(Days::Daily, at("03:00"), folders(&[&file])));
    assert!(
        said.contains(&text(&file)) && said.contains("nothing was set"),
        "{said}"
    );

    // After all of that there is no schedule, and neither file.
    assert!(admin.schedules().unwrap().schedules.is_empty());
    assert!(
        names(&service.state)
            .iter()
            .all(|name| { !name.starts_with(SCHEDULES_FILE) && !name.starts_with(SERVED_FILE) })
    );

    // Sixteen folders are a schedule, and so is everything once the
    // system has drives.
    let set = admin
        .schedule(Days::Daily, at("03:00"), folders(&paths[..MAX_FOLDERS]))
        .unwrap();
    assert_eq!(set.schedules[0].folders, 16);
    service.system.has_drives_from_now_on();
    let set = admin
        .schedule(Days::Daily, at("03:00"), ToScan::Everything)
        .unwrap();
    assert!(set.schedules[1].everything);
}

#[test]
fn there_is_room_for_sixteen_schedules_and_the_seventeenth_is_refused_before_anything_is_opened() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let mut admin = service.administrator();
    for number in 1..=MAX_SCHEDULES as u64 {
        let set = admin
            .schedule(Days::Daily, at("03:00"), folders(&[&games]))
            .unwrap();
        assert_eq!(set.added, Some(number));
    }
    // The seventeenth names something that is not there, and is told
    // that there is no room: the service did not go and look.
    let (code, said) =
        refusal(admin.schedule(Days::Daily, at("03:00"), folders(&[&dir.join("not-there")])));
    assert_eq!(code, ErrorCode::BadRequest);
    assert!(
        said.contains("there are 16 schedules, and there can be no more"),
        "{said}"
    );
    // One is taken back, and there is room for one: under a number
    // that no schedule had.
    admin.unschedule(5).unwrap();
    let set = admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(set.added, Some(17));
    assert_eq!(set.schedules.len(), 16);
}

#[test]
fn a_schedule_that_is_set_counts_as_served_up_to_the_last_moment_that_the_clock_has_reached() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let mut admin = service.administrator();
    let remembered = |service: &Service, number: usize| {
        on_disk(&service.state, SERVED_FILE)["of"][number - 1].clone()
    };

    // A minute before its time: yesterday's is the last one reached,
    // so today's is still to come and the schedule runs today.
    service.clock.turn_to("2026-12-24 02:59");
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(
        remembered(&service, 1),
        json!({
            "id": 1,
            "moment": "2026-12-23 03:00",
            "scans": 0,
            "last": null,
            "without_end": 0,
            "rests_until": null,
            "all_scanned": null
        })
    );
    // At its time: today's was reached, and its first scan is
    // tomorrow's.
    service.clock.turn_to("2026-12-24 03:00");
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(remembered(&service, 2)["moment"], json!("2026-12-24 03:00"));
    // The 24th is a Thursday: a schedule for Sundays has last reached
    // the 20th, and one for Thursdays at a later hour the 17th.
    admin
        .schedule(Days::Sunday, at("03:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(remembered(&service, 3)["moment"], json!("2026-12-20 03:00"));
    admin
        .schedule(Days::Thursday, at("03:01"), folders(&[&games]))
        .unwrap();
    assert_eq!(remembered(&service, 4)["moment"], json!("2026-12-17 03:01"));
    // The notes say which program wrote them, and remember nothing
    // else yet.
    let notes = on_disk(&service.state, SERVED_FILE);
    assert_eq!(notes["by"], json!(SERVICE_VERSION));
    assert_eq!(notes["no_end"], json!([]));
    assert_eq!(notes["of"].as_array().unwrap().len(), 4);

    // A clock that shows no time that a schedule could go by: nothing
    // is set, and nothing is written.
    service.clock.shows_nothing();
    let before = (
        fs::read(service.state.join(SCHEDULES_FILE)).unwrap(),
        fs::read(service.state.join(SERVED_FILE)).unwrap(),
    );
    let (code, said) = refusal(admin.schedule(Days::Daily, at("03:00"), folders(&[&games])));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(
        said.contains("the clock of this computer shows no time that a schedule could go by")
            && said.contains("nothing was set"),
        "{said}"
    );
    assert_eq!(
        before,
        (
            fs::read(service.state.join(SCHEDULES_FILE)).unwrap(),
            fs::read(service.state.join(SERVED_FILE)).unwrap(),
        )
    );
    assert_eq!(admin.schedules().unwrap().schedules.len(), 4);
}

#[test]
fn taking_a_schedule_back_drops_what_was_remembered_about_it() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let mut admin = service.administrator();
    for _ in 0..3 {
        admin
            .schedule(Days::Daily, at("03:00"), folders(&[&games]))
            .unwrap();
    }
    let remembered = |service: &Service| -> Vec<u64> {
        on_disk(&service.state, SERVED_FILE)["of"]
            .as_array()
            .unwrap()
            .iter()
            .map(|one| one["id"].as_u64().unwrap())
            .collect()
    };
    assert_eq!(remembered(&service), [1, 2, 3]);
    admin.unschedule(2).unwrap();
    assert_eq!(remembered(&service), [1, 3]);
    admin.unschedule(1).unwrap();
    admin.unschedule(3).unwrap();
    assert_eq!(remembered(&service), [0_u64; 0]);
}

#[test]
fn what_was_set_is_there_after_the_service_was_stopped_and_started() {
    let mut service = Service::new();
    service.system.has_drives_from_now_on();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let set = {
        let mut admin = service.administrator();
        admin
            .schedule(Days::Daily, at("04:30"), ToScan::Everything)
            .unwrap();
        admin
            .schedule(Days::Sunday, at("03:00"), folders(&[&games]))
            .unwrap();
        admin.unschedule(1).unwrap();
        admin.schedules().unwrap()
    };
    let notes = on_disk(&service.state, SERVED_FILE);

    service.started_again();
    let mut admin = service.administrator();
    assert_eq!(admin.schedules().unwrap(), set);
    assert_eq!(admin.status().unwrap().schedules, Some(1));
    // What was remembered is as it was: nothing was dropped, and
    // nothing was written anew.
    assert_eq!(on_disk(&service.state, SERVED_FILE), notes);
    assert!(lines(&service.log).contains(&"schedules: 1 scan is set".to_owned()));
    // And a number is not given out twice, also after a start.
    let again = admin
        .schedule(Days::Daily, at("04:30"), ToScan::Everything)
        .unwrap();
    assert_eq!(again.added, Some(3));
    // Whoever removes the service finds both files among its own.
    let kept: Vec<String> = kept_files(&service.state)
        .iter()
        .map(|file| file.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(kept.contains(&SCHEDULES_FILE.to_owned()), "{kept:?}");
    assert!(kept.contains(&SERVED_FILE.to_owned()), "{kept:?}");
}

#[test]
fn the_record_has_who_set_and_took_back_a_schedule_with_a_line_for_each_folder() {
    let service = Service::new();
    service.system.has_drives_from_now_on();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let music = a_folder(&dir, "music");
    let mut admin = service.administrator();
    admin
        .schedule(Days::Sunday, at("03:00"), folders(&[&games, &music]))
        .unwrap();
    admin
        .schedule(Days::Daily, at("04:30"), ToScan::Everything)
        .unwrap();
    admin.unschedule(1).unwrap();

    let place = |path: &Path| {
        warden_service::exclusions::in_the_record(&warden_service::places::System::written(
            &*service.system,
            &service.system.place_at(path),
        ))
    };
    let record = admin.changes(0).unwrap();
    let said: Vec<(String, Value, Value)> = record
        .changes
        .iter()
        .map(|change| {
            assert_eq!(change.by, By::User);
            assert_eq!(change.who, ADMINISTRATOR);
            assert_eq!(change.reason, None);
            (change.what.clone(), change.from.clone(), change.to.clone())
        })
        .collect();
    let of_one = json!({"id": 1, "days": "sunday", "at": "03:00", "folders": 2});
    let folder = |path: &Path| json!({"id": 1, "as": text(path), "place": place(path)});
    assert_eq!(
        said,
        [
            ("schedules.added".to_owned(), Value::Null, of_one.clone()),
            (
                "schedules.added.folder".to_owned(),
                Value::Null,
                folder(&games)
            ),
            (
                "schedules.added.folder".to_owned(),
                Value::Null,
                folder(&music)
            ),
            (
                "schedules.added".to_owned(),
                Value::Null,
                json!({"id": 2, "days": "daily", "at": "04:30", "everything": true})
            ),
            ("schedules.removed".to_owned(), of_one, Value::Null),
            (
                "schedules.removed.folder".to_owned(),
                folder(&games),
                Value::Null
            ),
            (
                "schedules.removed.folder".to_owned(),
                folder(&music),
                Value::Null
            ),
        ]
    );
    // A user is not shown the record, as before.
    let (code, _) = refusal(service.user().changes(0));
    assert_eq!(code, ErrorCode::NeedsAdministrator);
}

/// A file of the state as a program would have written it, with this
/// in it.
fn write(state: &Path, file: &str, mut what: Value) {
    what["layout"] = json!(1);
    fs::write(state.join(file), serde_json::to_vec(&what).unwrap()).unwrap();
}

/// What `served.json` remembers about one schedule that has run into
/// trouble: it rests, and two scans in a row had no end.
fn troubled(id: u64) -> Value {
    json!({
        "id": id,
        "moment": "2026-12-20 03:00",
        "scans": 2,
        "last": {"started": "2026-12-20T03:00:00Z", "ended": null, "cut_off": null},
        "without_end": 2,
        "rests_until": "2026-12-27T03:10:00Z",
        "all_scanned": null
    })
}

#[test]
fn a_file_of_schedules_that_cannot_be_used_is_said_to_every_caller_until_one_is_set() {
    let (keep, state) = folder();
    fs::write(state.join(SCHEDULES_FILE), b"{\"layout\": 1, \"next\": ").unwrap();
    // What was remembered about the schedules of that file is about no
    // schedule now.
    write(
        &state,
        SERVED_FILE,
        json!({"by": "0.0.9", "of": [troubled(1)], "no_end": []}),
    );
    let service = Service::keeping(keep, state, Config::installed());
    let aside = format!("{SCHEDULES_FILE}.broken-1");
    assert!(names(&service.state).contains(&aside));

    // Every caller is told, by the status and with the schedules, for
    // as long as it is so: no schedule is no scan.
    let mut user = service.user();
    let mut admin = service.administrator();
    for client in [&mut user, &mut admin] {
        let notes = client.status().unwrap().notes.join(" | ");
        assert!(
            notes.contains("a file of the schedules that could not be used was put aside as")
                && notes.contains(&aside),
            "{notes}"
        );
        assert_eq!(client.status().unwrap().schedules, Some(0));
        let told = client.schedules().unwrap();
        assert!(told.schedules.is_empty());
        assert!(told.notes.join(" | ").contains(&aside), "{:?}", told.notes);
    }
    // The record says since when no scan runs on a schedule, and the
    // log has it.
    let record = admin.changes(0).unwrap();
    let by_the_service = &record.changes[0];
    assert_eq!(
        (
            by_the_service.by,
            by_the_service.what.as_str(),
            &by_the_service.to
        ),
        (By::Service, "schedules", &json!(0))
    );
    assert!(
        by_the_service.reason.as_deref().unwrap().contains(&aside),
        "{by_the_service:?}"
    );
    assert!(
        lines(&service.log)
            .iter()
            .any(|line| line.starts_with("the schedules that were found could not be used")),
        "{:?}",
        lines(&service.log)
    );
    // What was remembered under the number 1 was dropped at the start,
    // because no schedule has that number.
    assert_eq!(on_disk(&service.state, SERVED_FILE)["of"], json!([]));
    assert!(
        lines(&service.log).contains(
            &"schedules: what the service remembered under number 1 was dropped: no schedule has \
          that number"
                .to_owned()
        )
    );

    // An administrator sets a schedule. That sees to the file: the
    // note is gone, and the record says who made it go.
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let set = admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(set.added, Some(1));
    assert_eq!(set.notes, NOTHING);
    assert_eq!(user.status().unwrap().notes, NOTHING);
    let record = admin.changes(0).unwrap();
    let seen = record
        .changes
        .iter()
        .find(|change| change.what == "schedules.seen_to")
        .unwrap();
    assert_eq!((seen.by, seen.who.as_str()), (By::User, ADMINISTRATOR));
    assert_eq!(seen.from, json!([aside]));
    // And the new first schedule has nothing of what the old number 1
    // left. The clock shows noon, so today's 03:00 was reached.
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"],
        json!([{
            "id": 1,
            "moment": "2026-12-24 03:00",
            "scans": 0,
            "last": null,
            "without_end": 0,
            "rests_until": null,
            "all_scanned": null
        }])
    );
}

#[test]
fn notes_that_cannot_be_used_are_said_to_administrators_until_a_schedule_is_set_or_taken_back() {
    let (keep, state) = folder();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    // A schedule that is as it should be, and notes that are not.
    let mut service = Service::keeping(keep, state, Config::installed());
    service
        .administrator()
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    fs::write(
        service.state.join(SERVED_FILE),
        b"not what the service wrote",
    )
    .unwrap();
    service.started_again();
    let aside = format!("{SERVED_FILE}.broken-1");
    assert!(names(&service.state).contains(&aside));
    assert!(
        lines(&service.log).iter().any(|line| line
            .starts_with("the service's notes on its schedules could not be used")
            && line.ends_with(&format!(
                "put aside as {aside}: every schedule counts as served up to now"
            ))),
        "{:?}",
        lines(&service.log)
    );

    // An administrator is told, a user is not: it is nobody's setting,
    // and the schedule is there for both.
    let mut user = service.user();
    let mut admin = service.administrator();
    let note = "a file of the service's notes on its schedules that could not be used was put \
                aside as";
    let until = "this is said until an administrator has set a schedule or taken one back";
    let told = admin.status().unwrap().notes.join(" | ");
    assert!(
        told.contains(note) && told.contains(&aside) && told.contains(until),
        "{told}"
    );
    assert!(admin.schedules().unwrap().notes.join(" | ").contains(note));
    assert_eq!(user.status().unwrap().notes, NOTHING);
    assert_eq!(user.schedules().unwrap().notes, NOTHING);
    assert_eq!(user.schedules().unwrap().schedules.len(), 1);
    // The record has no line of the service's about it.
    assert!(
        admin
            .changes(0)
            .unwrap()
            .changes
            .iter()
            .all(|change| change.by == By::User)
    );

    // Taking a schedule back writes the notes anew, which sees to the
    // file.
    admin.unschedule(1).unwrap();
    assert!(admin.status().unwrap().notes.is_empty());
    let record = admin.changes(0).unwrap();
    let seen = record.changes.last().unwrap();
    assert_eq!(
        (seen.what.as_str(), seen.by, seen.who.as_str(), &seen.from),
        ("served.seen_to", By::User, ADMINISTRATOR, &json!([aside]))
    );
    assert!(service.state.join(SERVED_FILE).is_file());

    // And so does setting one: the notes are damaged once more, and a
    // schedule that is set sees to that file.
    fs::write(service.state.join(SERVED_FILE), b"damaged again").unwrap();
    service.started_again();
    let aside = format!("{SERVED_FILE}.broken-2");
    let mut admin = service.administrator();
    assert!(admin.status().unwrap().notes.join(" | ").contains(&aside));
    let set = admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(set.notes, NOTHING);
    assert_eq!(admin.status().unwrap().notes, NOTHING);
    let record = admin.changes(0).unwrap();
    let seen: Vec<&Value> = record
        .changes
        .iter()
        .filter(|change| change.what == "served.seen_to")
        .map(|change| &change.from)
        .collect();
    assert_eq!(seen.len(), 2, "{:?}", record.changes);
    assert_eq!(seen[1], &json!([aside]));
}

#[test]
fn what_is_remembered_about_a_number_that_no_schedule_has_is_dropped_when_the_service_starts() {
    let (keep, state) = folder();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let mut service = Service::keeping(keep, state, Config::installed());
    {
        let mut admin = service.administrator();
        admin
            .schedule(Days::Daily, at("03:00"), folders(&[&games]))
            .unwrap();
        admin
            .schedule(Days::Daily, at("04:00"), folders(&[&games]))
            .unwrap();
    }
    // What a schedule is remembered by, and beside it what two
    // schedules left that are not there: one that was taken back while
    // the notes could not be written, one whose setting was not
    // written.
    let mut notes = on_disk(&service.state, SERVED_FILE);
    let of_the_second = notes["of"][1].clone();
    notes["of"] = json!([troubled(1), of_the_second, troubled(5), troubled(9)]);
    notes["no_end"] = json!(["2026-12-20T03:10:00Z"]);
    fs::write(
        service.state.join(SERVED_FILE),
        serde_json::to_vec(&notes).unwrap(),
    )
    .unwrap();

    service.started_again();
    // The first schedule is there, so what is remembered about it
    // stays, trouble and all.
    let after = on_disk(&service.state, SERVED_FILE);
    assert_eq!(after["of"], json!([troubled(1), notes["of"][1]]));
    assert_eq!(after["no_end"], notes["no_end"]);
    assert!(
        lines(&service.log).contains(
            &"schedules: what the service remembered under numbers 5 and 9 was dropped: no \
              schedule has those numbers"
                .to_owned()
        ),
        "{:?}",
        lines(&service.log)
    );
    // A start at which the two agree writes nothing.
    let written = fs::metadata(service.state.join(SERVED_FILE))
        .unwrap()
        .modified()
        .unwrap();
    service.started_again();
    assert_eq!(on_disk(&service.state, SERVED_FILE), after);
    assert_eq!(
        fs::metadata(service.state.join(SERVED_FILE))
            .unwrap()
            .modified()
            .unwrap(),
        written
    );
    assert!(
        !lines(&service.log)
            .iter()
            .any(|line| line.contains("was dropped"))
    );
}

#[test]
fn schedules_of_a_newer_program_are_not_changed_and_what_is_remembered_about_them_is_kept() {
    let (keep, state) = folder();
    // A file of a layout that this program does not read, and notes of
    // its schedules.
    fs::write(
        state.join(SCHEDULES_FILE),
        br#"{"layout": 99, "next": 2, "schedules": [], "more": true}"#,
    )
    .unwrap();
    write(
        &state,
        SERVED_FILE,
        json!({"by": "9.9.9", "of": [troubled(1)], "no_end": []}),
    );
    let notes = fs::read(state.join(SERVED_FILE)).unwrap();
    let service = Service::keeping(keep, state, Config::installed());
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");

    // Which numbers that file has is not known, so nothing that is
    // remembered is dropped for it.
    assert_eq!(fs::read(service.state.join(SERVED_FILE)).unwrap(), notes);
    let mut admin = service.administrator();
    let (code, said) = refusal(admin.schedule(Days::Daily, at("03:00"), folders(&[&games])));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(
        said.contains("the schedules were written by a newer Warden (layout 99"),
        "{said}"
    );
    // That is said before the service goes and opens anything: a
    // folder that is not there is not what this request fails on.
    let (code, said) =
        refusal(admin.schedule(Days::Daily, at("03:00"), folders(&[&dir.join("not-there")])));
    assert_eq!(code, ErrorCode::Unavailable, "{said}");
    // A schedule to take back is not said to be missing: what is said
    // is why nothing can be changed.
    let (code, said) = refusal(admin.unschedule(1));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(
        said.contains("the schedules were written by a newer Warden (layout 99")
            && !said.contains("no schedule has the number"),
        "{said}"
    );
    // Neither file was touched, and every caller is told why no scan
    // runs on a schedule.
    assert_eq!(fs::read(service.state.join(SERVED_FILE)).unwrap(), notes);
    assert!(
        fs::read_to_string(service.state.join(SCHEDULES_FILE))
            .unwrap()
            .contains("\"layout\": 99")
    );
    let told = service.user().status().unwrap().notes.join(" | ");
    assert!(
        told.contains("the schedules were written by a newer Warden")
            && told.contains("no scan runs on a schedule"),
        "{told}"
    );
}

#[test]
fn the_notes_are_written_first_and_a_schedule_is_not_set_where_either_file_cannot_be_written() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let mut admin = service.administrator();
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games]))
        .unwrap();
    let before = (
        fs::read(service.state.join(SCHEDULES_FILE)).unwrap(),
        fs::read(service.state.join(SERVED_FILE)).unwrap(),
    );
    let now = |service: &Service| {
        (
            fs::read(service.state.join(SCHEDULES_FILE)).unwrap(),
            fs::read(service.state.join(SERVED_FILE)).unwrap(),
        )
    };

    // The notes cannot be written: a folder is where their new file is
    // to be. No schedule is set, and the schedules are not written.
    let in_the_way = service.state.join(format!("{SERVED_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();
    let (code, said) = refusal(admin.schedule(Days::Daily, at("04:00"), folders(&[&games])));
    assert_eq!(code, ErrorCode::Internal);
    assert!(
        said.contains("the service's notes on its schedules could not be written")
            && said.contains(
                "A scan on a schedule starts only once its start is written there, so no \
                 schedule was set"
            ),
        "{said}"
    );
    assert_eq!(now(&service), before);
    assert_eq!(admin.schedules().unwrap().schedules.len(), 1);
    fs::remove_dir(&in_the_way).unwrap();

    // The schedules cannot be written: the notes were, a moment
    // before, about the number that the schedule would have got. What
    // they say about it is dropped again, and no schedule is set.
    let in_the_way = service.state.join(format!("{SCHEDULES_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();
    let (code, said) = refusal(admin.schedule(Days::Daily, at("04:00"), folders(&[&games])));
    assert_eq!(code, ErrorCode::Internal);
    assert!(
        said.contains("the schedules could not be written"),
        "{said}"
    );
    assert_eq!(now(&service).0, before.0);
    assert_eq!(
        on_disk(&service.state, SERVED_FILE),
        serde_json::from_slice::<Value>(&before.1).unwrap()
    );
    assert!(
        lines(&service.log).contains(
            &"schedules: what the service remembered under number 2 was dropped: no schedule has \
          that number"
                .to_owned()
        )
    );
    assert_eq!(admin.schedules().unwrap().schedules.len(), 1);
    // Taking one back is refused in the same way, and the schedule
    // stays, with what is remembered about it.
    let (code, _) = refusal(admin.unschedule(1));
    assert_eq!(code, ErrorCode::Internal);
    assert_eq!(now(&service).0, before.0);
    assert_eq!(
        on_disk(&service.state, SERVED_FILE)["of"][0]["id"],
        json!(1)
    );
    fs::remove_dir(&in_the_way).unwrap();

    // With the way clear, the next schedule is number 2: the number
    // was not given out by the setting that was not written.
    let set = admin
        .schedule(Days::Daily, at("04:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(set.added, Some(2));

    // A schedule is taken back while the notes cannot be written. It is
    // gone all the same, and what the notes say about it is about no
    // schedule: the log says so.
    let in_the_way = service.state.join(format!("{SERVED_FILE}.new"));
    fs::create_dir(&in_the_way).unwrap();
    let taken = admin.unschedule(1).unwrap();
    assert_eq!(taken.schedules.len(), 1);
    let ids = |service: &Service| -> Vec<u64> {
        on_disk(&service.state, SERVED_FILE)["of"]
            .as_array()
            .unwrap()
            .iter()
            .map(|one| one["id"].as_u64().unwrap())
            .collect()
    };
    assert_eq!(ids(&service), [1, 2]);
    assert!(
        lines(&service.log).iter().any(|line| line.starts_with(
            "schedules: what the service remembers under number 1 is about no schedule, and \
             could not be dropped ("
        )),
        "{:?}",
        lines(&service.log)
    );
    fs::remove_dir(&in_the_way).unwrap();
    // The next schedule that is set writes the notes, and they are
    // written without it.
    admin
        .schedule(Days::Daily, at("05:00"), folders(&[&games]))
        .unwrap();
    assert_eq!(ids(&service), [2, 3]);
}

#[test]
fn a_service_that_keeps_nothing_has_no_schedules_and_says_why_none_can_be_set() {
    let (server, _log) = common::server_with_log(scanner(), Config::installed());
    let mut admin = caller_from(&server, administrator(ADMINISTRATOR)).0;
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");
    let told = admin.schedules().unwrap();
    assert!(told.schedules.is_empty() && told.notes.is_empty());
    assert_eq!(admin.status().unwrap().schedules, Some(0));
    for refused in [
        refusal(admin.schedule(Days::Daily, at("03:00"), folders(&[&games]))),
        refusal(admin.unschedule(1)),
    ] {
        assert_eq!(refused.0, ErrorCode::Unavailable);
        assert!(
            refused.1.contains(
                "this service was started without a folder for its state, so the schedules \
                 cannot be changed"
            ),
            "{}",
            refused.1
        );
    }
}

#[test]
fn a_folder_that_a_schedule_names_is_opened_with_the_callers_rights_or_not_at_all() {
    let service = Service::new();
    let (_keep, dir) = folder();
    let games = a_folder(&dir, "games");

    // With rights that the caller's connection lends: they are on for
    // the opening, once for each path, and off again.
    let lent = Counted::new();
    let mut admin = caller_lending(
        &service.server,
        administrator(ADMINISTRATOR),
        Lends::These(lent.clone()),
    )
    .0;
    admin
        .schedule(Days::Daily, at("03:00"), folders(&[&games, &dir]))
        .unwrap();
    assert_eq!(lent.taken(), 2);

    // A caller whose rights are not to be had: nothing is opened with
    // the service's own in their place, and no schedule is set.
    for (lends, code) in [
        (Lends::Nothing, ErrorCode::NotAllowed),
        (Lends::Fails, ErrorCode::Internal),
    ] {
        let mut admin = caller_lending(&service.server, administrator(ADMINISTRATOR), lends).0;
        let (was, said) = refusal(admin.schedule(Days::Daily, at("03:00"), folders(&[&games])));
        assert_eq!(was, code, "{said}");
        assert!(
            said.contains(
                "the service opens a folder that a schedule is to name with the caller's own \
                 rights, and this caller's are not to be had"
            ) && said.contains("nothing was opened with the service's rights instead"),
            "{said}"
        );
        assert_eq!(admin.schedules().unwrap().schedules.len(), 1);
    }
    // Rights that cannot be taken on at the moment of the opening.
    let fail = Counted::that_last(0);
    let mut admin = caller_lending(
        &service.server,
        administrator(ADMINISTRATOR),
        Lends::These(fail),
    )
    .0;
    let (code, said) = refusal(admin.schedule(Days::Daily, at("03:00"), folders(&[&games])));
    assert_eq!(code, ErrorCode::Internal, "{said}");
    assert!(
        said.contains("the caller's rights could not be taken on")
            && said.contains("nothing is opened with the service's own instead"),
        "{said}"
    );
    assert_eq!(
        service.administrator().schedules().unwrap().schedules.len(),
        1
    );
}
