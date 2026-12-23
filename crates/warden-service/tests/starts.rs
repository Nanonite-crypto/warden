//! Where a scan through the service starts.
//!
//! A caller names paths. The service opens each of them once, by the
//! path and with the rights of the scan on, and the scan walks from what
//! is open. These tests are about that one opening, through the service:
//! what a scan can start at, what a caller is told when a path cannot be
//! opened, and in which form and with whose rights the service asks the
//! system.
//!
//! What the system itself does at a path, with a real program that
//! holds what is there, is tested where the system is asked: in the unit
//! tests of `places`, on Linux with a lease and on Windows with the
//! holds that Windows has.
//!
//! Nothing here is malware: see `common`.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use common::{
    Asked, Counted, GivesWay, Lends, NotesWhatItIsHanded, PUBLISHED, caller, caller_lending,
    folder, scanner, scanner_that_checks_its_rights, server, server_asking, text, threat, tree,
    user,
};
use warden_engine::{Rights, ScanReport, Scanner, SkipReason};
use warden_ipc::{Client, ClientError, ErrorCode, ScanEvent, memory};
use warden_service::places::{DEEPEST, System};
use warden_service::{Config, ScansAs};

/// A link at `at` that leads to the folder `to`, of the kind that takes
/// no right to make.
fn link_to_a_folder(to: &Path, at: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(to, at).unwrap();
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(at)
            .arg(to)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }
}

/// A link at `at` that leads to the file `to`. On Windows that takes a
/// right which not every account has: `false` if it could not be made.
fn link_to_a_file(to: &Path, at: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(to, at).unwrap();
        true
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(to, at).is_ok()
    }
}

/// Takes away the right to list a folder. `false` if whoever runs the
/// test lists it all the same.
fn close(folder: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(folder, fs::Permissions::from_mode(0o000)).unwrap();
    }
    #[cfg(windows)]
    icacls(folder, &["/deny", "*S-1-1-0:(RD)"]);
    fs::read_dir(folder).is_err()
}

/// Gives it back, so that the folder of the test can be removed.
fn open_again(folder: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(windows)]
    icacls(folder, &["/remove:d", "*S-1-1-0"]);
}

#[cfg(windows)]
fn icacls(folder: &Path, arguments: &[&str]) {
    let status = std::process::Command::new("icacls")
        .arg(folder)
        .args(arguments)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "icacls {arguments:?}");
}

/// The report of a scan of `paths` that `caller` asks for.
fn report_of(caller: &mut Client<memory::Stream>, paths: &[&Path]) -> ScanReport {
    let paths = paths.iter().map(|path| text(path)).collect();
    let result = caller.scan(paths, &mut |_| {}).unwrap();
    serde_json::from_value(result.report).unwrap()
}

/// What a caller is told of a scan of `paths` that does not begin, and
/// whether it was told of anything that the scan found before that.
fn not_begun(caller: &mut Client<memory::Stream>, paths: &[&Path]) -> (ClientError, bool) {
    let paths = paths.iter().map(|path| text(path)).collect();
    let mut found_something = false;
    let error = caller
        .scan(paths, &mut |event| {
            if matches!(event, ScanEvent::Detection(_)) {
                found_something = true;
            }
        })
        .unwrap_err();
    (error, found_something)
}

/// A service that scans with the rights of its callers, as the
/// installed one does.
fn for_its_callers() -> Config {
    Config {
        scans_as: ScansAs::Caller,
        ..Config::default()
    }
}

/// A scan starts at a folder or at a file, and a link is gone through
/// where a caller names one: it is the caller's path. What is found is
/// named by the path that was asked for.
#[test]
fn a_scan_through_the_service_starts_at_a_folder_at_a_file_and_at_a_link_to_either() {
    let (_keep, dir) = folder();
    let games = dir.join("games");
    tree(&games, 5, 2);
    let one = games.join("found").join("00001.bin");
    let server = server(scanner(), Config::default());
    let (mut ann, service) = caller(&server);
    let counts = |report: &ScanReport| (report.stats.files_scanned, report.stats.detections);

    // A folder.
    let report = report_of(&mut ann, &[&games]);
    assert_eq!(counts(&report), (7, 2));
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);

    // A file: the only file of its scan.
    let report = report_of(&mut ann, &[&one]);
    assert_eq!(counts(&report), (1, 1));
    assert_eq!(report.roots, std::slice::from_ref(&one));
    assert_eq!(report.detections[0].path, one);

    // A file and a folder in one request, in the order in which they
    // were named.
    let clean = games.join("clean");
    let report = report_of(&mut ann, &[&one, &clean]);
    assert_eq!(counts(&report), (6, 1));
    assert_eq!(report.roots, [one.clone(), clean]);

    // A link to a folder: what is in the folder is scanned, under the
    // names that it has by the link.
    let to_the_folder = dir.join("to the folder");
    link_to_a_folder(&games, &to_the_folder);
    let report = report_of(&mut ann, &[&to_the_folder]);
    assert_eq!(counts(&report), (7, 2));
    assert!(
        report
            .detections
            .iter()
            .all(|detection| detection.path.starts_with(&to_the_folder)),
        "{:?}",
        report.detections
    );
    // And a path that goes through the link on its way.
    let through = to_the_folder.join("found").join("00000.bin");
    let report = report_of(&mut ann, &[&through]);
    assert_eq!(counts(&report), (1, 1));
    assert_eq!(report.detections[0].path, through);

    // A link to a file, where the account that runs this may make one.
    let to_the_file = dir.join("to the file");
    if link_to_a_file(&one, &to_the_file) {
        let report = report_of(&mut ann, &[&to_the_file]);
        assert_eq!(counts(&report), (1, 1));
        assert_eq!(report.detections[0].path, to_the_file);
    } else {
        println!("a link to a file could not be made by this account: that part is not run");
    }

    drop(ann);
    service.join().unwrap();
}

/// A scan through the service goes as deep below its start as the
/// service's bound says, which is a number of this system, and names
/// the folder below that as one that it did not go into.
#[test]
fn a_scan_through_the_service_goes_as_deep_as_the_services_bound_and_says_what_lies_below() {
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("found.bin"), threat(0)).unwrap();
    // One folder in the other, down to one more than the scan goes,
    // with short names: the path of the last is some thousand
    // characters all the same.
    let mut at = root.clone();
    for _ in 0..DEEPEST {
        at.push("d");
        fs::create_dir(&at).unwrap();
    }
    fs::write(at.join("found.bin"), threat(1)).unwrap();
    at.push("below");
    fs::create_dir(&at).unwrap();
    fs::write(at.join("found.bin"), threat(2)).unwrap();
    let server = server(scanner(), Config::default());
    let (mut ann, service) = caller(&server);

    let report = report_of(&mut ann, &[&root]);
    // The file where the scan starts and the one in the deepest folder
    // that it goes into.
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (2, 2),
        "{:?}",
        report.skipped
    );
    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    let below = &report.skipped[0];
    assert!(below.folder);
    assert_eq!(below.reason, SkipReason::TooDeep);
    assert_eq!(below.path, at);

    drop(ann);
    service.join().unwrap();
}

/// A path that cannot be opened is an error of the request. Nothing is
/// scanned then, of that path or of the others that were named with it:
/// a scan that left one of its paths out would be another scan than the
/// one that was asked for.
#[test]
fn a_path_that_cannot_be_opened_is_an_error_of_the_request_and_nothing_is_scanned() {
    let (_keep, dir) = folder();
    let games = dir.join("games");
    tree(&games, 5, 2);
    let closed = dir.join("closed");
    fs::create_dir(&closed).unwrap();
    fs::write(closed.join("in it.bin"), threat(3)).unwrap();
    let server = server(scanner(), Config::default());
    let (mut ann, service) = caller(&server);
    let cannot_scan = |path: &Path| format!("cannot scan {}: ", path.display());

    // Nothing is there.
    let missing = dir.join("not-there");
    let (error, _) = not_begun(&mut ann, &[&missing]);
    assert_eq!(error.code(), Some(ErrorCode::NotFound));
    assert!(
        error.to_string().starts_with(&cannot_scan(&missing)),
        "{error}"
    );
    // With a path that can be opened, and named after it: nothing of
    // that one is read either.
    let (error, found_something) = not_begun(&mut ann, &[&games, &missing]);
    assert_eq!(error.code(), Some(ErrorCode::NotFound));
    assert!(
        error.to_string().starts_with(&cannot_scan(&missing)),
        "{error}"
    );
    assert!(!found_something);

    // A folder that is closed to whoever the scan reads as.
    if close(&closed) {
        let alone = not_begun(&mut ann, &[&closed]);
        let with_another = not_begun(&mut ann, &[&games, &closed]);
        open_again(&closed);
        for (error, found_something) in [alone, with_another] {
            assert_eq!(error.code(), Some(ErrorCode::NotFound));
            assert!(
                error.to_string().starts_with(&cannot_scan(&closed)),
                "{error}"
            );
            assert!(!found_something);
        }
    } else {
        open_again(&closed);
        println!("whoever runs this is refused nothing by access rights: that part is not run");
    }

    // None of them left a scan behind that runs, and the next request
    // is answered.
    let report = report_of(&mut ann, &[&games]);
    assert_eq!(report.stats.detections, 2);
    assert!(ann.status().unwrap().jobs.is_empty());

    drop(ann);
    service.join().unwrap();
}

/// What is neither a folder nor a file is not what a scan starts at, and
/// the caller is told what is there.
#[cfg(unix)]
#[test]
fn a_scan_does_not_start_at_what_is_neither_a_folder_nor_a_file() {
    let (_keep, dir) = folder();
    let pipe = dir.join("a pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap();
    assert!(made.success());
    let server = server(scanner(), Config::default());
    let (mut ann, service) = caller(&server);

    let (error, _) = not_begun(&mut ann, &[&pipe]);
    assert_eq!(error.code(), Some(ErrorCode::NotFound));
    assert_eq!(
        error.to_string(),
        format!(
            "cannot scan {}: there is a pipe, and a scan starts at a folder or a file",
            pipe.display()
        )
    );

    drop(ann);
    service.join().unwrap();
}

/// A start that another program holds is not waited for and not tried
/// again: the caller named it, and is told at once. The hold is made up
/// here: what makes each system say that a start is held is tested where
/// the system is asked.
#[test]
fn a_start_that_another_program_holds_is_an_error_at_once() {
    let (_keep, dir) = folder();
    let (_keep_state, state) = folder();
    let games = dir.join("games");
    tree(&games, 3, 1);
    let asked = Asked::new();
    asked.is_held_where_a_scan_starts("games");
    let (server, _log) = server_asking(
        scanner(),
        Config::default(),
        &state,
        Arc::clone(&asked) as Arc<dyn System>,
    );
    let (mut ann, service) = caller(&server);

    let (error, found_something) = not_begun(&mut ann, &[&games]);
    assert_eq!(error.code(), Some(ErrorCode::NotFound));
    assert_eq!(
        error.to_string(),
        format!(
            "cannot scan {}: another program holds it back, and the service does not wait for \
             that",
            games.display()
        )
    );
    assert!(!found_something);
    // Asked once, and not again after a while.
    assert_eq!(asked.starts().len(), 1);

    // What is in it can be started at: only the name that was asked
    // for is held.
    let report = report_of(&mut ann, &[&games.join("found")]);
    assert_eq!(report.stats.detections, 1);

    drop(ann);
    service.join().unwrap();
}

/// The service asks the system for each start once, by the path in the
/// form in which every name is taken as it is written, and with the
/// rights of the scan on: a caller's where the service scans as its
/// callers, and its own where it scans as itself.
#[test]
fn the_service_opens_each_start_once_in_the_exact_form_and_with_the_rights_of_the_scan() {
    let (_keep, dir) = folder();
    let (_keep_state, state) = folder();
    let games = dir.join("games");
    tree(&games, 3, 1);
    let one = dir.join("one.bin");
    fs::write(&one, threat(2)).unwrap();
    let exact = |path: &Path| warden_path::exact(path).unwrap();

    // As its callers.
    let asked = Asked::new();
    let (server, _log) = server_asking(
        scanner_that_checks_its_rights(),
        for_its_callers(),
        &state,
        Arc::clone(&asked) as Arc<dyn System>,
    );
    let rights = Counted::new();
    let lends = Lends::These(Arc::clone(&rights) as Arc<dyn Rights>);
    let (mut ann, service) = caller_lending(&server, user("ann"), lends);
    let report = report_of(&mut ann, &[&games, &one]);
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (5, 2)
    );
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(asked.starts(), [(exact(&games), true), (exact(&one), true)]);
    // Taken on for each of the two starts, once for the walk, and for
    // the opening of each of the four files in the folder. The file
    // that the scan started at was open already.
    assert_eq!(rights.taken(), 2 + 1 + 4);
    drop(ann);
    service.join().unwrap();

    // As itself, whatever the connection would lend.
    let (_keep_other, other_state) = folder();
    let asked = Asked::new();
    let (server, _log) = server_asking(
        scanner(),
        Config::default(),
        &other_state,
        Arc::clone(&asked) as Arc<dyn System>,
    );
    let rights = Counted::new();
    let lends = Lends::These(Arc::clone(&rights) as Arc<dyn Rights>);
    let (mut ann, service) = caller_lending(&server, user("ann"), lends);
    let report = report_of(&mut ann, &[&games, &one]);
    assert_eq!(report.stats.detections, 2);
    assert_eq!(
        asked.starts(),
        [(exact(&games), false), (exact(&one), false)]
    );
    assert_eq!(rights.taken(), 0);
    drop(ann);
    service.join().unwrap();
}

/// What checks who signed a file is told whose scan it is, and may go
/// by the file's path in every scan that a caller asks for. A service
/// that scans with its callers' rights hands the check those rights
/// with the path. A service that scans with its own is its user's own
/// program, and its rights are its caller's: its check is handed the
/// path too, to go by with the program's own. A scan with the
/// program's own rights that goes by no name is another one, which
/// nobody asks for through this door.
#[test]
fn what_checks_who_signed_a_file_may_go_by_the_path_in_a_scan_that_a_caller_asked_for() {
    let (_keep, dir) = folder();
    let found = dir.join("found.bin");
    fs::write(&found, PUBLISHED).unwrap();
    fs::write(dir.join("clean.bin"), "nothing that a detector finds").unwrap();
    let scanner_with = |check: &NotesWhatItIsHanded| {
        Scanner::builder()
            .detector(GivesWay)
            .trust(check.clone())
            .build()
    };

    // As its callers.
    let (_keep_state, state) = folder();
    let check = NotesWhatItIsHanded::default();
    let (server, _log) = server_asking(
        scanner_with(&check),
        for_its_callers(),
        &state,
        Asked::new() as Arc<dyn System>,
    );
    let rights = Counted::new();
    let lends = Lends::These(Arc::clone(&rights) as Arc<dyn Rights>);
    let (mut ann, service) = caller_lending(&server, user("ann"), lends);
    let report = report_of(&mut ann, &[&dir]);
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (2, 1)
    );
    assert_eq!(check.by_name(), [format!("As({found:?})")]);
    drop(ann);
    service.join().unwrap();

    // As itself.
    let (_keep_other, other_state) = folder();
    let check = NotesWhatItIsHanded::default();
    let (server, _log) = server_asking(
        scanner_with(&check),
        Config::default(),
        &other_state,
        Asked::new() as Arc<dyn System>,
    );
    let (mut ann, service) = caller(&server);
    let report = report_of(&mut ann, &[&dir]);
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (2, 1)
    );
    assert_eq!(check.by_name(), [format!("AsItself({found:?})")]);
    drop(ann);
    service.join().unwrap();
}

/// A request can name many paths, and the opening of one can take long
/// where another computer decides how long. A scan that is told to
/// stop while its first start is being opened opens no further one: it
/// ends as a scan that was cut short, and has read nothing.
#[test]
fn a_scan_that_is_told_to_stop_opens_no_further_start() {
    const SOON: Duration = Duration::from_secs(10);
    let (_keep, dir) = folder();
    let (_keep_state, state) = folder();
    let names = ["one", "two", "three"];
    for name in names {
        tree(&dir.join(name), 2, 1);
    }
    // The first start takes until the test has told the scan to stop.
    let asked = Asked::new();
    let (at_the_first, is_at_the_first) = mpsc::channel();
    let (go_on, may_go_on) = mpsc::channel::<()>();
    let may_go_on = Mutex::new(may_go_on);
    asked.at_each_start(move |nth| {
        if nth == 1 {
            at_the_first.send(()).unwrap();
            let _ = may_go_on.lock().unwrap().recv_timeout(SOON);
        }
    });
    let (server, _log) = server_asking(
        scanner(),
        Config::default(),
        &state,
        Arc::clone(&asked) as Arc<dyn System>,
    );
    let (mut scanning, first) = caller(&server);
    let (mut other, second) = caller(&server);

    let (job_known, job) = mpsc::channel();
    let paths = names.map(|name| text(&dir.join(name))).to_vec();
    let scan = thread::spawn(move || {
        scanning.scan(paths, &mut |event| {
            if let ScanEvent::Accepted { job } = event {
                job_known.send(job).unwrap();
            }
        })
    });
    let job = job.recv_timeout(SOON).unwrap();
    is_at_the_first.recv_timeout(SOON).unwrap();
    assert!(other.cancel(job).unwrap());
    go_on.send(()).unwrap();

    let result = scan.join().unwrap().unwrap();
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(report.cancelled);
    assert_eq!(report.stats.files_scanned, 0);
    // The first was asked for, and neither of the other two.
    assert_eq!(asked.starts().len(), 1);
    // The report names all three all the same: they are what the scan
    // was asked for.
    assert_eq!(report.roots, names.map(|name| dir.join(name)));

    // Without a word to stop, all three are opened and scanned.
    asked.at_each_start(|_| {});
    let report = report_of(
        &mut other,
        &names
            .map(|name| dir.join(name))
            .each_ref()
            .map(|path| path.as_path()),
    );
    assert!(!report.cancelled);
    assert_eq!(report.stats.detections, 3);
    assert_eq!(asked.starts().len(), 1 + 3);

    drop(other);
    for service in [first, second] {
        service.join().unwrap();
    }
}
