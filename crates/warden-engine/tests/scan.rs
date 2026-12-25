//! End-to-end tests of the scan pipeline against real directory trees.
//!
//! Nothing here is malware. "Threats" are harmless files whose hashes the
//! test itself registers in a throwaway signature database, plus the EICAR
//! antivirus test file.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{ByNames, DEEP_ENOUGH};
use warden_engine::{
    CancelToken, Confidence, Detection, Detector, DetectorError, FileView, Finding, HashDetector,
    LeftOut, NoObserver, PartialReason, Progress, ScanError, ScanObserver, ScanOptions, ScanReport,
    Scanner, Session, SkipReason, ThreatCategory, Verdict, eicar,
};
use warden_sigdb::{Category, SigDb, SigDbBuilder};

/// Deterministic, harmless file content.
fn fixture(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| seed.wrapping_add((index % 251) as u8))
        .collect()
}

fn write(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn database(threats: &[(&[u8], &str, Category)]) -> Arc<SigDb> {
    let mut builder = SigDbBuilder::new();
    for (bytes, name, category) in threats {
        builder
            .add(warden_engine::sha256(bytes), name, *category)
            .unwrap();
    }
    Arc::new(SigDb::from_bytes(builder.build().unwrap().0).unwrap())
}

fn hash_scanner(threats: &[(&[u8], &str, Category)], options: ScanOptions) -> Scanner {
    Scanner::builder()
        .detector(HashDetector::with_database(database(threats)))
        .options(options)
        .build()
}

fn scan(scanner: &Scanner, root: &Path) -> ScanReport {
    scanner
        .scan(&[root.to_path_buf()], &mut NoObserver, &CancelToken::new())
        .unwrap()
}

fn relative_paths(report: &ScanReport, root: &Path) -> Vec<String> {
    let root = std::path::absolute(root).unwrap();
    report
        .detections
        .iter()
        .map(|detection| {
            detection
                .path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect()
}

#[test]
fn planted_fixtures_are_found_and_reported_in_path_order() {
    let dir = tempfile::tempdir().unwrap();
    let trojan = fixture(1, 5000);
    let adware = fixture(2, 300);
    write(&dir.path().join("zeta/trojan.bin"), &trojan);
    write(&dir.path().join("alpha/deep/er/adware.bin"), &adware);
    write(&dir.path().join("alpha/copy-of-trojan.bin"), &trojan);
    for index in 0..40u8 {
        write(
            &dir.path().join(format!("clean/{index}.dat")),
            &fixture(100 + index, 64 + usize::from(index)),
        );
    }

    let scanner = hash_scanner(
        &[
            (&trojan, "Test.Trojan", Category::Malware),
            (&adware, "Test.Adware", Category::PotentiallyUnwanted),
        ],
        ScanOptions::default(),
    );
    let report = scan(&scanner, dir.path());

    assert_eq!(report.stats.files_scanned, 43);
    assert_eq!(report.stats.detections, 3);
    assert_eq!(report.stats.files_skipped, 0);
    assert!(!report.cancelled);
    assert!(!report.is_clean());
    assert_eq!(
        relative_paths(&report, dir.path()),
        [
            "alpha/copy-of-trojan.bin",
            "alpha/deep/er/adware.bin",
            "zeta/trojan.bin"
        ]
    );

    let adware_hit = &report.detections[1];
    assert_eq!(adware_hit.verdict, Verdict::Malicious);
    assert_eq!(adware_hit.size, 300);
    assert_eq!(
        adware_hit.sha256,
        warden_sigdb::hex::encode(&warden_engine::sha256(&adware))
    );
    assert_eq!(adware_hit.findings.len(), 1);
    let finding = &adware_hit.findings[0];
    assert_eq!(finding.detector, "hash");
    assert_eq!(finding.name, "Test.Adware");
    assert_eq!(finding.category, ThreatCategory::PotentiallyUnwanted);
    assert_eq!(finding.confidence, Confidence::Definitive);
    assert!(!finding.reasons.is_empty());

    let expected_bytes: u64 = 5000 + 300 + 5000 + (0..40u64).map(|index| 64 + index).sum::<u64>();
    assert_eq!(report.stats.bytes_scanned, expected_bytes);
    assert!(report.stats.files_per_second > 0.0);
    assert!(report.stats.megabytes_per_second > 0.0);
}

#[test]
fn a_clean_tree_is_clean() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("a.txt"), b"hello");
    write(&dir.path().join("sub/b.txt"), b"world");
    fs::create_dir_all(dir.path().join("empty-directory")).unwrap();
    write(&dir.path().join("empty-file"), b"");

    let report = scan(&hash_scanner(&[], ScanOptions::default()), dir.path());
    assert!(report.is_clean());
    assert_eq!(report.stats.files_scanned, 3);
    assert_eq!(report.stats.bytes_scanned, 10);
    assert_eq!(report.stats.detections, 0);
}

#[test]
fn hashes_match_published_test_vectors() {
    // FIPS 180-2 test vectors, so the pipeline's hashing is checked against
    // something other than itself.
    let dir = tempfile::tempdir().unwrap();
    let abc = b"abc";
    let empty = b"";
    write(&dir.path().join("abc"), abc);
    write(&dir.path().join("empty"), empty);
    let scanner = hash_scanner(
        &[
            (abc, "Vector.Abc", Category::TestFile),
            (empty, "Vector.Empty", Category::TestFile),
        ],
        ScanOptions::default(),
    );
    let report = scan(&scanner, dir.path());
    assert_eq!(
        report.detections[0].sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        report.detections[1].sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn eicar_is_detected_in_memory() {
    let scanner = Scanner::builder().detector(HashDetector::new()).build();
    let result = scanner.scan_bytes(&eicar::test_file());
    assert_eq!(result.verdict, Verdict::Malicious);
    assert_eq!(result.size, 68);
    assert_eq!(warden_sigdb::hex::encode(&result.sha256), eicar::SHA256_HEX);
    assert_eq!(result.findings[0].name, eicar::DETECTION_NAME);
    assert_eq!(result.findings[0].category, ThreatCategory::TestFile);

    assert_eq!(scanner.scan_bytes(b"just text").verdict, Verdict::Clean);
}

/// Writes the EICAR test file to disk and scans it.
///
/// A resident antivirus removes that file, or blocks access to it, within
/// moments, and raises an alert while doing so. The test is therefore careful
/// about where and when it runs:
///
/// - `WARDEN_EICAR_DIR` names a folder that is excluded from the resident
///   antivirus. The test then works inside it.
/// - Without that variable the test uses the system temporary folder, except
///   on Windows, where it does not run at all: every Windows machine has a
///   resident antivirus, and a test suite should not set off its alarms.
/// - `WARDEN_REQUIRE_EICAR=1` turns "did not run" or "was blocked" into a
///   failure. CI sets it, together with a folder of its own.
#[test]
fn eicar_is_detected_on_disk() {
    let strict = std::env::var_os("WARDEN_REQUIRE_EICAR").is_some_and(|value| value == "1");
    let not_exercised = |why: &str| {
        let note = format!("EICAR on-disk test not exercised: {why}. See docs/TESTING.md.");
        assert!(!strict, "{note}");
        eprintln!("note: {note}");
    };

    let configured = std::env::var_os("WARDEN_EICAR_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    if cfg!(windows) && configured.is_none() {
        not_exercised("WARDEN_EICAR_DIR is not set to an antivirus-excluded folder");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = match &configured {
        Some(base) => base.join(format!("engine-{}", std::process::id())),
        None => temp.path().to_path_buf(),
    };
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(eicar::FILE_NAME);

    if let Err(error) = fs::write(&path, eicar::test_file()) {
        not_exercised(&format!("the test file could not be written ({error})"));
        return;
    }
    let scanner = Scanner::builder().detector(HashDetector::new()).build();
    let report = scan(&scanner, &dir);
    let _ = fs::remove_file(&path);
    if configured.is_some() {
        let _ = fs::remove_dir(&dir);
    }

    if report.stats.files_scanned == 0 {
        not_exercised("the test file was removed or locked before it could be scanned");
        return;
    }
    assert_eq!(report.stats.detections, 1);
    let detection = &report.detections[0];
    assert_eq!(detection.sha256, eicar::SHA256_HEX);
    assert_eq!(detection.findings[0].name, eicar::DETECTION_NAME);
    assert_eq!(detection.verdict, Verdict::Malicious);
}

#[test]
fn unusual_names_and_deep_paths_are_scanned() {
    let dir = tempfile::tempdir().unwrap();
    let threat = fixture(7, 100);
    let unicode = dir.path().join("ünïcödé ディレクトリ/файл с пробелами.bin");
    write(&unicode, &threat);

    // Deeper than the 260-character limit that old Windows APIs impose.
    let mut deep = dir.path().to_path_buf();
    for level in 0..30 {
        deep.push(format!("level-{level:02}-padding"));
    }
    deep.push("deep.bin");
    let deep_supported = fs::create_dir_all(deep.parent().unwrap())
        .and_then(|()| fs::write(&deep, &threat))
        .is_ok();

    let scanner = hash_scanner(
        &[(&threat, "Test.Named", Category::Malware)],
        ScanOptions::default(),
    );
    let report = scan(&scanner, dir.path());
    let expected = if deep_supported { 2 } else { 1 };
    assert_eq!(report.stats.detections, expected);
    assert_eq!(report.stats.files_skipped, 0);
    assert!(
        report
            .detections
            .iter()
            .any(|detection| detection.path.ends_with("файл с пробелами.bin"))
    );
}

#[test]
fn exclusions_prune_whole_subtrees() {
    let dir = tempfile::tempdir().unwrap();
    let threat = fixture(9, 64);
    write(&dir.path().join("scan-me/threat.bin"), &threat);
    write(&dir.path().join("skip-me/threat.bin"), &threat);
    write(&dir.path().join("skip-me/nested/threat.bin"), &threat);
    write(&dir.path().join("skip-me-not/threat.bin"), &threat);
    write(&dir.path().join("single-file.bin"), &threat);

    let options = ScanOptions {
        exclude: vec![
            dir.path().join("skip-me"),
            dir.path().join("single-file.bin"),
        ],
        ..ScanOptions::default()
    };
    let scanner = hash_scanner(&[(&threat, "Test.Excluded", Category::Malware)], options);
    let report = scan(&scanner, dir.path());

    assert_eq!(
        relative_paths(&report, dir.path()),
        ["scan-me/threat.bin", "skip-me-not/threat.bin"]
    );
    // One pruned directory and one excluded file.
    assert_eq!(report.stats.excluded, 2);
    assert_eq!(report.stats.files_scanned, 2);
}

/// A client that opens files itself, by other means than a path, hands
/// them over open. What comes of one is what comes of the file at its
/// path, and nothing is opened by the path that it is shown under.
#[test]
fn a_file_that_is_already_open_is_scanned_as_the_file_at_its_path_is() {
    let dir = tempfile::tempdir().unwrap();
    let trojan = fixture(1, 5000);
    // One above the limit for content, which is hashed without being
    // kept, and one below it.
    let large = fixture(3, 9000);
    write(&dir.path().join("trojan.bin"), &trojan);
    write(&dir.path().join("large.bin"), &large);
    write(&dir.path().join("clean.bin"), &fixture(2, 300));
    let scanner = hash_scanner(
        &[
            (&trojan, "Test.Trojan", Category::Malware),
            (&large, "Test.Large", Category::Malware),
        ],
        ScanOptions {
            max_content_bytes: 8000,
            ..ScanOptions::default()
        },
    );
    let mut session = scanner.session();
    for name in ["trojan.bin", "large.bin", "clean.bin"] {
        let path = dir.path().join(name);
        let by_its_path = session.scan_file(&path).unwrap();
        let open = session
            .scan_open(&path, fs::File::open(&path).unwrap())
            .unwrap();
        assert_eq!(open, by_its_path, "{name}");
        assert_eq!(open.findings.is_empty(), name == "clean.bin", "{name}");
    }

    // Shown under a path at which nothing is: what is read is what is
    // open.
    let found = session
        .scan_open(
            &dir.path().join("no such folder").join("shown.bin"),
            fs::File::open(dir.path().join("trojan.bin")).unwrap(),
        )
        .unwrap();
    assert_eq!(found.sha256, warden_engine::sha256(&trojan));
    assert_eq!(found.size, 5000);
    assert_eq!(found.findings.len(), 1);

    // What is open is asked what it is before it is read: a folder is
    // no file.
    let folder = warden_engine::places::open_to_ask(dir.path()).unwrap();
    assert_eq!(
        session.scan_open(dir.path(), folder).unwrap_err(),
        (SkipReason::SpecialFile, "not a regular file".to_owned())
    );
}

/// The answers of a listing may be older than the opening. A file whose
/// content is not on this disk when it is open is not read, whatever a
/// listing said of it: reading it would fetch it. Windows lets a
/// program mark a file so, and the mark is all that this test makes.
#[cfg(windows)]
#[test]
fn an_open_file_whose_content_is_not_on_this_disk_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let trojan = fixture(1, 5000);
    let path = dir.path().join("kept elsewhere.bin");
    write(&path, &trojan);
    let scanner = hash_scanner(
        &[(&trojan, "Test.Trojan", Category::Malware)],
        ScanOptions::default(),
    );
    let mut session = scanner.session();
    assert_eq!(
        session
            .scan_open(&path, fs::File::open(&path).unwrap())
            .unwrap()
            .findings
            .len(),
        1
    );

    let marked = std::process::Command::new("attrib")
        .arg("+O")
        .arg(&path)
        .output()
        .unwrap();
    assert!(marked.status.success(), "{marked:?}");
    assert_eq!(
        session
            .scan_open(&path, fs::File::open(&path).unwrap())
            .unwrap_err(),
        (
            SkipReason::CloudPlaceholder,
            "content is not stored on this disk".to_owned()
        )
    );
}

#[test]
fn a_single_file_can_be_a_root() {
    let dir = tempfile::tempdir().unwrap();
    let threat = fixture(11, 10);
    let path = dir.path().join("only.bin");
    write(&path, &threat);
    write(&dir.path().join("neighbour.bin"), &threat);

    let scanner = hash_scanner(
        &[(&threat, "Test.Single", Category::Malware)],
        ScanOptions::default(),
    );
    let report = scan(&scanner, &path);
    assert_eq!(report.stats.files_scanned, 1);
    assert_eq!(report.stats.detections, 1);
}

#[test]
fn several_roots_are_scanned_together() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let threat = fixture(13, 10);
    write(&first.path().join("a.bin"), &threat);
    write(&second.path().join("b.bin"), &threat);

    let scanner = hash_scanner(
        &[(&threat, "Test.Roots", Category::Malware)],
        ScanOptions::default(),
    );
    let report = scanner
        .scan(
            &[first.path().to_path_buf(), second.path().to_path_buf()],
            &mut NoObserver,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(report.stats.detections, 2);
    assert_eq!(report.roots.len(), 2);
}

#[test]
fn impossible_requests_are_errors_not_empty_reports() {
    let scanner = hash_scanner(&[], ScanOptions::default());
    let none = scanner.scan(&[], &mut NoObserver, &CancelToken::new());
    assert!(matches!(none, Err(ScanError::NoRoots)));

    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist");
    let result = scanner.scan(
        std::slice::from_ref(&missing),
        &mut NoObserver,
        &CancelToken::new(),
    );
    match result {
        Err(ScanError::Root { path, .. }) => assert_eq!(path, missing),
        other => panic!("expected a root error, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn links_are_counted_but_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let threat = fixture(15, 50);
    write(&outside.path().join("threat.bin"), &threat);
    write(&dir.path().join("real/threat.bin"), &threat);
    std::os::unix::fs::symlink(outside.path(), dir.path().join("link-to-directory")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("threat.bin"),
        dir.path().join("link-to-file"),
    )
    .unwrap();
    // A link that points back up the tree must not cause an endless walk.
    std::os::unix::fs::symlink(dir.path(), dir.path().join("real/loop")).unwrap();

    let scanner = hash_scanner(
        &[(&threat, "Test.Linked", Category::Malware)],
        ScanOptions::default(),
    );
    let report = scan(&scanner, dir.path());
    assert_eq!(relative_paths(&report, dir.path()), ["real/threat.bin"]);
    assert_eq!(report.stats.links_not_followed, 3);
    assert_eq!(report.stats.files_skipped, 0);
}

/// Called by a test that took the right to read a file or to list a folder
/// away and found that this process can do it all the same. There is
/// nothing to test then.
///
/// Access rights do not apply to root on Unix. On Windows they do not apply
/// to the listing of folders for a process whose backup privilege is
/// switched on, and the Git Bash of an administrator switches it on for
/// every program it starts.
///
/// The test passes with a note. `WARDEN_REQUIRE_ACCESS_TESTS=1` turns the
/// note into a failure; CI sets it, so that these tests run for real there.
#[cfg(any(unix, windows))]
fn access_rights_do_not_apply(what: &str) {
    let note = format!(
        "{what} was not exercised: access rights do not apply to this process. \
         See docs/TESTING.md."
    );
    let strict = std::env::var_os("WARDEN_REQUIRE_ACCESS_TESTS").is_some_and(|value| value == "1");
    assert!(!strict, "{note}");
    eprintln!("note: {note}");
}

#[cfg(unix)]
#[test]
fn unreadable_files_are_reported_with_a_reason() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("locked.bin");
    write(&locked, b"secret");
    write(&dir.path().join("open.bin"), b"public");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&locked).is_ok() {
        access_rights_do_not_apply("a file that cannot be read");
        return;
    }

    let report = scan(&hash_scanner(&[], ScanOptions::default()), dir.path());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();

    assert_eq!(report.stats.files_scanned, 1);
    assert_eq!(report.stats.files_skipped, 1);
    assert_eq!(report.stats.folders_skipped, 0);
    assert_eq!(report.stats.skipped_by_reason[&SkipReason::AccessDenied], 1);
    assert_eq!(report.skipped[0].reason, SkipReason::AccessDenied);
    assert!(!report.skipped[0].folder);
    assert!(report.skipped[0].path.ends_with("locked.bin"));
    assert!(!report.skipped[0].detail.is_empty());
}

/// What a scan says about a folder it may not open: one entry, marked as a
/// folder and counted apart from the files, because nobody knows how many
/// files it stands for. Here it stands for three.
fn assert_the_closed_folder_is_told_apart(report: &ScanReport) {
    assert_eq!(report.stats.files_scanned, 1, "only the file next to it");
    assert_eq!(report.stats.folders_skipped, 1);
    assert_eq!(report.stats.files_skipped, 0);
    assert_eq!(report.stats.skipped_by_reason[&SkipReason::AccessDenied], 1);
    assert_eq!(report.skipped.len(), 1);
    assert!(report.skipped[0].folder);
    assert_eq!(report.skipped[0].reason, SkipReason::AccessDenied);
    assert!(report.skipped[0].path.ends_with("closed"));
    assert!(!report.skipped[0].detail.is_empty());
    assert!(
        report.detections.is_empty(),
        "what is in it was not scanned"
    );
}

/// A folder with three files in it, one of them a registered threat, next
/// to one ordinary file.
fn tree_with_a_folder_to_close(threat: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let closed = dir.path().join("closed");
    write(&closed.join("one.bin"), b"first");
    write(&closed.join("two.bin"), b"second");
    write(&closed.join("deeper/threat.bin"), threat);
    write(&dir.path().join("open.bin"), b"public");
    (dir, closed)
}

/// Takes away the right to list a folder. Says `false` if this process
/// can list it all the same, see [`access_rights_do_not_apply`].
#[cfg(unix)]
fn close_folder(folder: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(folder, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(folder).is_ok() {
        open_folder(folder);
        return false;
    }
    true
}

#[cfg(unix)]
fn open_folder(folder: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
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

/// Takes away the right to list a folder: everyone (S-1-1-0) is denied it,
/// and a denial comes before every permission, an administrator's
/// included. Says `false` if this process can list the folder all the same,
/// see [`access_rights_do_not_apply`].
#[cfg(windows)]
fn close_folder(folder: &Path) -> bool {
    icacls(folder, &["/deny", "*S-1-1-0:(RD)"]);
    if fs::read_dir(folder).is_ok() {
        open_folder(folder);
        return false;
    }
    true
}

#[cfg(windows)]
fn open_folder(folder: &Path) {
    icacls(folder, &["/remove:d", "*S-1-1-0"]);
}

/// The case this was written for is on Windows: a folder like
/// `C:\Program Files\WindowsApps`, which a program without administrator
/// rights may see and not list.
#[cfg(any(unix, windows))]
#[test]
fn a_folder_that_cannot_be_opened_is_counted_apart_from_files() {
    let threat = fixture(91, 64);
    let (dir, closed) = tree_with_a_folder_to_close(&threat);
    if !close_folder(&closed) {
        access_rights_do_not_apply("a folder that cannot be opened");
        return;
    }

    let scanner = hash_scanner(
        &[(&threat, "Test.Hidden", Category::Malware)],
        ScanOptions::default(),
    );
    let report = scan(&scanner, dir.path());
    // Before anything can fail: the temporary folder has to go away again.
    open_folder(&closed);

    assert_the_closed_folder_is_told_apart(&report);
}

/// A detector that reads content: flags files that contain a marker.
struct MarkerDetector;

const MARKER: &[u8] = b"WARDEN-TEST-MARKER";

impl Detector for MarkerDetector {
    fn id(&self) -> &'static str {
        "marker"
    }

    fn needs_content(&self) -> bool {
        true
    }

    fn session(&self) -> Box<dyn Session + '_> {
        Box::new(self)
    }
}

impl Session for &MarkerDetector {
    fn inspect(&mut self, file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        let content = file
            .content()
            .ok_or_else(|| DetectorError::Failed("content was not provided".to_owned()))?;
        assert_eq!(content.len() as u64, file.size());
        if file
            .path()
            .file_name()
            .is_some_and(|name| name == "fail.bin")
        {
            return Err(DetectorError::Failed(
                "refusing this file on purpose".to_owned(),
            ));
        }
        if file
            .path()
            .file_name()
            .is_some_and(|name| name == "boom.bin")
        {
            panic!("panicking on purpose");
        }
        if content.windows(MARKER.len()).any(|window| window == MARKER) {
            return Ok(vec![Finding::new(
                "marker",
                "Test.Marker",
                ThreatCategory::Malware,
                Confidence::Medium,
                vec!["contains the test marker".to_owned()],
            )]);
        }
        Ok(Vec::new())
    }
}

fn with_marker(len: usize) -> Vec<u8> {
    let mut bytes = fixture(21, len);
    bytes[10..10 + MARKER.len()].copy_from_slice(MARKER);
    bytes
}

#[test]
fn content_detectors_see_small_files_and_large_files_are_still_hashed() {
    let dir = tempfile::tempdir().unwrap();
    let small = with_marker(200);
    let large = with_marker(5000);
    let exact = with_marker(1024);
    write(&dir.path().join("small.bin"), &small);
    write(&dir.path().join("large.bin"), &large);
    write(&dir.path().join("exactly-at-limit.bin"), &exact);
    write(&dir.path().join("clean.bin"), &fixture(22, 300));

    let scanner = Scanner::builder()
        .detector(HashDetector::with_database(database(&[(
            &large,
            "Test.LargeByHash",
            Category::Malware,
        )])))
        .detector(MarkerDetector)
        .options(ScanOptions {
            max_content_bytes: 1024,
            ..ScanOptions::default()
        })
        .build();
    let report = scan(&scanner, dir.path());

    assert_eq!(report.stats.files_scanned, 4);
    assert_eq!(report.stats.files_partially_scanned, 1);
    assert_eq!(report.stats.partial_by_reason[&PartialReason::TooLarge], 1);
    assert_eq!(report.partially_scanned.len(), 1);
    assert!(report.partially_scanned[0].path.ends_with("large.bin"));
    assert!(report.partially_scanned[0].detail.contains("1024 bytes"));
    assert_eq!(
        relative_paths(&report, dir.path()),
        ["exactly-at-limit.bin", "large.bin", "small.bin"]
    );
    // Medium confidence alone is suspicious, not malicious.
    assert_eq!(report.detections[0].verdict, Verdict::Suspicious);
    assert_eq!(report.detections[2].verdict, Verdict::Suspicious);
    // The large file never reached the marker detector, but its streamed
    // hash is correct, so the hash layer still caught it.
    let large_hit = &report.detections[1];
    assert_eq!(large_hit.verdict, Verdict::Malicious);
    assert_eq!(large_hit.size, 5000);
    assert_eq!(large_hit.findings.len(), 1);
    assert_eq!(large_hit.findings[0].name, "Test.LargeByHash");
    assert_eq!(
        large_hit.sha256,
        warden_sigdb::hex::encode(&warden_engine::sha256(&large))
    );
    assert_eq!(report.stats.bytes_scanned, 200 + 5000 + 1024 + 300);
}

#[test]
fn a_failing_detector_is_recorded_and_the_other_detectors_still_run() {
    let dir = tempfile::tempdir().unwrap();
    let threat = fixture(31, 80);
    write(&dir.path().join("fail.bin"), &threat);
    write(&dir.path().join("fine.bin"), &with_marker(80));

    let scanner = Scanner::builder()
        .detector(MarkerDetector)
        .detector(HashDetector::with_database(database(&[(
            &threat,
            "Test.StillCaught",
            Category::Malware,
        )])))
        .build();
    let report = scan(&scanner, dir.path());

    assert_eq!(report.stats.files_scanned, 2);
    assert_eq!(report.stats.files_partially_scanned, 1);
    assert_eq!(
        report.stats.partial_by_reason[&PartialReason::DetectorError],
        1
    );
    assert_eq!(report.partially_scanned.len(), 1);
    assert!(report.partially_scanned[0].path.ends_with("fail.bin"));
    assert_eq!(
        report.partially_scanned[0].reason,
        PartialReason::DetectorError
    );
    assert!(
        report.partially_scanned[0]
            .detail
            .starts_with("marker: refusing")
    );
    assert_eq!(report.stats.detections, 2);
    assert!(
        report
            .detections
            .iter()
            .any(|detection| detection.findings[0].name == "Test.StillCaught")
    );
}

#[test]
fn a_panicking_detector_costs_one_file_not_the_scan() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["a/boom.bin", "b/boom.bin", "c/boom.bin"] {
        write(
            &dir.path().join(name),
            b"this file makes the test detector panic",
        );
    }
    for index in 0..20 {
        write(
            &dir.path().join(format!("ok/{index}.bin")),
            &with_marker(64),
        );
    }

    let scanner = Scanner::builder()
        .detector(MarkerDetector)
        .options(ScanOptions {
            max_recorded_skips: 2,
            ..ScanOptions::default()
        })
        .build();
    let report = scan(&scanner, dir.path());

    assert_eq!(report.stats.files_scanned, 20);
    assert_eq!(report.stats.detections, 20);
    assert_eq!(report.stats.files_skipped, 3);
    assert_eq!(
        report.stats.skipped_by_reason[&SkipReason::InternalError],
        3
    );
    // The list is capped, the counters are not.
    assert_eq!(report.skipped.len(), 2);
    assert!(report.skipped_truncated);
    assert!(report.skipped[0].detail.contains("panicking on purpose"));
}

#[test]
fn results_do_not_depend_on_the_number_of_threads() {
    let dir = tempfile::tempdir().unwrap();
    let threat = fixture(41, 777);
    for index in 0..200u32 {
        let bytes = if index % 17 == 0 {
            threat.clone()
        } else {
            fixture((index % 200) as u8, 100 + index as usize)
        };
        write(
            &dir.path().join(format!("d{}/f{index}.bin", index % 7)),
            &bytes,
        );
    }
    let run = |threads: usize| {
        let options = ScanOptions {
            threads,
            ..ScanOptions::default()
        };
        let scanner = hash_scanner(&[(&threat, "Test.Threads", Category::Malware)], options);
        scan(&scanner, dir.path())
    };
    let single = run(1);
    let many = run(8);
    assert_eq!(single.threads, 1);
    assert_eq!(many.threads, 8);
    assert_eq!(single.detections, many.detections);
    assert_eq!(single.stats.files_scanned, many.stats.files_scanned);
    assert_eq!(single.stats.bytes_scanned, many.stats.bytes_scanned);
    assert_eq!(single.stats.detections, 12);
}

/// Sleeps on every file, so that a scan lasts long enough to be cancelled.
struct SlowDetector;

impl Detector for SlowDetector {
    fn id(&self) -> &'static str {
        "slow"
    }

    fn session(&self) -> Box<dyn Session + '_> {
        Box::new(self)
    }
}

impl Session for &SlowDetector {
    fn inspect(&mut self, _file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        std::thread::sleep(Duration::from_millis(3));
        Ok(Vec::new())
    }
}

#[derive(Default)]
struct CancelOnFirstProgress {
    token: CancelToken,
    progress_calls: u32,
    last: Option<Progress>,
}

impl ScanObserver for CancelOnFirstProgress {
    fn on_progress(&mut self, progress: &Progress) {
        self.progress_calls += 1;
        self.last = Some(*progress);
        self.token.cancel();
    }
}

#[test]
fn a_scan_can_be_cancelled_while_it_runs() {
    let dir = tempfile::tempdir().unwrap();
    for index in 0..600 {
        write(&dir.path().join(format!("{index}.bin")), b"x");
    }
    let scanner = Scanner::builder()
        .detector(SlowDetector)
        .options(ScanOptions {
            threads: 2,
            ..ScanOptions::default()
        })
        .build();

    let mut observer = CancelOnFirstProgress::default();
    let token = observer.token.clone();
    let report = scanner
        .scan(&[dir.path().to_path_buf()], &mut observer, &token)
        .unwrap();

    assert!(report.cancelled);
    assert!(
        report.stats.files_scanned < 600,
        "the scan ran to completion ({} files) despite being cancelled",
        report.stats.files_scanned
    );
    assert!(
        observer.progress_calls >= 2,
        "a final progress call is made"
    );
    assert_eq!(
        observer.last.unwrap().files_scanned,
        report.stats.files_scanned
    );
}

#[test]
fn a_token_cancelled_up_front_scans_nothing() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("a.bin"), b"x");
    let token = CancelToken::new();
    token.cancel();
    let report = hash_scanner(&[], ScanOptions::default())
        .scan(&[dir.path().to_path_buf()], &mut NoObserver, &token)
        .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.stats.files_scanned, 0);
}

#[derive(Default)]
struct Recorder {
    detections: Vec<Detection>,
    skipped: u32,
}

impl ScanObserver for Recorder {
    fn on_detection(&mut self, detection: &Detection) {
        self.detections.push(detection.clone());
    }

    fn on_skipped(&mut self, _skipped: &warden_engine::Skipped) {
        self.skipped += 1;
    }
}

#[test]
fn the_observer_hears_about_every_detection() {
    let dir = tempfile::tempdir().unwrap();
    let threat = fixture(51, 32);
    for index in 0..5 {
        write(&dir.path().join(format!("{index}.bin")), &threat);
    }
    let scanner = hash_scanner(
        &[(&threat, "Test.Observed", Category::Malware)],
        ScanOptions::default(),
    );
    let mut recorder = Recorder::default();
    let report = scanner
        .scan(
            &[dir.path().to_path_buf()],
            &mut recorder,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(recorder.detections.len(), 5);
    assert_eq!(recorder.skipped, 0);
    recorder
        .detections
        .sort_by(|left, right| left.path.cmp(&right.path));
    assert_eq!(recorder.detections, report.detections);
}

#[test]
fn the_report_serialises_to_the_documented_json_shape() {
    let dir = tempfile::tempdir().unwrap();
    let threat = fixture(61, 16);
    write(&dir.path().join("threat.bin"), &threat);
    let scanner = hash_scanner(
        &[(&threat, "Test.Json", Category::Malware)],
        ScanOptions {
            threads: 2,
            ..ScanOptions::default()
        },
    );
    let report = scan(&scanner, dir.path());
    let json = serde_json::to_value(&report).unwrap();

    assert_eq!(json["schema"], 10);
    assert_eq!(json["archives"], true);
    assert_eq!(json["engine_version"], env!("CARGO_PKG_VERSION"));
    assert!(json["started_at"].as_str().unwrap().contains('T'));
    assert!(json["finished_at"].is_string());
    assert!(json["duration_ms"].is_u64());
    assert_eq!(json["cancelled"], false);
    assert_eq!(json["threads"], 2);
    assert!(json["roots"][0].is_string());

    let detector = &json["detectors"][0];
    assert_eq!(detector["id"], "hash");
    assert_eq!(detector["details"]["builtin_signatures"], 1);
    assert_eq!(detector["details"]["database_signatures"], 1);
    assert_eq!(
        detector["details"]["database_digest"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    assert_eq!(json["stats"]["files_scanned"], 1);
    assert_eq!(json["stats"]["bytes_scanned"], 16);
    assert_eq!(json["stats"]["files_skipped"], 0);
    assert_eq!(json["stats"]["folders_skipped"], 0);
    assert!(json["stats"]["skipped_by_reason"].is_object());
    assert!(json["stats"]["files_per_second"].is_f64());

    let detection = &json["detections"][0];
    assert!(detection["path"].as_str().unwrap().ends_with("threat.bin"));
    assert_eq!(detection["size"], 16);
    assert_eq!(detection["verdict"], "malicious");
    assert_eq!(detection["findings"][0]["detector"], "hash");
    assert_eq!(detection["findings"][0]["name"], "Test.Json");
    assert_eq!(detection["findings"][0]["category"], "malware");
    assert_eq!(detection["findings"][0]["confidence"], "definitive");
    assert!(detection["findings"][0]["reasons"][0].is_string());

    // This scanner has nothing to ask who signed a file.
    assert!(json["trust_check"].is_null());
    assert_eq!(json["stats"]["trust_checks"], 0);
    assert_eq!(json["stats"]["files_trusted"], 0);
    assert!(detection.get("trust").is_none());
    assert!(detection["findings"][0].get("yields_to_trust").is_none());

    // And this scan was told to leave nothing out. The list and the
    // counters are there all the same, and empty.
    assert_eq!(json["left_out"], serde_json::json!([]));
    assert_eq!(json["left_out_truncated"], false);
    assert_eq!(json["stats"]["folders_left_out"], 0);
    assert_eq!(json["stats"]["files_left_out"], 0);
    assert_eq!(json["stats"]["scanned_with_more_names"], 0);
    assert_eq!(json["stats"]["places_not_told"], 0);
    assert!(json.get("place_not_told_because").is_none());
    assert!(!report.nothing_was_scanned());

    assert_eq!(json["stats"]["files_recorded"], 0);
    assert_eq!(json["recorded"], serde_json::json!([]));
    assert_eq!(json["recorded_truncated"], false);
    assert_eq!(json["skipped"], serde_json::json!([]));
    assert_eq!(json["skipped_truncated"], false);
    assert_eq!(json["partially_scanned"], serde_json::json!([]));
    assert_eq!(json["partially_scanned_truncated"], false);
    // A finding about the scanned file itself names no archive member, and
    // one that counts by itself does not say so.
    assert!(detection["findings"][0].get("member").is_none());
    assert!(detection["findings"][0].get("counts").is_none());
    assert!(detection.get("findings_omitted").is_none());
}

#[test]
fn a_report_that_is_read_back_is_the_report_that_was_written() {
    // A real scan, with two detections from two signatures and a clean
    // file between them. The files are harmless bytes that the test's own
    // database names: nothing here is written that a resident antivirus
    // would take away.
    let dir = tempfile::tempdir().unwrap();
    let threat = fixture(71, 16);
    let unwanted = fixture(72, 32);
    write(&dir.path().join("threat.bin"), &threat);
    write(&dir.path().join("clean.txt"), b"nothing to see");
    write(&dir.path().join("unwanted.bin"), &unwanted);
    let scanner = hash_scanner(
        &[
            (&threat, "Test.RoundTrip", Category::Malware),
            (
                &unwanted,
                "Test.RoundTrip.Unwanted",
                Category::PotentiallyUnwanted,
            ),
        ],
        ScanOptions::default(),
    );
    let report = scan(&scanner, dir.path());
    assert!(report.detections.len() >= 2, "{:?}", report.detections);

    let written = serde_json::to_string(&report).unwrap();
    let read: ScanReport = serde_json::from_str(&written).unwrap();

    // Everything is there again, and writing it once more gives the same
    // text, byte for byte.
    assert_eq!(read.detections, report.detections);
    assert_eq!(read.stats, report.stats);
    assert_eq!(read.detectors, report.detectors);
    assert_eq!(read.started_at, report.started_at);
    assert_eq!(read.duration.as_millis(), report.duration.as_millis());
    assert_eq!(serde_json::to_string(&read).unwrap(), written);
}

/// A report as layout 6 wrote it, by hand, with every field that a
/// report leaves out when it is empty: an answer about the signature, a
/// file inside an archive, a finding that leans on another, omitted
/// findings, a folder that could not be opened, a file that was scanned
/// in part. `more` goes in after the counters and `rest` at the end,
/// each with the comma that it needs.
fn a_report_by_hand(schema: u32, more_counters: &str, rest: &str) -> String {
    let text = r#"{
        "schema": SCHEMA, "engine_version": "9.9.9",
        "started_at": "2026-12-17T10:00:00Z", "finished_at": "2026-12-17T10:00:02.5Z",
        "duration_ms": 2500, "cancelled": true, "roots": ["C:\\Users\\a"], "threads": 4,
        "detectors": [{"id": "hash", "details": {"builtin_signatures": 1, "database_digest": "ab"}}],
        "trust_check": {"available": true, "trust_list": "builtin", "publishers": 12},
        "archives": false,
        "stats": {
            "files_scanned": 10, "bytes_scanned": 2048, "detections": 1, "files_recorded": 1,
            "trust_checks": 2, "files_trusted": 1, "files_skipped": 1, "folders_skipped": 1,
            "skipped_by_reason": {"access_denied": 2}, "links_not_followed": 3, "excluded": 0,
            "files_partially_scanned": 1, "partial_by_reason": {"too_large": 1},
            "archives_unpacked": 1, "archive_members_scanned": 2, "archive_member_bytes": 136,
            "files_per_second": 4.0, "megabytes_per_second": 0.5 MORE_COUNTERS
        },
        "detections": [{
            "path": "C:\\Users\\a\\x.zip", "size": 184, "sha256": "00", "verdict": "malicious",
            "trust": {"answer": "not_trusted", "reason": "no_signature", "detail": "none found"},
            "findings": [{
                "detector": "rules", "name": "Some.Rule", "category": "malware",
                "confidence": "medium", "counts": "with_second_sign", "yields_to_trust": true,
                "reasons": ["a", "b"],
                "member": {"path": ["inner.zip", "x.exe"], "size": 68, "sha256": "11"}
            }],
            "findings_omitted": 3
        }],
        "recorded": [{
            "path": "C:\\Users\\a\\signed.exe", "size": 10, "sha256": "22",
            "trust": {"answer": "trusted", "publisher": "Example", "route": "embedded", "detail": "d"},
            "findings": []
        }],
        "recorded_truncated": true,
        "skipped": [{"path": "C:\\Users\\a\\closed", "folder": true, "reason": "access_denied", "detail": "os error 5"}],
        "skipped_truncated": false,
        "partially_scanned": [{"path": "C:\\Users\\a\\huge.bin", "reason": "too_large", "detail": "5 GB"}],
        "partially_scanned_truncated": false REST
    }"#;
    text.replace("SCHEMA", &schema.to_string())
        .replace("MORE_COUNTERS", more_counters)
        .replace("REST", rest)
}

#[test]
fn a_report_with_everything_in_it_survives_the_trip() {
    // With what layout 7 added: a folder and a file that were left out
    // for where they are, a file that was scanned for its second name,
    // and why the system did not say where something is.
    let text = a_report_by_hand(
        7,
        r#", "folders_left_out": 1, "files_left_out": 1, "scanned_with_more_names": 1,
            "places_not_told": 2"#,
        r#", "left_out": [
                {"path": "C:\\Users\\a\\Games", "folder": true, "root": false},
                {"path": "C:\\Users\\a\\one.bin", "folder": false, "root": true}
            ],
            "left_out_truncated": true,
            "place_not_told_because": "where it is: os error 1""#,
    );
    let text = text.as_str();
    let report: ScanReport = serde_json::from_str(text).unwrap();

    assert_eq!(report.engine_version, "9.9.9");
    assert!(report.cancelled);
    assert_eq!(report.duration, Duration::from_millis(2500));
    let finding = &report.detections[0].findings[0];
    assert_eq!(finding.detector, "rules");
    assert_eq!(finding.counts, warden_engine::Counts::WithSecondSign);
    assert!(finding.yields_to_trust);
    assert_eq!(
        finding.member.as_ref().unwrap().path,
        ["inner.zip", "x.exe"]
    );
    assert_eq!(report.detections[0].findings_omitted, 3);
    assert!(report.recorded[0].trust.as_ref().unwrap().is_trusted());
    assert!(report.skipped[0].folder);

    assert_eq!(
        report.left_out,
        [
            LeftOut {
                path: r"C:\Users\a\Games".into(),
                folder: true,
                root: false
            },
            LeftOut {
                path: r"C:\Users\a\one.bin".into(),
                folder: false,
                root: true
            },
        ]
    );
    assert!(report.left_out_truncated);
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(report.stats.files_left_out, 1);
    assert_eq!(report.stats.scanned_with_more_names, 1);
    assert_eq!(report.stats.places_not_told, 2);
    assert_eq!(
        report.place_not_told_because.as_deref(),
        Some("where it is: os error 1")
    );
    // Ten files were read, so something was scanned.
    assert!(!report.nothing_was_scanned());

    // And nothing was lost on the way in: what is written again is the
    // same data.
    let again: serde_json::Value = serde_json::to_value(&report).unwrap();
    let original: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(again, original);
}

#[test]
fn a_report_from_before_anything_could_be_left_out_reads_as_one_that_left_nothing_out() {
    // Layout 6 has none of the fields that layout 7 added.
    let text = a_report_by_hand(6, "", "");
    let report: ScanReport = serde_json::from_str(&text).unwrap();
    assert_eq!(report.schema, 6);
    assert!(report.left_out.is_empty());
    assert!(!report.left_out_truncated);
    assert_eq!(report.stats.folders_left_out, 0);
    assert_eq!(report.stats.files_left_out, 0);
    assert_eq!(report.stats.scanned_with_more_names, 0);
    assert_eq!(report.stats.places_not_told, 0);
    assert_eq!(report.place_not_told_because, None);
    assert!(!report.nothing_was_scanned());
    // What it did have is all there.
    assert_eq!(report.stats.files_scanned, 10);
    assert_eq!(report.stats.links_not_followed, 3);
    assert_eq!(report.detections.len(), 1);
    assert!(report.skipped[0].folder);
}

#[test]
fn a_scan_that_read_nothing_and_left_something_out_did_not_scan() {
    let read = |files_scanned: u64, folders: u64, files: u64| {
        let mut report: ScanReport = serde_json::from_str(&a_report_by_hand(7, "", "")).unwrap();
        report.stats.files_scanned = files_scanned;
        report.stats.folders_left_out = folders;
        report.stats.files_left_out = files;
        report.nothing_was_scanned()
    };
    // It goes by what was read, whatever was left out: a folder, or
    // files one by one.
    assert!(read(0, 1, 0));
    assert!(read(0, 0, 3));
    assert!(read(0, 2, 5));
    // One file read is a scan, and so is a scan of nothing at all: an
    // empty folder was looked at, and there was nothing in it.
    assert!(!read(1, 1, 0));
    assert!(!read(1, 0, 3));
    assert!(!read(0, 0, 0));
}

/// Cancels the scan the first time it is told how the scan is going, a
/// tenth of a second in.
struct CancelAtFirstProgress<'a>(&'a CancelToken);

impl ScanObserver for CancelAtFirstProgress<'_> {
    fn on_progress(&mut self, _progress: &Progress) {
        self.0.cancel();
    }
}

/// A gigabyte in `dir` that was never written: a file made longer
/// without writing to it reads as zeros, and takes seconds to hash. A
/// tenth of a second in, a scan is in the middle of it.
fn a_gigabyte_that_was_never_written(dir: &Path) {
    a_file_that_was_never_written(&dir.join("large.bin"), 1 << 30).unwrap();
}

/// A file of `len` bytes at `path` that was never written.
///
/// # Errors
///
/// If the system does not make the file that long: on Windows a file
/// that is made longer has its room set aside unless it is marked as
/// sparse first, and where that mark cannot be set, the disk has to
/// have the room.
fn a_file_that_was_never_written(path: &Path, len: u64) -> std::io::Result<()> {
    let file = fs::File::create(path)?;
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("fsutil")
            .args(["sparse", "setflag"])
            .arg(path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    file.set_len(len)
}

/// Whether a report names `name` as a file that is larger than a scan
/// reads, and what it says of it.
fn too_large<'a>(report: &'a ScanReport, name: &str) -> Option<&'a str> {
    report
        .skipped
        .iter()
        .find(|skipped| {
            skipped.path.ends_with(name) && skipped.reason == SkipReason::TooLargeToRead
        })
        .map(|skipped| skipped.detail.as_str())
}

/// A file that is larger than a scan reads is passed over, the report
/// names it, and the scan goes on: a file is hostile input like an
/// archive is, and a scan does not stay at one for as long as whoever
/// made it likes. A file of exactly as many bytes is read. So it is by
/// each of the two ways to walk, with a detector that reads content and
/// without one, and whether the bound lies above the limit for content
/// or below it.
#[test]
fn a_file_that_is_larger_than_a_scan_reads_is_passed_over_and_the_scan_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let small = fixture(31, 300);
    let exact = fixture(32, 4096);
    let large = fixture(33, 4097);
    write(&dir.path().join("a small.bin"), &small);
    write(&dir.path().join("exact.bin"), &exact);
    write(&dir.path().join("large.bin"), &large);
    write(&dir.path().join("z last.bin"), &fixture(34, 10));
    // Both would be reported if they were read.
    let threats: [(&[u8], &str, Category); 2] = [
        (&exact, "Test.Exact", Category::Malware),
        (&large, "Test.Large", Category::Malware),
    ];

    for (reads_content, max_content_bytes) in [(false, 1 << 20), (true, 1 << 20), (true, 1024)] {
        // The unpacking of archives reads content like a detector
        // that does: without either, a file is only hashed.
        let options = ScanOptions {
            max_content_bytes,
            max_file_bytes: 4096,
            archives: warden_engine::ArchiveOptions {
                enabled: reads_content,
                ..warden_engine::ArchiveOptions::default()
            },
            ..ScanOptions::default()
        };
        let mut builder =
            Scanner::builder().detector(HashDetector::with_database(database(&threats)));
        if reads_content {
            builder = builder.detector(MarkerDetector);
        }
        let scanner = builder.options(options).build();
        let tree = ByNames::new();
        let by_paths = scan(&scanner, dir.path());
        let on_what_is_open = scanner
            .scan_open_folders(
                vec![tree.start(dir.path())],
                &tree,
                &mut NoObserver,
                &CancelToken::new(),
                None,
                DEEP_ENOUGH,
            )
            .unwrap();
        for report in [&by_paths, &on_what_is_open] {
            let which = format!("content {reads_content}, limit {max_content_bytes}: {report:#?}");
            // The three others were read, the one after it among them.
            assert_eq!(report.stats.files_scanned, 3, "{which}");
            assert_eq!(report.stats.bytes_scanned, 300 + 4096 + 10, "{which}");
            assert_eq!(report.stats.files_skipped, 1, "{which}");
            assert_eq!(
                report.stats.skipped_by_reason[&SkipReason::TooLargeToRead],
                1,
                "{which}"
            );
            assert_eq!(
                too_large(report, "large.bin"),
                Some("it has 4097 bytes, and a scan reads no file of more than 4096"),
                "{which}"
            );
            // The file at the bound was read to its end: its hash is
            // what found it. The one over it was not, so nothing did.
            assert_eq!(report.detections.len(), 1, "{which}");
            assert!(report.detections[0].path.ends_with("exact.bin"), "{which}");
            assert_eq!(report.detections[0].size, 4096, "{which}");
            // Below the bound and over the limit for content, a file
            // is still checked by its hash, and says so.
            assert_eq!(
                report.stats.files_partially_scanned,
                u64::from(reads_content && max_content_bytes == 1024),
                "{which}"
            );
        }
    }
}

/// A file of a terabyte that holds nothing takes a second to make, and
/// would take a scan hours to read. It is left before its first byte:
/// the system says how large the open file is.
#[test]
fn a_terabyte_that_was_never_written_is_left_before_its_first_byte() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("a small.bin"), &fixture(35, 300));
    let path = dir.path().join("huge.bin");
    // Where the file cannot be marked as one that takes no room, it is
    // as large as the disk has room for, if that is more than a scan
    // reads.
    let Some(len) = [1u64 << 40, 5 << 30]
        .into_iter()
        .find(|len| a_file_that_was_never_written(&path, *len).is_ok())
    else {
        println!("not run: this disk does not take a file of more than a scan reads");
        return;
    };
    println!("a file of {len} bytes that was never written");
    let scanner = hash_scanner(&[], ScanOptions::default());
    let started = std::time::Instant::now();
    let report = scan(&scanner, dir.path());
    let took = started.elapsed();
    assert_eq!(report.stats.files_scanned, 1, "{report:#?}");
    assert_eq!(report.stats.bytes_scanned, 300);
    assert_eq!(
        too_large(&report, "huge.bin").map(str::to_owned),
        Some(format!(
            "it has {len} bytes, and a scan reads no file of more than 4294967296"
        ))
    );
    // Not read: a terabyte takes longer than this on any disk.
    assert!(took < Duration::from_secs(60), "{took:?}");
    println!("passed over in {took:?}");
}

/// What the system says of a file's size is not all that there is: a
/// file can grow while it is read, and some say nothing true of
/// themselves. A file from which more comes than a scan reads is left
/// where that shows. Linux has files that say they are empty and are
/// not.
#[cfg(target_os = "linux")]
#[test]
fn a_file_from_which_more_comes_than_the_system_says_is_left_where_that_shows() {
    let says_nothing = Path::new("/proc/self/status");
    assert_eq!(fs::metadata(says_nothing).unwrap().len(), 0);
    let there = fs::read(says_nothing).unwrap().len();
    assert!(there > 64, "{there}");
    let why = "more than 64 bytes came from it, which is as many as a scan reads of one file: \
               it grew while it was read, or its size is not what the system says";
    // Three ways through the reading, and the bound holds on each: a
    // file that is only hashed; one whose content is kept and that
    // goes over the bound within what is kept; and one that goes over
    // it in the rest, which is hashed after what is kept.
    for (reads_content, max_content_bytes) in [(false, 1 << 20), (true, 1 << 20), (true, 16)] {
        let options = |max_file_bytes| ScanOptions {
            max_content_bytes,
            max_file_bytes,
            archives: warden_engine::ArchiveOptions {
                enabled: reads_content,
                ..warden_engine::ArchiveOptions::default()
            },
            ..ScanOptions::default()
        };
        let scanner = |max_file_bytes| {
            let mut builder =
                Scanner::builder().detector(HashDetector::with_database(database(&[])));
            if reads_content {
                builder = builder.detector(CountingDetector);
            }
            builder.options(options(max_file_bytes)).build()
        };
        let which = format!("content {reads_content}, limit {max_content_bytes}");
        let bounded = scanner(64);
        assert_eq!(
            bounded.session().scan_file(says_nothing).unwrap_err(),
            (SkipReason::TooLargeToRead, why.to_owned()),
            "{which}"
        );
        // With room for it, it is read.
        let roomy = scanner(1 << 20);
        let read = roomy.session().scan_file(says_nothing).unwrap();
        assert!(read.size > 64, "{which}: {read:?}");
    }
}

/// A detector that reads content and says nothing.
#[cfg(target_os = "linux")]
struct CountingDetector;

#[cfg(target_os = "linux")]
impl Detector for CountingDetector {
    fn id(&self) -> &'static str {
        "counting"
    }

    fn needs_content(&self) -> bool {
        true
    }

    fn session(&self) -> Box<dyn Session + '_> {
        Box::new(self)
    }
}

#[cfg(target_os = "linux")]
impl Session for &CountingDetector {
    fn inspect(&mut self, _file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        Ok(Vec::new())
    }
}

/// What a scan's token showed each time the scan said how it is going.
struct Watching<'a> {
    token: &'a CancelToken,
    steps: Vec<u64>,
    at_work: Vec<Vec<PathBuf>>,
    /// At which reading the scan is told to stop.
    stop_at: usize,
}

impl ScanObserver for Watching<'_> {
    fn on_progress(&mut self, _progress: &Progress) {
        self.steps.push(self.token.steps());
        self.at_work.push(self.token.at_work());
        if self.steps.len() == self.stop_at {
            self.token.cancel();
        }
    }
}

/// Whoever watches over a scan from another thread sees that it moves
/// by the steps that its token counts, also while one large file is
/// being read; and from a token that was made for that, which file the
/// scan is at. So it is by each of the two ways to walk.
#[test]
fn a_scan_counts_its_steps_and_a_watched_token_knows_which_file_it_is_at() {
    let dir = tempfile::tempdir().unwrap();
    a_gigabyte_that_was_never_written(dir.path());
    // Without the unpacking of archives nothing reads content, so the
    // file is read in the small pieces of its hashing from its first
    // byte. With it, the part of a file that is kept for the detectors
    // comes first, in larger pieces, which another test counts.
    let scanner = hash_scanner(
        &[],
        ScanOptions {
            threads: 1,
            archives: warden_engine::ArchiveOptions {
                enabled: false,
                ..warden_engine::ArchiveOptions::default()
            },
            ..ScanOptions::default()
        },
    );
    for on_what_is_open in [false, true] {
        let token = CancelToken::watched();
        let mut watching = Watching {
            token: &token,
            steps: Vec::new(),
            at_work: Vec::new(),
            stop_at: 3,
        };
        let report = if on_what_is_open {
            let tree = ByNames::new();
            scanner
                .scan_open_folders(
                    vec![tree.start(dir.path())],
                    &tree,
                    &mut watching,
                    &token,
                    None,
                    DEEP_ENOUGH,
                )
                .unwrap()
        } else {
            scanner
                .scan(&[dir.path().to_path_buf()], &mut watching, &token)
                .unwrap()
        };
        assert!(report.cancelled, "{on_what_is_open}");
        let Watching { steps, at_work, .. } = watching;
        // While the one file was read, every reading was more than the
        // one before it: a piece read is a step.
        assert!(steps.len() >= 3, "{steps:?}");
        assert!(
            steps[..3].windows(2).all(|pair| pair[0] < pair[1]),
            "{on_what_is_open}: {steps:?}"
        );
        // And the scan was at that file, and at nothing else.
        for at in &at_work[..3] {
            assert_eq!(at.len(), 1, "{on_what_is_open}: {at_work:?}");
            assert!(at[0].ends_with("large.bin"), "{on_what_is_open}: {at:?}");
        }
        // When it has ended, it is at nothing.
        assert!(token.at_work().is_empty());
    }

    // A plain token counts the steps of its scan and keeps no list.
    let plain = CancelToken::new();
    let mut watching = Watching {
        token: &plain,
        steps: Vec::new(),
        at_work: Vec::new(),
        stop_at: 2,
    };
    scanner
        .scan(&[dir.path().to_path_buf()], &mut watching, &plain)
        .unwrap();
    assert!(watching.steps[0] > 0 && watching.steps[0] < watching.steps[1]);
    assert!(watching.at_work.iter().all(Vec::is_empty));
}

/// The part of a file that is kept for the detectors is read a piece
/// of four megabytes at a time, and each piece is a step of the scan:
/// a file that is slow to come is seen to move, where its content used
/// to be one step however long it took.
#[test]
fn the_content_of_a_file_is_read_in_pieces_and_each_is_a_step() {
    // The size of a piece, which is the engine's own to say.
    const PIECE: u64 = 4 * 1024 * 1024;
    // Archives are unpacked, so the content of every file is kept.
    let scanner = hash_scanner(
        &[],
        ScanOptions {
            threads: 1,
            ..ScanOptions::default()
        },
    );
    let steps_of_a_scan_of = |bytes: u64| {
        let dir = tempfile::tempdir().unwrap();
        a_file_that_was_never_written(&dir.path().join("content.bin"), bytes).unwrap();
        let token = CancelToken::new();
        let report = scanner
            .scan(&[dir.path().to_path_buf()], &mut NoObserver, &token)
            .unwrap();
        assert_eq!(report.stats.files_scanned, 1, "{bytes}");
        assert!(report.skipped.is_empty(), "{bytes}: {:?}", report.skipped);
        token.steps()
    };
    // Up to a piece, the content is one step, as it is for a file that
    // holds nothing.
    let of_one_piece = steps_of_a_scan_of(1);
    assert_eq!(steps_of_a_scan_of(0), of_one_piece);
    assert_eq!(steps_of_a_scan_of(PIECE - 1), of_one_piece);
    // A whole piece has one more after it, which is empty and says
    // that the first was the last. And two pieces and a byte are three.
    assert_eq!(steps_of_a_scan_of(PIECE), of_one_piece + 1);
    assert_eq!(steps_of_a_scan_of(2 * PIECE + 1), of_one_piece + 2);
}

/// A scan of small files takes a step for every name that it lists and
/// for every result that it counts, so a tree of many files that hold
/// nothing is a scan that moves.
#[test]
fn a_scan_of_files_that_hold_nothing_takes_steps() {
    let dir = tempfile::tempdir().unwrap();
    for number in 0..20 {
        write(&dir.path().join(format!("empty {number}")), b"");
    }
    fs::create_dir(dir.path().join("a folder with nothing in it")).unwrap();
    let scanner = hash_scanner(&[], ScanOptions::default());
    let token = CancelToken::new();
    scanner
        .scan(&[dir.path().to_path_buf()], &mut NoObserver, &token)
        .unwrap();
    // A name listed, a file begun, its content read and a result
    // counted, for each of the twenty: four steps a file, and a few
    // for the folders. Fewer than eighty would be a kind of step that
    // is not counted.
    let by_paths = token.steps();
    assert!((80..100).contains(&by_paths), "{by_paths}");
    let tree = ByNames::new();
    let token = CancelToken::new();
    scanner
        .scan_open_folders(
            vec![tree.start(dir.path())],
            &tree,
            &mut NoObserver,
            &token,
            None,
            DEEP_ENOUGH,
        )
        .unwrap();
    let on_what_is_open = token.steps();
    assert!((80..100).contains(&on_what_is_open), "{on_what_is_open}");
}

#[test]
fn a_file_that_is_being_read_when_the_scan_is_cancelled_is_left() {
    let dir = tempfile::tempdir().unwrap();
    a_gigabyte_that_was_never_written(dir.path());

    let scanner = hash_scanner(
        &[],
        ScanOptions {
            threads: 1,
            ..ScanOptions::default()
        },
    );
    let cancel = CancelToken::new();
    let report = scanner
        .scan(
            &[dir.path().to_path_buf()],
            &mut CancelAtFirstProgress(&cancel),
            &cancel,
        )
        .unwrap();

    // Read to its end, the file would count as scanned. It was left, and
    // it is not listed as a file that could not be read either: the report
    // of a cancelled scan says that the scan did not get to everything.
    assert!(report.cancelled);
    assert_eq!(report.stats.files_scanned, 0);
    assert_eq!(report.stats.bytes_scanned, 0);
    assert_eq!(report.stats.files_skipped, 0);
    assert!(report.skipped.is_empty());
}

/// The same of a scan that walks on what is open. Its readers are
/// handed their files open and set themselves up in a way of their
/// own, and what they set up has to hear of the flag as well: such a
/// scan is the one that a service makes, and a caller that stops a scan
/// must not wait for the image of a disk to be read to its end.
#[test]
fn a_file_that_is_being_read_when_a_scan_on_what_is_open_is_cancelled_is_left() {
    let dir = tempfile::tempdir().unwrap();
    a_gigabyte_that_was_never_written(dir.path());

    let scanner = hash_scanner(
        &[],
        ScanOptions {
            threads: 1,
            ..ScanOptions::default()
        },
    );
    let tree = ByNames::new();
    let cancel = CancelToken::new();
    let report = scanner
        .scan_open_folders(
            vec![tree.start(dir.path())],
            &tree,
            &mut CancelAtFirstProgress(&cancel),
            &cancel,
            None,
            DEEP_ENOUGH,
        )
        .unwrap();

    assert!(report.cancelled);
    assert_eq!(report.stats.files_scanned, 0);
    assert_eq!(report.stats.bytes_scanned, 0);
    assert_eq!(report.stats.files_skipped, 0);
    assert!(report.skipped.is_empty());
}
