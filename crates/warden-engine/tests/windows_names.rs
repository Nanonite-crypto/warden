//! Names that Windows reads as something else than they say.
//!
//! Windows drops a dot or a space from the end of a name, and takes `NUL`
//! in any folder for the device that swallows what is written to it. A
//! path that begins with `\\?\` is taken as it is written, so a program
//! can make a file with such a name, and a program that then opens the
//! file by its ordinary path gets something else: another file, nothing,
//! or the device.
//!
//! A scan must not be such a program. These tests make such files, with
//! harmless bytes that a throwaway database names, and hold that a scan of
//! their folder finds each of them, and that the path it reports names the
//! file: opened by that path, the file has the bytes that were found.
//!
//! Before the scan walked by the `\\?\` form, five of these failed: the
//! file named `NUL` and the one next to its namesake were passed over
//! without a word, and the others were reported as not found.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use warden_engine::{CancelToken, HashDetector, NoObserver, ScanOptions, ScanReport, Scanner};
use warden_sigdb::{Category, SigDb, SigDbBuilder};

/// The harmless bytes that the test database calls a threat.
const THREAT: &[u8] = b"harmless bytes with a name that Windows reads as something else";

/// The names that Windows reads as something else, and one that it does
/// not.
const ODD: [&str; 6] = [
    "COM1",
    "NUL",
    "aux.exe",
    "invoice.exe ",
    "invoice.exe.",
    "setup.exe.",
];
const ORDINARY: &str = "ordinary.bin";

fn scanner_that_leaves_out(exclude: Vec<PathBuf>) -> Scanner {
    let mut builder = SigDbBuilder::new();
    builder
        .add(
            warden_engine::sha256(THREAT),
            "Test.Name",
            Category::Malware,
        )
        .unwrap();
    let database = Arc::new(SigDb::from_bytes(builder.build().unwrap().0).unwrap());
    Scanner::builder()
        .detector(HashDetector::with_database(database))
        .options(ScanOptions {
            exclude,
            ..ScanOptions::default()
        })
        .build()
}

/// The path in the form that Windows takes as it is written.
fn literal(path: &Path) -> PathBuf {
    PathBuf::from(format!(r"\\?\{}", path.display()))
}

fn scan_with(scanner: &Scanner, root: &Path) -> ScanReport {
    let report = scanner
        .scan(&[root.to_path_buf()], &mut NoObserver, &CancelToken::new())
        .unwrap();
    println!(
        "scanned {} files and {} bytes, {} excluded, {} files and {} folders skipped: {:?}",
        report.stats.files_scanned,
        report.stats.bytes_scanned,
        report.stats.excluded,
        report.stats.files_skipped,
        report.stats.folders_skipped,
        report
            .skipped
            .iter()
            .map(|skipped| format!("{} ({})", skipped.reason.as_str(), skipped.detail))
            .collect::<Vec<_>>()
    );
    for detection in &report.detections {
        println!("found: {:?}", detection.path);
    }
    report
}

fn scan(root: &Path) -> ScanReport {
    scan_with(&scanner_that_leaves_out(Vec::new()), root)
}

/// The names of the files that a report calls threats, in order. Every
/// path of the report has to name its file: read by that path, the file
/// has the bytes that the test database knows.
fn found(report: &ScanReport) -> Vec<String> {
    let mut names = Vec::new();
    for detection in &report.detections {
        let path = &detection.path;
        let read = fs::read(warden_path::exact(path).unwrap());
        assert_eq!(read.ok().as_deref(), Some(THREAT), "{path:?}");
        names.push(path.file_name().unwrap().to_string_lossy().into_owned());
    }
    names.sort();
    names
}

/// Makes a file with a name as it is written, scans its folder, removes
/// the file again by the same literal path, and returns what the scan
/// said.
fn scan_a_file_named(name: &str) -> ScanReport {
    let dir = tempfile::tempdir().unwrap();
    let path = literal(&dir.path().join(name));
    fs::write(&path, THREAT).unwrap();
    // The file is there, under this very name.
    let listed: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(listed, [name]);
    let report = scan(dir.path());
    let names = found(&report);
    fs::remove_file(&path).unwrap();
    assert_eq!(names, [name]);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    report
}

#[test]
fn a_file_with_an_ordinary_name_is_found_and_shown_in_the_ordinary_form() {
    let report = scan_a_file_named(ORDINARY);
    assert!(!warden_path::is_literal(&report.detections[0].path));
}

#[test]
fn a_file_named_like_the_null_device_is_found() {
    let report = scan_a_file_named("NUL");
    // The ordinary form of this path names the device.
    assert!(warden_path::is_literal(&report.detections[0].path));
    assert_eq!(report.stats.bytes_scanned, THREAT.len() as u64);
}

#[test]
fn a_file_named_like_a_device_with_an_extension_is_found() {
    scan_a_file_named("aux.exe");
}

#[test]
fn a_file_named_like_a_serial_port_is_found() {
    scan_a_file_named("COM1");
}

#[test]
fn a_file_whose_name_ends_in_a_dot_is_found() {
    let report = scan_a_file_named("invoice.exe.");
    assert!(warden_path::is_literal(&report.detections[0].path));
}

#[test]
fn a_file_whose_name_ends_in_a_space_is_found() {
    let report = scan_a_file_named("invoice.exe ");
    assert!(warden_path::is_literal(&report.detections[0].path));
}

#[test]
fn a_file_in_a_folder_whose_name_ends_in_a_dot_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let folder = literal(&dir.path().join("folder."));
    fs::create_dir(&folder).unwrap();
    let file = folder.join("inside.bin");
    fs::write(&file, THREAT).unwrap();
    let report = scan(dir.path());
    let names = found(&report);
    fs::remove_file(&file).unwrap();
    fs::remove_dir(&folder).unwrap();
    assert_eq!(names, ["inside.bin"]);
    // The file's own name is ordinary. Its folder's is not, so the path
    // as a whole stays in the form that is taken as written.
    assert!(warden_path::is_literal(&report.detections[0].path));
    assert_eq!(report.stats.folders_skipped, 0);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
}

#[test]
fn a_file_next_to_its_namesake_without_the_dot_is_not_taken_for_it() {
    // Two files: a clean one, and one with the same name and a dot at
    // its end. Opened by its ordinary path, the second is the first.
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("setup.exe"), b"a clean file").unwrap();
    let dotted = literal(&dir.path().join("setup.exe."));
    fs::write(&dotted, THREAT).unwrap();
    let report = scan(dir.path());
    let names = found(&report);
    fs::remove_file(&dotted).unwrap();
    assert_eq!(report.stats.files_scanned, 2);
    assert_eq!(
        report.stats.bytes_scanned,
        (THREAT.len() + b"a clean file".len()) as u64
    );
    assert_eq!(names, ["setup.exe."]);
}

/// A folder with all of the names in it, a clean namesake, and a folder
/// with an odd name of its own. Returns the folder and what removes the
/// files again.
fn a_folder_of_them() -> (tempfile::TempDir, impl FnOnce()) {
    let dir = tempfile::tempdir().unwrap();
    let root = literal(dir.path());
    fs::write(root.join("setup.exe"), b"a clean file").unwrap();
    for name in ODD.iter().chain([&ORDINARY]) {
        fs::write(root.join(name), THREAT).unwrap();
    }
    let folder = root.join("folder.");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("inside.bin"), THREAT).unwrap();
    let clear = move || {
        fs::remove_file(folder.join("inside.bin")).unwrap();
        fs::remove_dir(&folder).unwrap();
        for name in ODD.iter().chain([&ORDINARY]) {
            fs::remove_file(root.join(name)).unwrap();
        }
    };
    (dir, clear)
}

fn all_of_them() -> Vec<String> {
    let mut names: Vec<String> = ODD.iter().map(|&name| name.to_owned()).collect();
    names.push(ORDINARY.to_owned());
    names.push("inside.bin".to_owned());
    names.sort();
    names
}

#[test]
fn a_folder_shows_every_one_of_them_however_its_own_path_is_written() {
    let (dir, clear) = a_folder_of_them();
    let ordinary = scan(dir.path());
    let literally = scan(&literal(dir.path()));
    let (by_ordinary, by_literal) = (found(&ordinary), found(&literally));
    clear();

    assert_eq!(by_ordinary, all_of_them());
    assert_eq!(by_literal, all_of_them());
    for report in [&ordinary, &literally] {
        assert_eq!(report.stats.files_scanned, 9);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        // The folder that was scanned is named the ordinary way, whichever
        // way it was given, and so is every file with an ordinary name.
        assert_eq!(report.roots, [dir.path().to_path_buf()]);
    }
    // The same paths, to the letter, from both.
    let paths = |report: &ScanReport| -> Vec<PathBuf> {
        report
            .detections
            .iter()
            .map(|detection| detection.path.clone())
            .collect()
    };
    assert_eq!(paths(&ordinary), paths(&literally));
    let ordinary_ones: Vec<&PathBuf> = ordinary
        .detections
        .iter()
        .map(|detection| &detection.path)
        .filter(|path| !warden_path::is_literal(path))
        .collect();
    assert_eq!(ordinary_ones, [&dir.path().join(ORDINARY)]);
}

#[test]
fn an_exclusion_names_one_file_and_not_its_namesake() {
    // Leaving out "setup.exe" must not leave out "setup.exe.", which is
    // the file that hides behind it, and the other way round.
    let dir = tempfile::tempdir().unwrap();
    let clean = dir.path().join("setup.exe");
    let dotted = dir.path().join("setup.exe.");
    fs::write(&clean, b"a clean file").unwrap();
    fs::write(literal(&dotted), THREAT).unwrap();

    let without_the_clean_one = scan_with(&scanner_that_leaves_out(vec![clean]), dir.path());
    let found_then = found(&without_the_clean_one);
    let without_the_dotted_one =
        scan_with(&scanner_that_leaves_out(vec![dotted.clone()]), dir.path());
    fs::remove_file(literal(&dotted)).unwrap();

    assert_eq!(found_then, ["setup.exe."]);
    assert_eq!(without_the_clean_one.stats.excluded, 1);
    assert_eq!(without_the_clean_one.stats.files_scanned, 1);

    assert!(without_the_dotted_one.detections.is_empty());
    assert_eq!(without_the_dotted_one.stats.excluded, 1);
    assert_eq!(without_the_dotted_one.stats.files_scanned, 1);
    assert_eq!(
        without_the_dotted_one.stats.bytes_scanned,
        b"a clean file".len() as u64
    );
}

#[test]
fn a_path_that_was_typed_is_read_as_it_is_written_too() {
    // Given the file itself and not its folder: the name with the dot is
    // the file with the dot.
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("setup.exe"), b"a clean file").unwrap();
    let dotted = dir.path().join("setup.exe.");
    fs::write(literal(&dotted), THREAT).unwrap();
    let report = scan(&dotted);
    let names = found(&report);
    fs::remove_file(literal(&dotted)).unwrap();
    assert_eq!(names, ["setup.exe."]);
    assert_eq!(report.stats.files_scanned, 1);
}

#[test]
fn a_device_is_not_a_place_to_scan() {
    let error = scanner_that_leaves_out(Vec::new())
        .scan(
            &[PathBuf::from(r"\\.\NUL")],
            &mut NoObserver,
            &CancelToken::new(),
        )
        .unwrap_err();
    println!("{error}");
}
