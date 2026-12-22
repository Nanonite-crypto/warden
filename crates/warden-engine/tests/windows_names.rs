//! Names that Windows reads as something else than they say.
//!
//! Windows drops a dot or a space from the end of a name, and takes `NUL`
//! in any folder for the device that swallows what is written to it. A
//! path that begins with `\\?\` is taken as it is written, so a program
//! can make a file with such a name, and a program that then opens the
//! file by its ordinary path gets something else: another file, nothing,
//! or the device.
//!
//! These tests make such files, with harmless bytes that a throwaway
//! database names, and say what a scan of their folder sees. The last one
//! scans the folder by its path in the `\\?\` form, which is what a fix
//! would do for every scan: it says whether that is enough.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use warden_engine::{CancelToken, HashDetector, NoObserver, ScanReport, Scanner};
use warden_sigdb::{Category, SigDb, SigDbBuilder};

/// The harmless bytes that the test database calls a threat.
const THREAT: &[u8] = b"harmless bytes with a name that Windows reads as something else";

fn scanner() -> Scanner {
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
        .build()
}

/// The path in the form that Windows takes as it is written.
fn literal(path: &Path) -> PathBuf {
    PathBuf::from(format!(r"\\?\{}", path.display()))
}

fn scan(dir: &Path) -> ScanReport {
    let report = scanner()
        .scan(&[dir.to_path_buf()], &mut NoObserver, &CancelToken::new())
        .unwrap();
    println!(
        "scanned {} files and {} bytes, {} detections, {} files and {} folders skipped: {:?}",
        report.stats.files_scanned,
        report.stats.bytes_scanned,
        report.stats.detections,
        report.stats.files_skipped,
        report.stats.folders_skipped,
        report
            .skipped
            .iter()
            .map(|skipped| format!("{} ({})", skipped.reason.as_str(), skipped.detail))
            .collect::<Vec<_>>()
    );
    report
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
    fs::remove_file(&path).unwrap();
    report
}

#[test]
fn a_file_with_an_ordinary_name_is_found() {
    let report = scan_a_file_named("ordinary.bin");
    assert_eq!(report.detections.len(), 1);
}

#[test]
fn a_file_named_like_the_null_device_is_found() {
    let report = scan_a_file_named("NUL");
    assert_eq!(report.detections.len(), 1);
}

#[test]
fn a_file_named_like_a_device_with_an_extension_is_found() {
    let report = scan_a_file_named("aux.exe");
    assert_eq!(report.detections.len(), 1);
}

#[test]
fn a_file_named_like_a_serial_port_is_found() {
    let report = scan_a_file_named("COM1");
    assert_eq!(report.detections.len(), 1);
}

#[test]
fn a_file_whose_name_ends_in_a_dot_is_found() {
    let report = scan_a_file_named("invoice.exe.");
    assert_eq!(report.detections.len(), 1);
}

#[test]
fn a_file_whose_name_ends_in_a_space_is_found() {
    let report = scan_a_file_named("invoice.exe ");
    assert_eq!(report.detections.len(), 1);
}

#[test]
fn a_file_in_a_folder_whose_name_ends_in_a_dot_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let folder = literal(&dir.path().join("folder."));
    fs::create_dir(&folder).unwrap();
    let file = folder.join("inside.bin");
    fs::write(&file, THREAT).unwrap();
    let report = scan(dir.path());
    fs::remove_file(&file).unwrap();
    fs::remove_dir(&folder).unwrap();
    assert_eq!(report.detections.len(), 1);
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
    fs::remove_file(&dotted).unwrap();
    assert_eq!(report.stats.files_scanned, 2);
    assert_eq!(report.detections.len(), 1);
}

#[test]
fn scanned_by_its_literal_path_a_folder_shows_every_one_of_them() {
    // All of the names above in one folder, and the folder given to the
    // scan in the form that Windows takes as it is written.
    let dir = tempfile::tempdir().unwrap();
    let root = literal(dir.path());
    fs::write(root.join("setup.exe"), b"a clean file").unwrap();
    let threats = [
        "COM1",
        "NUL",
        "aux.exe",
        "invoice.exe ",
        "invoice.exe.",
        "ordinary.bin",
        "setup.exe.",
    ];
    for name in threats {
        fs::write(root.join(name), THREAT).unwrap();
    }
    let folder = root.join("folder.");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("inside.bin"), THREAT).unwrap();

    let report = scan(&root);
    let mut found: Vec<String> = report
        .detections
        .iter()
        .map(|detection| {
            detection
                .path
                .strip_prefix(&root)
                .unwrap_or(&detection.path)
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    found.sort();
    println!("found as threats: {found:?}");

    fs::remove_file(folder.join("inside.bin")).unwrap();
    fs::remove_dir(&folder).unwrap();
    for name in threats {
        fs::remove_file(root.join(name)).unwrap();
    }

    let mut expected: Vec<String> = threats.iter().map(|&name| name.to_owned()).collect();
    expected.push(r"folder.\inside.bin".to_owned());
    expected.sort();
    assert_eq!(found, expected);
    assert_eq!(report.stats.files_scanned, 9);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
}
