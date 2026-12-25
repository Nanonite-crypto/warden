//! A scan through the service on the file systems that a stick has.
//!
//! Every scan through the service walks on what is open: it opens the
//! path that its caller named, asks what was opened, and goes on from
//! there by one name at a time. "What was opened" is asked with a
//! question that the file system of a Windows disk answers and that
//! FAT32 and exFAT do not answer at all. Until this test, no test had a
//! disk of that kind, and the service refused every scan on one: "what
//! was opened does not say whether it is a folder or a file". A trial
//! for the quarantine found it, on a disk that it had made for
//! another question.
//!
//! So this test makes such a disk, small and in a file, with a tool of
//! Windows, scans on it through the service in memory, and takes the
//! disk away again. A disk that appears under a letter of its own
//! changes the machine for as long as the test runs, and the tool
//! needs an administrator, so the test runs only where the variable
//! `WARDEN_DISK_TESTS` says in as many words that the machine may be
//! changed: on CI's runner. On the author's desktop nothing sets it.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use warden_engine::{CancelToken, NoObserver, ScanReport};
use warden_ipc::ErrorCode;
use warden_service::Config;

use common::{caller, folder, scanner, second, server, text, tree};

/// Whether this machine may be given a disk for the length of a test.
fn may_be_changed() -> bool {
    std::env::var("WARDEN_DISK_TESTS").is_ok_and(|value| value == second::MAY_BE_CHANGED)
}

/// Runs `diskpart` with the lines of `script`, and returns whether it
/// said that it succeeded, with what it printed.
fn diskpart(folder: &Path, name: &str, script: &str) -> (bool, String) {
    let file = folder.join(name);
    fs::write(&file, script).unwrap();
    let output = Command::new("diskpart")
        .arg("/s")
        .arg(&file)
        .output()
        .unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// A small disk in a file with the file system that is named, under a
/// letter of its own, for as long as this value lives.
struct Disk {
    folder: PathBuf,
    file: PathBuf,
    letter: char,
}

impl Disk {
    fn make(folder: &Path, file_system: &str) -> Self {
        let disk = Self {
            folder: folder.to_path_buf(),
            file: folder.join(format!("disk-{file_system}.vhd")),
            letter: second::free_letter(),
        };
        // A disk that was just made has no table of partitions yet.
        let (made, said) = diskpart(
            folder,
            &format!("make-{file_system}.txt"),
            &format!(
                "create vdisk file=\"{}\" maximum=300 type=expandable\r\nattach vdisk\r\nconvert mbr\r\ncreate partition primary\r\nformat fs={file_system} quick label=WTEST\r\nassign letter={}\r\n",
                disk.file.display(),
                disk.letter
            ),
        );
        assert!(
            made && disk.root().exists(),
            "a disk with {file_system} could not be made: {said}"
        );
        disk
    }

    fn root(&self) -> PathBuf {
        PathBuf::from(format!(r"{}:\", self.letter))
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = diskpart(
            &self.folder,
            "take-away.txt",
            &format!(
                "select vdisk file=\"{}\"\r\ndetach vdisk\r\n",
                self.file.display()
            ),
        );
        let _ = fs::remove_file(&self.file);
    }
}

#[test]
fn a_scan_through_the_service_goes_through_on_the_file_systems_of_a_stick() {
    if !may_be_changed() {
        println!("not run here: WARDEN_DISK_TESTS does not say that this machine may be changed");
        return;
    }
    let (_keep, dir) = folder();
    for file_system in ["fat32", "exfat"] {
        let disk = Disk::make(&dir, file_system);
        // Folders below the start, and files in them: the start, each
        // folder and each file is asked what it is.
        let root = disk.root().join("scanned").join("tree");
        tree(&root, 30, 4);

        let server = server(scanner(), Config::default());
        let (mut client, service) = caller(&server);
        let result = client
            .scan(vec![text(&root)], &mut |_| {})
            .unwrap_or_else(|refused| panic!("a scan on {file_system} was refused: {refused}"));
        let report: ScanReport = serde_json::from_value(result.report).unwrap();
        println!(
            "on {file_system}, a folder as the start: {} files scanned, {} detected, {} files and {} folders skipped",
            report.stats.files_scanned,
            report.stats.detections,
            report.stats.files_skipped,
            report.stats.folders_skipped
        );
        assert_eq!(report.stats.files_scanned, 34, "on {file_system}");
        assert_eq!(report.stats.detections, 4, "on {file_system}");
        assert_eq!(report.stats.files_skipped, 0, "on {file_system}");
        assert_eq!(report.stats.folders_skipped, 0, "on {file_system}");

        // The walk by paths, which `warden scan` makes, finds the same
        // there.
        let by_paths = scanner()
            .scan(
                std::slice::from_ref(&root),
                &mut NoObserver,
                &CancelToken::new(),
            )
            .unwrap();
        assert_eq!(
            (by_paths.stats.files_scanned, by_paths.stats.detections),
            (report.stats.files_scanned, report.stats.detections),
            "on {file_system}, the walk by paths and the walk on what is open"
        );

        // A start at the top of the disk itself, which is what somebody
        // asks for who has put a stick in. Windows keeps a folder of
        // its own at the top of a disk, so there may be more files
        // than the test made.
        let whole = client
            .scan(vec![text(&disk.root())], &mut |_| {})
            .unwrap_or_else(|refused| {
                panic!("a scan from the top of the disk with {file_system} was refused: {refused}")
            });
        let whole: ScanReport = serde_json::from_value(whole.report).unwrap();
        println!(
            "on {file_system}, the top of the disk as the start: {} files scanned, {} detected, {} files and {} folders skipped",
            whole.stats.files_scanned,
            whole.stats.detections,
            whole.stats.files_skipped,
            whole.stats.folders_skipped
        );
        assert_eq!(whole.stats.detections, 4, "the top of {file_system}");
        assert!(
            whole.stats.files_scanned >= 34,
            "the top of {file_system}: {}",
            whole.stats.files_scanned
        );

        // A start that is a file, and no folder.
        let one = root.join("found").join("00000.bin");
        let alone = client
            .scan(vec![text(&one)], &mut |_| {})
            .unwrap_or_else(|refused| {
                panic!("a scan of one file on {file_system} was refused: {refused}")
            });
        let alone: ScanReport = serde_json::from_value(alone.report).unwrap();
        println!(
            "on {file_system}, one file as the start: {} scanned, {} detected",
            alone.stats.files_scanned, alone.stats.detections
        );
        assert_eq!(
            (alone.stats.files_scanned, alone.stats.detections),
            (1, 1),
            "one file on {file_system}"
        );

        // And what has to stay as it was. A link can lead to a disk as
        // a whole, which is neither a folder nor a file, and no scan
        // starts at one: nothing is read through such an opening. On
        // the disk of Windows it is the question which these file
        // systems do not answer that says so. Here the answer has to
        // come from the second question, so it is tried here as well.
        let link = dir.join(format!("to the whole disk with {file_system}"));
        let made = std::os::windows::fs::symlink_file(format!(r"\\.\{}:", disk.letter), &link);
        assert!(made.is_ok(), "the link could not be made: {made:?}");
        let through_the_link = client.scan(vec![text(&link)], &mut |_| {});
        println!(
            "on {file_system}, a link that leads to the disk as a whole, as the start: {}",
            match &through_the_link {
                Ok(_) => "a report".to_owned(),
                Err(refused) => format!("refused: {refused}"),
            }
        );
        let Err(refused) = through_the_link else {
            panic!("a whole disk with {file_system} was scanned as if it were a file");
        };
        assert_eq!(refused.code(), Some(ErrorCode::NotFound), "{refused}");

        drop(client);
        service.join().unwrap();
        drop(disk);
    }
}
