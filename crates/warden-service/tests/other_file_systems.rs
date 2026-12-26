//! A scan through the service on the file systems of a stick and of a
//! disc.
//!
//! Every scan through the service walks on what is open: it opens the
//! path that its caller named, asks what was opened, and goes on from
//! there by one name at a time. "What was opened" is asked with a
//! question that the file system of a Windows disk answers, and that
//! four others do not answer at all: FAT32 and exFAT, which sticks and
//! cards have, and UDF and the file system of a CD, which a disc has
//! and the image of one that somebody opens with a double click.
//! Until this test, no test had a medium of those kinds, and the
//! service refused every scan on one: "what was opened does not say
//! whether it is a folder or a file". A trial for the quarantine found
//! it, on a disk that it had made for another question.
//!
//! So this test has Windows make such media, with its own tools: two
//! small disks in files, and two images of a disc, which Windows shows
//! in a drive. It scans on each through the service in memory, asks
//! the service to leave a folder there out of its scans, which the
//! service has to refuse, and takes the media away again.
//!
//! A disk or a disc that appears under a letter of its own changes the
//! machine for as long as the test runs, and the tools need an
//! administrator. So the test runs only where the variable
//! `WARDEN_DISK_TESTS` says in as many words that the machine may be
//! changed: on CI's runner. On the author's desktop nothing sets it.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use warden_engine::{CancelToken, NoObserver, ScanReport};
use warden_ipc::{ClientError, ErrorCode};
use warden_service::Config;

use common::{
    administrator, caller, caller_from, folder, scanner, second, server, server_keeping, text, tree,
};

/// Whether this machine may be given a disk for the length of a test.
fn may_be_changed() -> bool {
    std::env::var("WARDEN_DISK_TESTS").is_ok_and(|value| value == second::MAY_BE_CHANGED)
}

/// Runs a tool of Windows, and returns whether it said that it
/// succeeded, with what it printed.
fn tool(program: &str, arguments: &[&str]) -> (bool, String) {
    let output = Command::new(program).args(arguments).output().unwrap();
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

/// A folder's path as Windows writes it out, every name in full. The
/// folder for temporary files is told to a program with a short name
/// in it on some machines, and the tool that makes disks takes such a
/// path when it makes a disk and does not know the disk by it again
/// when it is to take it away: "The virtual disk is already detached",
/// and the disk stays. The first runs of this test left a disk
/// attached like that, and said nothing.
fn written_out(folder: &Path) -> PathBuf {
    let whole = fs::canonicalize(folder).unwrap();
    let text = whole.to_str().unwrap();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text))
}

/// Runs `diskpart` with the lines of `script`.
fn diskpart(folder: &Path, name: &str, script: &str) -> (bool, String) {
    let file = folder.join(name);
    fs::write(&file, script).unwrap();
    tool("diskpart", &["/s", file.to_str().unwrap()])
}

/// A small disk in a file with the file system that is named, under a
/// letter of its own, for as long as this value lives.
struct Disk {
    folder: PathBuf,
    file: PathBuf,
    letter: char,
    /// Whether it was taken away, and seen to be gone.
    gone: bool,
}

impl Disk {
    fn make(folder: &Path, file_system: &str) -> Self {
        let disk = Self {
            folder: folder.to_path_buf(),
            file: folder.join(format!("disk-{file_system}.vhd")),
            letter: second::free_letter(),
            gone: false,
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
            made && disk.top().exists(),
            "a disk with {file_system} could not be made: {said}"
        );
        disk
    }

    fn top(&self) -> PathBuf {
        PathBuf::from(format!(r"{}:\", self.letter))
    }

    /// Takes the disk away, and looks whether it is gone.
    ///
    /// # Errors
    ///
    /// What the tool said, if it did not say that it went or the disk
    /// is still there under its letter.
    fn take_away(&mut self) -> Result<(), String> {
        if self.gone {
            return Ok(());
        }
        let (went, said) = diskpart(
            &self.folder,
            "take-away.txt",
            &format!(
                "select vdisk file=\"{}\"\r\ndetach vdisk\r\n",
                self.file.display()
            ),
        );
        if !went || self.top().exists() {
            return Err(said);
        }
        self.gone = true;
        let _ = fs::remove_file(&self.file);
        Ok(())
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        // The way out of a test that failed. One that went well has
        // taken its disk away itself, and seen that it was gone.
        let _ = self.take_away();
    }
}

/// What makes the image of a disc from a folder and has Windows show it
/// in a drive. Windows has the parts for both: one that lays out the
/// file system of a disc, and one that shows an image as a disc. The
/// first hands its result over in a form that a script cannot read by
/// itself, so a few lines are compiled for that. The last two lines
/// say under which letter the disc is, and what Windows calls its file
/// system.
const MAKE_A_DISC: &str = r#"param([string]$From, [string]$Image, [int]$Systems)
$ErrorActionPreference = 'Stop'
$parameters = New-Object System.CodeDom.Compiler.CompilerParameters
$parameters.CompilerOptions = '/unsafe'
Add-Type -CompilerParameters $parameters -TypeDefinition @'
public class WardenTestImage {
    public unsafe static void Write(string path, object stream, int blockSize, int totalBlocks) {
        int read = 0;
        byte[] buffer = new byte[blockSize];
        System.IntPtr count = (System.IntPtr)(&read);
        System.IO.FileStream file = System.IO.File.OpenWrite(path);
        System.Runtime.InteropServices.ComTypes.IStream from =
            stream as System.Runtime.InteropServices.ComTypes.IStream;
        while (totalBlocks-- > 0) {
            from.Read(buffer, blockSize, count);
            file.Write(buffer, 0, read);
        }
        file.Flush();
        file.Close();
    }
}
'@
$layout = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$layout.FileSystemsToCreate = $Systems
$layout.VolumeName = 'WTEST'
$layout.Root.AddTree($From, $false)
$result = $layout.CreateResultImage()
[WardenTestImage]::Write($Image, $result.ImageStream, $result.BlockSize, $result.TotalBlocks)
$shown = Mount-DiskImage -ImagePath $Image -PassThru
$letter = ($shown | Get-Volume).DriveLetter
Write-Output "LETTER=$letter"
$drive = New-Object System.IO.DriveInfo ("$letter" + ':\')
Write-Output "CALLED=$($drive.DriveFormat)"
"#;

/// The image of a disc that Windows shows in a drive, for as long as
/// this value lives.
struct Disc {
    image: PathBuf,
    letter: char,
    /// What Windows calls its file system.
    called: String,
    /// Whether it was taken away, and seen to be gone.
    gone: bool,
}

impl Disc {
    /// `systems` is the number that Windows' own part has for the file
    /// systems to lay out: 4 is UDF, and 3 is the file system of a CD
    /// with the longer names that Windows reads beside it.
    fn make(folder: &Path, from: &Path, name: &str, systems: u32) -> Self {
        let script = folder.join("make-a-disc.ps1");
        fs::write(&script, MAKE_A_DISC.replace('\n', "\r\n")).unwrap();
        // From here on the image is taken away when this value goes,
        // however far the making came.
        let mut disc = Self {
            image: folder.join(format!("disc-{name}.iso")),
            letter: '?',
            called: String::new(),
            gone: false,
        };
        let (made, said) = tool(
            "powershell",
            &[
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                script.to_str().unwrap(),
                "-From",
                from.to_str().unwrap(),
                "-Image",
                disc.image.to_str().unwrap(),
                "-Systems",
                &systems.to_string(),
            ],
        );
        let answer = |word: &str| {
            said.lines()
                .find_map(|line| line.trim().strip_prefix(word))
                .map(str::to_owned)
        };
        let letter = answer("LETTER=").and_then(|letter| letter.chars().next());
        assert!(
            made && letter.is_some_and(|letter| letter.is_ascii_alphabetic()),
            "the image of a disc with {name} could not be made or shown: {said}"
        );
        disc.letter = letter.unwrap();
        disc.called = answer("CALLED=").unwrap_or_default();
        disc
    }

    fn top(&self) -> PathBuf {
        PathBuf::from(format!(r"{}:\", self.letter))
    }
}

impl Disc {
    /// Takes the disc out of its drive, and looks whether it is gone.
    ///
    /// # Errors
    ///
    /// What the tool said, if it did not say that it went or the disc
    /// is still there under its letter.
    fn take_away(&mut self) -> Result<(), String> {
        if self.gone {
            return Ok(());
        }
        let (went, said) = tool(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                &format!(
                    "Dismount-DiskImage -ImagePath '{}' | Out-Null",
                    self.image.display()
                ),
            ],
        );
        if !went || (self.letter != '?' && self.top().exists()) {
            return Err(said);
        }
        self.gone = true;
        let _ = fs::remove_file(&self.image);
        Ok(())
    }
}

impl Drop for Disc {
    fn drop(&mut self) {
        // As for a disk: the way out of a test that failed.
        let _ = self.take_away();
    }
}

/// The scans of one medium, through the service in memory. Below `top`
/// there is a folder `scanned`, with 30 clean files in one folder and 4
/// files that the signatures name in another. `more` says whether
/// Windows may have put files of its own on the medium.
fn scans(medium: &str, top: &Path, more: bool, links: &Path) {
    let root = top.join("scanned");
    let server = server(scanner(), Config::default());
    let (mut client, service) = caller(&server);

    // A folder as the start. The start, each folder and each file is
    // asked what it is.
    let result = client
        .scan(vec![text(&root)], &mut |_| {})
        .unwrap_or_else(|refused| panic!("a scan on {medium} was refused: {refused}"));
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    println!(
        "on {medium}, a folder as the start: {} files scanned, {} detected, {} files and {} folders skipped",
        report.stats.files_scanned,
        report.stats.detections,
        report.stats.files_skipped,
        report.stats.folders_skipped
    );
    assert_eq!(report.stats.files_scanned, 34, "on {medium}");
    assert_eq!(report.stats.detections, 4, "on {medium}");
    assert_eq!(report.stats.files_skipped, 0, "on {medium}");
    assert_eq!(report.stats.folders_skipped, 0, "on {medium}");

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
        "on {medium}, the walk by paths and the walk on what is open"
    );

    // The top of the medium as the start, which is what somebody asks
    // for who has put a stick in. On a disk Windows keeps a folder of
    // its own at the top, so there may be more files than the test
    // made. On a disc there is what was put on it.
    let whole = client
        .scan(vec![text(top)], &mut |_| {})
        .unwrap_or_else(|refused| panic!("a scan from the top of {medium} was refused: {refused}"));
    let whole: ScanReport = serde_json::from_value(whole.report).unwrap();
    println!(
        "on {medium}, the top as the start: {} files scanned, {} detected, {} files and {} folders skipped",
        whole.stats.files_scanned,
        whole.stats.detections,
        whole.stats.files_skipped,
        whole.stats.folders_skipped
    );
    assert_eq!(whole.stats.detections, 4, "the top of {medium}");
    if more {
        assert!(
            whole.stats.files_scanned >= 34,
            "the top of {medium}: {}",
            whole.stats.files_scanned
        );
    } else {
        assert_eq!(whole.stats.files_scanned, 34, "the top of {medium}");
    }

    // A start that is a file, and no folder.
    let one = root.join("found").join("00000.bin");
    let alone = client
        .scan(vec![text(&one)], &mut |_| {})
        .unwrap_or_else(|refused| panic!("a scan of one file on {medium} was refused: {refused}"));
    let alone: ScanReport = serde_json::from_value(alone.report).unwrap();
    println!(
        "on {medium}, one file as the start: {} scanned, {} detected",
        alone.stats.files_scanned, alone.stats.detections
    );
    assert_eq!(
        (alone.stats.files_scanned, alone.stats.detections),
        (1, 1),
        "one file on {medium}"
    );

    // And what has to stay as it was. A link can lead to a disk as a
    // whole, which is neither a folder nor a file, and no scan starts
    // at one: nothing is read through such an opening. On the disk of
    // Windows it is the question which these file systems do not
    // answer that says so. Here the answer has to come from the
    // second question, so it is tried here as well. The link is made
    // where the file system has links.
    let letter: String = top.to_string_lossy().chars().take(2).collect();
    let link = links.join(format!(
        "to-the-whole-of-{}",
        medium.replace([' ', ','], "-")
    ));
    let made = std::os::windows::fs::symlink_file(format!(r"\\.\{letter}"), &link);
    assert!(made.is_ok(), "the link could not be made: {made:?}");
    let through_the_link = client.scan(vec![text(&link)], &mut |_| {});
    println!(
        "on {medium}, a link that leads to it as a whole, as the start: {}",
        match &through_the_link {
            Ok(_) => "a report".to_owned(),
            Err(refused) => format!("refused: {refused}"),
        }
    );
    let Err(refused) = through_the_link else {
        panic!("{medium} as a whole was scanned as if it were a file");
    };
    assert_eq!(refused.code(), Some(ErrorCode::NotFound), "{refused}");

    drop(client);
    service.join().unwrap();
}

/// The list of folders that scans leave out, asked to take a folder on
/// the medium. An entry of the list means one folder, by a number that
/// stays with it, and none of these file systems gives a folder one.
/// So the folder has to be refused, in the sentence `said`, which names
/// the file system as Windows calls it, and scanned as before. The two
/// of a disk say that they have no such number. The two of a disc say
/// that they have one and do not answer when they are asked for it.
fn the_list_does_not_take_it(medium: &str, top: &Path, said: &str) {
    let (_keep, state) = folder();
    let (server, _log) = server_keeping(scanner(), Config::installed(), &state);
    let (mut admin, service) = caller_from(&server, administrator("S-1-5-21-7-7-7-500"));
    let found = top.join("scanned").join("found");

    match admin.exclude(text(&found)) {
        Err(ClientError::Service { code, message }) => {
            println!(
                "on {medium}, a folder named to the list of what scans leave out: refused: {message}"
            );
            assert_eq!(code, ErrorCode::BadRequest, "{message}");
            assert!(
                message.contains(&format!(
                    "cannot be left out: {said}, so another folder that is put in its place \
                     could not be told from it"
                )),
                "{message}"
            );
        }
        Err(other) => panic!("on {medium}, not a refusal by the service: {other}"),
        Ok(answer) => panic!("on {medium}, the folder was taken: {:?}", answer.folders),
    }
    // Nothing is in the list, and the folder is read like any other.
    assert!(
        admin.exclusions().unwrap().folders.is_empty(),
        "on {medium}"
    );
    let result = admin
        .scan(vec![text(&top.join("scanned"))], &mut |_| {})
        .unwrap();
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.detections, 4, "on {medium}");
    assert!(
        report.left_out.is_empty(),
        "on {medium}: {:?}",
        report.left_out
    );

    drop(admin);
    service.join().unwrap();
}

// One test, and not one for each medium: the tests of one file run at
// the same time, and two that make disks would get in each other's way.
#[test]
fn a_scan_through_the_service_goes_through_on_a_stick_and_on_a_disc() {
    if !may_be_changed() {
        println!("not run here: WARDEN_DISK_TESTS does not say that this machine may be changed");
        return;
    }
    let (_keep, dir) = folder();
    let dir = written_out(&dir);

    // The two file systems that sticks and cards have.
    for file_system in ["fat32", "exfat"] {
        let mut disk = Disk::make(&dir, file_system);
        tree(&disk.top().join("scanned"), 30, 4);
        scans(
            &format!("a disk with {file_system}"),
            &disk.top(),
            true,
            &dir,
        );
        let called = if file_system == "fat32" {
            "FAT32"
        } else {
            "exFAT"
        };
        the_list_does_not_take_it(
            &format!("a disk with {file_system}"),
            &disk.top(),
            &format!("its file system ({called}) gives a folder no number that stays with it"),
        );
        // Taken away, and seen to be gone: a disk that stayed would be
        // there under its letter for whatever comes next, and the test
        // would have changed the machine for longer than it says.
        if let Err(said) = disk.take_away() {
            panic!("the disk with {file_system} could not be taken away: {said}");
        }
    }

    // The two that a disc has. Nothing can be written on a disc, so
    // the tree is made before, and the image from it.
    let for_a_disc = dir.join("for-a-disc");
    tree(&for_a_disc.join("scanned"), 30, 4);
    for (name, systems, called) in [("udf", 4, "UDF"), ("cdfs", 3, "CDFS")] {
        let mut disc = Disc::make(&dir, &for_a_disc, name, systems);
        println!(
            "the image of a disc, laid out as {name}: Windows shows it as {} and calls its file system {}",
            disc.top().display(),
            disc.called
        );
        // That the two images are read by two different parts of
        // Windows is what the test is for.
        assert_eq!(disc.called, called, "the image laid out as {name}");
        scans(&format!("a disc with {called}"), &disc.top(), false, &dir);
        the_list_does_not_take_it(
            &format!("a disc with {called}"),
            &disc.top(),
            &format!("its file system ({called}) does not say which number a folder has"),
        );
        if let Err(said) = disc.take_away() {
            panic!("the disc with {called} could not be taken out of its drive: {said}");
        }
    }
}
