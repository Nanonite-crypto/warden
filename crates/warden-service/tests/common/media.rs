//! Media that Windows makes for a test: a small disk in a file with a
//! file system of the test's choosing, and the image of a disc.
//!
//! A stick is seldom the file system of a Windows disk, and a disc can
//! only be read. No runner has either, so the tests that are about them
//! have Windows make a disk in a file, and an image of a disc, under a
//! letter of its own, and take it away again. That changes the machine
//! for the length of a test, so those tests run only where
//! `WARDEN_DISK_TESTS` says in as many words that the machine may be
//! changed: on the machines of the continuous integration, and in a
//! virtual machine.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::second;

/// Whether this machine may be given a disk for the length of a test.
pub fn may_be_changed() -> bool {
    std::env::var("WARDEN_DISK_TESTS").is_ok_and(|value| value == second::MAY_BE_CHANGED)
}

/// Runs a tool of Windows, and returns whether it said that it
/// succeeded, with what it printed.
pub fn tool(program: &str, arguments: &[&str]) -> (bool, String) {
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
pub fn written_out(folder: &Path) -> PathBuf {
    let whole = fs::canonicalize(folder).unwrap();
    let text = whole.to_str().unwrap();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text))
}

/// Runs `diskpart` with the lines of `script`.
pub fn diskpart(folder: &Path, name: &str, script: &str) -> (bool, String) {
    let file = folder.join(name);
    fs::write(&file, script).unwrap();
    tool("diskpart", &["/s", file.to_str().unwrap()])
}

/// A small disk in a file with the file system that is named, under a
/// letter of its own, for as long as this value lives.
pub struct Disk {
    folder: PathBuf,
    file: PathBuf,
    pub letter: char,
    /// Whether it was taken away, and seen to be gone.
    gone: bool,
}

impl Disk {
    pub fn make(folder: &Path, file_system: &str) -> Self {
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

    pub fn top(&self) -> PathBuf {
        PathBuf::from(format!(r"{}:\", self.letter))
    }

    /// Takes the disk away, and looks whether it is gone.
    ///
    /// # Errors
    ///
    /// What the tool said, if it did not say that it went or the disk
    /// is still there under its letter.
    pub fn take_away(&mut self) -> Result<(), String> {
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
pub const MAKE_A_DISC: &str = r#"param([string]$From, [string]$Image, [int]$Systems)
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
pub struct Disc {
    image: PathBuf,
    pub letter: char,
    /// What Windows calls its file system.
    pub called: String,
    /// Whether it was taken away, and seen to be gone.
    gone: bool,
}

impl Disc {
    /// `systems` is the number that Windows' own part has for the file
    /// systems to lay out: 4 is UDF, and 3 is the file system of a CD
    /// with the longer names that Windows reads beside it.
    pub fn make(folder: &Path, from: &Path, name: &str, systems: u32) -> Self {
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

    pub fn top(&self) -> PathBuf {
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
    pub fn take_away(&mut self) -> Result<(), String> {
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
