//! The seam for leaving files out of a scan by where they really are.
//!
//! A path says how something was reached, and that is not where it is.
//! A link leads elsewhere. On Windows a drive letter is each user's own
//! to define. A folder can be swapped for another between two looks at
//! it. So a scan that is to leave a folder out, for everybody and
//! whoever asks, cannot go by the paths that it walks: whoever wants a
//! file passed over would only have to make a path to it that looks
//! like the folder which is left out.
//!
//! What cannot be made up is the answer of the system about a file that
//! is open: on which volume it is, and by which names it is reached
//! from that volume's root. That is a [`Place`]. How the system is
//! asked is its own business, and this crate holds no code of that
//! kind, so the engine says what it needs as [`Places`], and whoever
//! runs it hands it something that can ask.
//!
//! # The rules
//!
//! A scan is handed the folders to leave out as [`LeaveOut`]. The scan
//! that takes them is the one that walks on what is open,
//! [`Scanner::scan_open_folders_as`](crate::Scanner::scan_open_folders_as):
//! it is handed the folders to start at open, and it opens every folder
//! below by its name from the open folder above, so what it asks is what
//! it lists and reads. A scan by paths leaves no folder out in this way.
//!
//! 1. Without folders to leave out, nothing is asked, and a scan is
//!    what it is without this module.
//! 2. Every file that the scan opens is asked for its place, after the
//!    opening and before the first byte is read, through the handle
//!    that it is then read through. It is left out if that place lies
//!    in one of the folders and the file has exactly one name. A file
//!    with a second name could be answered for by the name that lies in
//!    the folder while it is used by the other, so it is scanned. So is
//!    a file whose place cannot be asked, and one whose place has a
//!    name that is not text: see below.
//! 3. A folder that the scan was given is asked, and what is asked is
//!    the folder that the scan was handed open. If it lies in one of the
//!    folders, all of it is left out. A file that the scan was given
//!    goes by rule 2, like every file.
//! 4. Below a folder that the scan was given, the listing keeps for
//!    each folder the place that it should have: the real place of the
//!    folder that the scan was given, and the names walked from there.
//!    Only when that lies in one of the folders is the folder asked,
//!    once it is open, and it is passed over only if the answer agrees.
//!    If it does not, or if there is no answer, the folder is walked,
//!    and rule 2 decides for each file in it. If the folder that the scan
//!    was given has no place, there is nothing to count the names from:
//!    no folder below it is passed over, and rule 2 decides alone.
//! 5. Links are not followed, as in every scan.
//!
//! So nothing is left out on the strength of a path. A guess that is
//! wrong, in rule 4, means that more is scanned than was to be, and
//! never less: the folder is walked, and its files are asked one by
//! one.
//!
//! # What a place does not say
//!
//! A place is a volume and names, and a folder is left out for being
//! at a place. Whether the folder that is there now is the one that
//! somebody meant when the place was written down is not asked here:
//! another folder that was put at that place is at that place. Whoever
//! hands a scan its folders has to see to that before the scan starts,
//! and what is swapped while a scan runs is, for that scan, what the
//! system said when it was asked.
//!
//! # With whose rights the system is asked
//!
//! A file is opened with the rights of the scan, which can be those of
//! somebody else: see [`rights`](crate::rights). They are laid down
//! again before it is asked where it is, so that question is asked
//! with the program's own. The thread that lists the folders is
//! another matter. It has the rights of the scan on for as long as it
//! lists, and it asks a folder of rules 3 and 4 in that state: laying
//! them down in the middle would break the rule that this thread does
//! one thing with them. If the system gives the scan's rights no
//! answer, the folder is walked, and its files are asked with the
//! program's own.
//!
//! # Names are compared as they are, or not at all
//!
//! Two places are compared name by name, each exactly as it is written
//! on the disk: no letter is taken for its capital, because there are
//! folders in which `a` and `A` are two files. And a name that is not
//! text has no place here. On Windows a name can hold half of a pair of
//! code units, elsewhere any byte, and making text of such a name
//! replaces what does not fit by one and the same character: two
//! different names would become one. Then a folder that is not left out
//! could equal one that is, which is the one direction in which this
//! must never be wrong. So whoever answers for the system gives no
//! answer for such a name, and rule 2 holds.

use std::fs::File;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Where a file or a folder really is: the volume it is on, and the
/// names that lead to it from the root of that volume.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Place {
    /// The volume, as the system names it without a drive letter: a
    /// letter can be given to another disk, or mean something else to
    /// another user.
    pub volume: String,
    /// The names from the volume's root down to this place, each as it
    /// is written on the disk. None for the root itself.
    pub names: Vec<String>,
}

impl Place {
    /// Whether this place is `folder` or lies in it: on the same
    /// volume, and reached through all of the folder's names, each
    /// exactly as it is written.
    #[must_use]
    pub fn is_in(&self, folder: &Self) -> bool {
        self.volume == folder.volume
            && self.names.len() >= folder.names.len()
            && self.names[..folder.names.len()] == folder.names[..]
    }

    /// The place of what is called `name` in this folder.
    #[must_use]
    pub fn of(&self, name: &str) -> Self {
        let mut names = Vec::with_capacity(self.names.len() + 1);
        names.extend(self.names.iter().cloned());
        names.push(name.to_owned());
        Self {
            volume: self.volume.clone(),
            names,
        }
    }

    /// About how many bytes this place takes, written out.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.volume.len() + self.names.iter().map(|name| name.len() + 1).sum::<usize>()
    }
}

/// Opens the folder at `path` to ask the system about it, and for
/// nothing else: nothing is listed or read through what this returns.
/// It is for whoever has a path and wants to know where the folder at
/// it is, such as a program that takes down the folders that its scans
/// are to leave out. No scan opens a folder so: a scan asks the folders
/// that it has open.
///
/// A link at the end of `path` is followed, as it is when a program
/// lists the folder by that path. On Windows the folder is opened with no
/// right to what is in it: nobody needs the right to list a folder to
/// be told where it is.
///
/// # Errors
///
/// If the folder cannot be opened.
pub fn open_to_ask(path: &Path) -> io::Result<File> {
    crate::file::open_to_ask(path)
}

/// Asks the system about a file that is open.
///
/// An implementation is shared between the threads of a scan. About a
/// file that is to be read it is asked with the rights of the program
/// itself, after the rights that the file was opened with were laid
/// down; about a folder it is asked by the thread that lists, with the
/// rights of the scan on. See the [module](self).
pub trait Places: Send + Sync {
    /// Where `open` is, which is a file or a folder.
    ///
    /// # Errors
    ///
    /// If the system does not say, or says it with a name that is not
    /// text. An implementation never makes text of such a name: see the
    /// [module](self). No answer means that the file is scanned.
    fn place_of(&self, open: &File) -> io::Result<Place>;

    /// How many names the file that is open as `open` has. A file has
    /// one, and one more for every hard link that was made to it.
    ///
    /// # Errors
    ///
    /// If the system does not say. The file is scanned then.
    fn names_of(&self, open: &File) -> io::Result<u64>;
}

/// What a scan is to leave out: folders, by where they really are, with
/// what asks the system where an open file is.
#[derive(Clone, Copy)]
pub struct LeaveOut<'a> {
    /// The folders. A file is left out if its place lies in one, and
    /// if it has no second name.
    pub folders: &'a [Place],
    /// What asks.
    pub places: &'a dyn Places,
}

impl std::fmt::Debug for LeaveOut<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LeaveOut")
            .field("folders", &self.folders)
            .finish_non_exhaustive()
    }
}

impl LeaveOut<'_> {
    /// Whether `place` lies in one of the folders.
    #[must_use]
    pub fn holds(&self, place: &Place) -> bool {
        self.folders.iter().any(|folder| place.is_in(folder))
    }

    /// Rule 2: asks about a file that is open, and has not been read
    /// from.
    pub(crate) fn file(&self, open: &File) -> Answer {
        match self.places.place_of(open) {
            Err(error) => Answer::NotTold(format!("where it is: {error}")),
            Ok(place) if !self.holds(&place) => Answer::Elsewhere,
            // Only now the second question: it is asked of the few files
            // that lie in a folder to leave out, and of no other.
            Ok(_) => match self.places.names_of(open) {
                Ok(1) => Answer::LeftOut,
                Ok(_) => Answer::MoreNames,
                Err(error) => Answer::NotTold(format!("how many names it has: {error}")),
            },
        }
    }
}

/// What asking about one open file came to.
pub(crate) enum Answer {
    /// It lies in none of the folders: it is scanned.
    Elsewhere,
    /// It lies in one of them and has one name: it is left out.
    LeftOut,
    /// It lies in one of them and has not exactly one name: it is
    /// scanned.
    MoreNames,
    /// The system did not say where it is, or how many names it has: it
    /// is scanned.
    NotTold(String),
}

/// The system's own answer, where the standard library reaches it. That
/// is Linux, which has a folder of links to the files that a program
/// has open. On Windows the answer takes calls that this crate does not
/// make, so whoever needs it there brings a [`Places`] of its own;
/// asked on such a system, this one has no answer, and every file is
/// scanned.
///
/// On Linux the volume is the number of the device that the file is on,
/// and the names are those from the root of what the program sees, not
/// from the root of that device. So a folder that is left out leaves
/// out what is in it on the same device, and not what another device
/// has mounted below it. A device's number can change from one start of
/// the computer to the next, and a folder that was left out by it is
/// then scanned again.
#[derive(Debug, Clone, Copy, Default)]
pub struct OfTheSystem;

#[cfg(target_os = "linux")]
impl Places for OfTheSystem {
    fn place_of(&self, open: &File) -> io::Result<Place> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        use std::path::Component;

        let named = std::fs::read_link(format!("/proc/self/fd/{}", open.as_raw_fd()))?;
        // The link has the name by which the file was reached when it
        // was opened. A file that was renamed or removed since is no
        // longer there, and a name that leads elsewhere is not an
        // answer: it is taken only if it leads to the file that is
        // open.
        let asked = open.metadata()?;
        let there = std::fs::symlink_metadata(&named)?;
        if (asked.dev(), asked.ino()) != (there.dev(), there.ino()) {
            return Err(io::Error::other(
                "the name that the system has for the open file leads to another file",
            ));
        }
        let mut names = Vec::new();
        for part in named.components() {
            match part {
                Component::RootDir => {}
                Component::Normal(name) => names.push(
                    name.to_str()
                        .ok_or_else(|| {
                            io::Error::other("a name on the way to the open file is not text")
                        })?
                        .to_owned(),
                ),
                _ => {
                    return Err(io::Error::other(
                        "the name that the system has for the open file is no full path",
                    ));
                }
            }
        }
        Ok(Place {
            volume: format!("device {}", asked.dev()),
            names,
        })
    }

    fn names_of(&self, open: &File) -> io::Result<u64> {
        use std::os::unix::fs::MetadataExt;
        Ok(open.metadata()?.nlink())
    }
}

#[cfg(not(target_os = "linux"))]
impl Places for OfTheSystem {
    fn place_of(&self, _open: &File) -> io::Result<Place> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this program cannot ask this system where an open file is",
        ))
    }

    fn names_of(&self, _open: &File) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this program cannot ask this system how many names an open file has",
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn place(volume: &str, names: &[&str]) -> Place {
        Place {
            volume: volume.to_owned(),
            names: names.iter().map(|&name| name.to_owned()).collect(),
        }
    }

    #[test]
    fn a_place_is_in_a_folder_by_its_volume_and_every_name_of_the_folder() {
        let games = place("volume 1", &["Games"]);
        assert!(place("volume 1", &["Games"]).is_in(&games));
        assert!(place("volume 1", &["Games", "x", "y.exe"]).is_in(&games));
        // Not what only begins like it, not what is above it, and not
        // the same names on another volume.
        assert!(!place("volume 1", &["Games2", "y.exe"]).is_in(&games));
        assert!(!place("volume 1", &["Gam"]).is_in(&games));
        assert!(!place("volume 1", &[]).is_in(&games));
        assert!(!place("volume 2", &["Games", "y.exe"]).is_in(&games));
        // No letter is taken for its capital.
        assert!(!place("volume 1", &["games", "y.exe"]).is_in(&games));
        assert!(!place("volume 1", &["GAMES"]).is_in(&games));
        // Everything on a volume is in its root, and nothing of another.
        let root = place("volume 1", &[]);
        assert!(place("volume 1", &["anything"]).is_in(&root));
        assert!(root.is_in(&root));
        assert!(!place("volume 2", &["anything"]).is_in(&root));
    }

    #[test]
    fn the_place_of_a_name_in_a_folder_is_one_name_further() {
        let games = place("volume 1", &["Games"]);
        assert_eq!(games.of("x"), place("volume 1", &["Games", "x"]));
        assert_eq!(place("volume 1", &[]).of("x"), place("volume 1", &["x"]));
        assert!(games.of("x").is_in(&games));
        assert_eq!(games.bytes(), "volume 1".len() + "Games".len() + 1);
    }

    #[cfg(target_os = "linux")]
    mod on_linux {
        use std::fs;
        use std::os::unix::ffi::OsStrExt;

        use super::*;

        /// A folder for a test, by the name that the system has for it.
        fn folder() -> (tempfile::TempDir, std::path::PathBuf) {
            let dir = tempfile::tempdir().unwrap();
            let real = fs::canonicalize(dir.path()).unwrap();
            (dir, real)
        }

        fn names_of(path: &std::path::Path) -> Vec<String> {
            path.components()
                .filter_map(|part| match part {
                    std::path::Component::Normal(name) => Some(name.to_str().unwrap().to_owned()),
                    _ => None,
                })
                .collect()
        }

        #[test]
        fn the_system_says_where_an_open_file_is_whatever_it_was_opened_by() {
            let (_keep, dir) = folder();
            fs::create_dir(dir.join("real")).unwrap();
            fs::write(dir.join("real").join("file.bin"), "x").unwrap();
            std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();

            let direct = File::open(dir.join("real").join("file.bin")).unwrap();
            let through_a_link = File::open(dir.join("link").join("file.bin")).unwrap();
            let roundabout = File::open(
                dir.join("real")
                    .join("..")
                    .join("link")
                    .join(".")
                    .join("file.bin"),
            )
            .unwrap();
            let asked = OfTheSystem.place_of(&direct).unwrap();
            assert_eq!(asked.names, names_of(&dir.join("real").join("file.bin")));
            assert!(asked.volume.starts_with("device "));
            assert_eq!(OfTheSystem.place_of(&through_a_link).unwrap(), asked);
            assert_eq!(OfTheSystem.place_of(&roundabout).unwrap(), asked);

            // A folder is asked the same way, and what is in it is in
            // its place.
            let real = OfTheSystem
                .place_of(&File::open(dir.join("real")).unwrap())
                .unwrap();
            let link = OfTheSystem
                .place_of(&File::open(dir.join("link")).unwrap())
                .unwrap();
            assert_eq!(real, link);
            assert_eq!(real.of("file.bin"), asked);
            assert!(asked.is_in(&real));
        }

        #[test]
        fn a_file_has_one_name_until_it_is_given_another() {
            let (_keep, dir) = folder();
            let path = dir.join("file.bin");
            fs::write(&path, "x").unwrap();
            let open = File::open(&path).unwrap();
            assert_eq!(OfTheSystem.names_of(&open).unwrap(), 1);
            fs::hard_link(&path, dir.join("second-name.bin")).unwrap();
            assert_eq!(OfTheSystem.names_of(&open).unwrap(), 2);
        }

        #[test]
        fn a_file_that_is_no_longer_where_it_was_opened_has_no_place() {
            let (_keep, dir) = folder();
            let path = dir.join("file.bin");
            fs::write(&path, "x").unwrap();

            // Removed, and another file made under its name.
            let open = File::open(&path).unwrap();
            fs::remove_file(&path).unwrap();
            assert!(OfTheSystem.place_of(&open).is_err());
            fs::write(&path, "another").unwrap();
            assert!(OfTheSystem.place_of(&open).is_err());
            // Linux goes on naming a file that was removed, by the name
            // it had and a note that it is gone. A file that somebody
            // gives that very name is another file, and its place is
            // not the place of the one that is open.
            let said = fs::read_link(format!(
                "/proc/self/fd/{}",
                std::os::fd::AsRawFd::as_raw_fd(&open)
            ))
            .unwrap();
            assert_ne!(
                said, path,
                "Linux names a removed file by a name of its own"
            );
            fs::write(&said, "one that is named as Linux names the removed file").unwrap();
            assert!(OfTheSystem.place_of(&open).is_err());
            fs::remove_file(&said).unwrap();

            // Moved: the system knows where it is now.
            let open = File::open(&path).unwrap();
            fs::rename(&path, dir.join("moved.bin")).unwrap();
            assert_eq!(
                OfTheSystem.place_of(&open).unwrap().names,
                names_of(&dir.join("moved.bin"))
            );
        }

        #[test]
        fn a_name_that_is_not_text_is_no_answer_and_never_becomes_another_name() {
            let (_keep, dir) = folder();
            // Two folders next to each other. The name of one is a byte
            // that is no text. The name of the other is the character
            // that such a byte is replaced by when text is made of it.
            let not_text = dir.join(std::ffi::OsStr::from_bytes(&[0xff]));
            let replacement = dir.join("\u{fffd}");
            for folder in [&not_text, &replacement] {
                fs::create_dir(folder).unwrap();
                fs::write(folder.join("file.bin"), "x").unwrap();
            }
            assert_eq!(
                not_text.to_string_lossy(),
                replacement.to_string_lossy(),
                "the two names are one when text is made of them"
            );

            let left_out = OfTheSystem
                .place_of(&File::open(&replacement).unwrap())
                .unwrap();
            // What is in the folder with the real name is in its place.
            let inside = File::open(replacement.join("file.bin")).unwrap();
            assert!(OfTheSystem.place_of(&inside).unwrap().is_in(&left_out));
            // The other folder, and what is in it, have no place at
            // all: they are not taken for the first.
            assert!(
                OfTheSystem
                    .place_of(&File::open(&not_text).unwrap())
                    .is_err()
            );
            assert!(
                OfTheSystem
                    .place_of(&File::open(not_text.join("file.bin")).unwrap())
                    .is_err()
            );
        }
    }
}
