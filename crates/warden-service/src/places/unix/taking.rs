//! Taking a file, on systems other than Windows.
//!
//! Warden's service is installed on Windows. On these systems it is
//! the program in a terminal that it was, where every caller has the
//! service's own rights, and it takes a file by the system's own
//! means, which are other ones: a file is removed by its name in a
//! folder, and nobody can be kept from writing to it meanwhile. So:
//!
//! - the folder of the path is opened and held, and the file by its
//!   one name from it, as a scan opens one: a link under the name is
//!   refused, and what is held is that very file;
//! - before the name is removed, the open file is asked whether it was
//!   written to since it was opened, and the name in the held folder
//!   whether it still leads to the file that is held;
//! - then the name goes, from the folder that is held.
//!
//! Between the last look and the removal another file can be given the
//! name. These systems have no call that closes that gap, and what is
//! built here says so and does not claim otherwise.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use warden_engine::Rights;
use warden_engine::rights;
use warden_quarantine::KeptWith;

use super::{Tree, Unix, Unopened, in_it};
use crate::quarantine::{Held, NotGone, NotHeld, Removed, Room, Takes};

/// A file that is held to be taken, with the folder that it was opened
/// from.
struct HeldFile {
    folder: File,
    name: OsString,
    file: File,
    /// How large the file was when it was opened, and when it was last
    /// written to.
    size: u64,
    written: Option<SystemTime>,
    rights: Option<Arc<dyn Rights>>,
}

/// An error of the system as a reason for which nothing is held.
fn not_held(error: io::Error) -> NotHeld {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => NotHeld::NotThere,
        io::ErrorKind::PermissionDenied => NotHeld::NotAllowed(error),
        io::ErrorKind::ReadOnlyFilesystem => NotHeld::ReadOnlyMedium,
        _ => NotHeld::Failed(error),
    }
}

impl Takes for Unix {
    fn open(&self, path: &Path, rights: Option<Arc<dyn Rights>>) -> Result<Box<dyn Held>, NotHeld> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(NotHeld::Other("no file: the path ends in no name"));
        };
        // The folder by the caller's path: links on the way are gone
        // through.
        let folder = rights::with(rights.as_deref(), || {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOCTTY)
                .open(parent)
        })
        .map_err(NotHeld::Rights)?
        .map_err(not_held)?;
        // The file by its one name from it, as a scan opens one: what
        // has the name is looked at without being opened, and then
        // that very file is opened.
        let file = rights::with(rights.as_deref(), || self.file(&folder, name))
            .map_err(NotHeld::Rights)?
            .map_err(|unopened| match unopened {
                Unopened::NotThere => NotHeld::NotThere,
                Unopened::Link => NotHeld::Link,
                Unopened::Other(what) => NotHeld::Other(what),
                Unopened::Held => NotHeld::InUse(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "another program holds it back, and the service does not wait for that",
                )),
                Unopened::Failed(error) => not_held(error),
            })?;
        let about = file.metadata().map_err(NotHeld::Failed)?;
        Ok(Box::new(HeldFile {
            folder,
            name: name.to_owned(),
            size: about.len(),
            written: about.modified().ok(),
            file,
            rights,
        }))
    }
}

impl HeldFile {
    /// The name in the folder that is held, as a path that the system
    /// resolves from that folder and from nowhere else.
    fn name_in_the_folder(&self) -> std::path::PathBuf {
        in_it(&self.folder, OsStr::new(&self.name))
    }
}

impl Held for HeldFile {
    fn file(&self) -> &File {
        &self.file
    }

    fn kept_with(&self) -> io::Result<(KeptWith, Vec<String>)> {
        Ok((KeptWith::of_open(&self.file, None)?, Vec::new()))
    }

    fn other_names(&self) -> io::Result<Vec<String>> {
        // These systems count a file's names and do not say which they
        // are: whoever wants them looks through the disk.
        Ok(Vec::new())
    }

    fn remove(&self) -> Result<Removed, NotGone> {
        let failed = |doing: &str, error: io::Error| NotGone {
            in_use: false,
            why: format!("{doing} failed: {error}"),
        };
        // Nobody could be kept from writing to it. Whether somebody
        // did, the open file says.
        let now = self
            .file
            .metadata()
            .map_err(|error| failed("asking what the file is now", error))?;
        if now.len() != self.size || now.modified().ok() != self.written {
            return Err(NotGone {
                in_use: false,
                why: "it was written to while it was being taken".to_owned(),
            });
        }
        // And whether the name still leads to it, the folder that is
        // held says: not gone through, if it is a link by now.
        let named = self.name_in_the_folder();
        let there = fs::symlink_metadata(&named)
            .map_err(|error| failed("looking at what has its name now", error))?;
        if there.dev() != now.dev() || there.ino() != now.ino() {
            return Err(NotGone {
                in_use: false,
                why: "its name leads to another file by now".to_owned(),
            });
        }
        match rights::with(self.rights.as_deref(), || fs::remove_file(&named)) {
            Ok(Ok(())) => {
                // Written through, so that the name is gone after a
                // power cut too. An error here changes nothing that
                // could be said: the name is gone.
                let _ = self.folder.sync_all();
                Ok(Removed::Gone)
            }
            Ok(Err(error)) => Err(failed("the removal", error)),
            Err(error) => Err(failed("taking on the rights of whoever asked", error)),
        }
    }
}

/// How much room the disk of `folder` has.
#[allow(unsafe_code)]
pub(in crate::places) fn room_of(folder: &Path) -> io::Result<Room> {
    let open = File::open(folder)?;
    // SAFETY: an all-zero `statvfs` is a valid value of the type: it
    // is made of numbers.
    let mut about: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor belongs to `open`, which lives through
    // the call, and `about` is a place for what the function writes.
    let asked = unsafe { libc::fstatvfs(open.as_raw_fd(), &raw mut about) };
    if asked != 0 {
        return Err(io::Error::last_os_error());
    }
    // The numbers are of different widths on different systems.
    #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
    let (unit, free, total) = (
        about.f_frsize as u64,
        about.f_bavail as u64,
        about.f_blocks as u64,
    );
    Ok(Room {
        free: free.saturating_mul(unit),
        total: total.saturating_mul(unit),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::unix::fs::symlink;

    use super::*;

    fn taken(path: &Path) -> Result<Box<dyn Held>, NotHeld> {
        Unix.open(path, None)
    }

    fn why(held: Result<Box<dyn Held>, NotHeld>) -> String {
        match held {
            Ok(_) => "held".to_owned(),
            Err(NotHeld::NotThere) => "not there".to_owned(),
            Err(NotHeld::Link) => "a link".to_owned(),
            Err(NotHeld::Other(what)) => what.to_owned(),
            Err(other) => format!("{other:?}"),
        }
    }

    #[test]
    fn a_file_is_held_by_its_name_in_its_folder_and_a_link_a_folder_or_nothing_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::write(root.join("file"), b"content").unwrap();
        fs::create_dir(root.join("folder")).unwrap();
        symlink(root.join("file"), root.join("link")).unwrap();
        symlink(root.join("folder"), root.join("way")).unwrap();
        fs::write(root.join("folder").join("inside"), b"inside").unwrap();

        let held = taken(&root.join("file")).unwrap();
        let mut content = String::new();
        held.file().read_to_string(&mut content).unwrap();
        assert_eq!(content, "content");
        drop(held);

        assert_eq!(why(taken(&root.join("link"))), "a link");
        assert_eq!(why(taken(&root.join("folder"))), "a folder");
        assert_eq!(why(taken(&root.join("nothing"))), "not there");
        assert_eq!(why(taken(&root.join("nowhere").join("file"))), "not there");
        assert_eq!(why(taken(&root.join("file").join("below"))), "not there");
        // A link on the way is the caller's own, and is gone through.
        assert_eq!(why(taken(&root.join("way").join("inside"))), "held");
        // Nothing was changed by any of it.
        assert!(root.join("file").exists());
        assert!(root.join("link").exists());
    }

    #[test]
    fn the_name_goes_from_the_folder_that_is_held_and_no_other_name_does() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::write(root.join("file"), b"content").unwrap();
        fs::hard_link(root.join("file"), root.join("second")).unwrap();

        let held = taken(&root.join("file")).unwrap();
        assert_eq!(held.remove().unwrap(), Removed::Gone);
        assert!(!root.join("file").exists());
        assert_eq!(fs::read(root.join("second")).unwrap(), b"content");
        // The content is still read through what is held.
        let mut content = Vec::new();
        held.file().read_to_end(&mut content).unwrap();
        assert_eq!(content, b"content");
    }

    #[test]
    fn a_file_that_was_written_to_or_whose_name_leads_elsewhere_by_now_does_not_go() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();

        // Written to since it was opened.
        fs::write(root.join("written"), b"content").unwrap();
        let held = taken(&root.join("written")).unwrap();
        fs::write(root.join("written"), b"something else, and longer").unwrap();
        let left = held.remove().unwrap_err();
        assert!(!left.in_use);
        assert_eq!(left.why, "it was written to while it was being taken");
        assert!(root.join("written").exists());

        // Another file under its name: that one is not what is held,
        // and stays.
        fs::write(root.join("swapped"), b"content").unwrap();
        let held = taken(&root.join("swapped")).unwrap();
        fs::rename(root.join("swapped"), root.join("moved")).unwrap();
        fs::write(root.join("swapped"), b"another").unwrap();
        let left = held.remove().unwrap_err();
        assert_eq!(left.why, "its name leads to another file by now");
        assert_eq!(fs::read(root.join("swapped")).unwrap(), b"another");
        assert_eq!(fs::read(root.join("moved")).unwrap(), b"content");

        // A link under its name is not gone through.
        fs::write(root.join("linked"), b"content").unwrap();
        fs::write(root.join("target"), b"target").unwrap();
        let held = taken(&root.join("linked")).unwrap();
        fs::remove_file(root.join("linked")).unwrap();
        symlink(root.join("target"), root.join("linked")).unwrap();
        let left = held.remove().unwrap_err();
        assert_eq!(left.why, "its name leads to another file by now");
        assert!(root.join("target").exists());
        assert!(root.join("linked").is_symlink());

        // And a name that is gone is no removal either.
        fs::write(root.join("gone"), b"content").unwrap();
        let held = taken(&root.join("gone")).unwrap();
        fs::remove_file(root.join("gone")).unwrap();
        let left = held.remove().unwrap_err();
        assert!(
            left.why
                .starts_with("looking at what has its name now failed"),
            "{}",
            left.why
        );
    }

    #[test]
    fn the_folder_that_is_held_is_the_one_that_the_name_goes_from() {
        // The folder is moved and another put where it was, with a file
        // of the same name: the name goes from the folder that was
        // opened, and the other file is not touched.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir(root.join("folder")).unwrap();
        fs::write(root.join("folder").join("file"), b"content").unwrap();
        let held = taken(&root.join("folder").join("file")).unwrap();
        fs::rename(root.join("folder"), root.join("moved")).unwrap();
        fs::create_dir(root.join("folder")).unwrap();
        fs::write(root.join("folder").join("file"), b"another").unwrap();
        assert_eq!(held.remove().unwrap(), Removed::Gone);
        assert!(!root.join("moved").join("file").exists());
        assert_eq!(
            fs::read(root.join("folder").join("file")).unwrap(),
            b"another"
        );
    }

    #[test]
    fn a_disk_says_how_much_room_it_has() {
        let dir = tempfile::tempdir().unwrap();
        let room = room_of(dir.path()).unwrap();
        assert!(room.total > 0);
        assert!(room.free <= room.total);
        assert!(room_of(&dir.path().join("nothing")).is_err());
    }
}
