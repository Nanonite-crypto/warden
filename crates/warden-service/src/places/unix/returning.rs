//! Putting a file back, on systems other than Windows.
//!
//! Warden's service is installed on Windows. On these systems it is
//! the program in a terminal, where every caller has the service's own
//! rights, and a file comes back by the system's own means:
//!
//! - the folder that it goes into is reached from the root of
//!   everything, name by name, each folder from the one above it and
//!   no link gone through, and every folder of the way is held;
//! - the file is made by its name in the folder that is held, under a
//!   name of the moment, and only if nothing has that name;
//! - it gets its final name in that same folder, by a second name and
//!   the removal of the first, which never takes the place of
//!   anything, or by a rename if a file is to be replaced.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

use warden_engine::Rights;
use warden_engine::places::{OfTheSystem, Place, Places};
use warden_engine::rights;
use warden_quarantine::EntryInfo;

use super::{DEVICE, Unix, in_it, path_of};
use crate::quarantine::{At, HeldFolder, Made, NoWay, NotMade, Returns, not_discarded};

/// Whether `name` is one name in a folder: nothing that leads out of
/// it, or further down in it.
fn one_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "what is to be named in a folder is not one name",
        ));
    }
    Ok(())
}

/// The folder that a file comes back into, held with every folder
/// above it.
struct Folder {
    /// The folders of the way, from the root down. Held, and not used
    /// again: nothing above the last can be swapped while they are.
    _way: Vec<File>,
    folder: File,
    rights: Option<Arc<dyn Rights>>,
}

impl Returns for Unix {
    fn folder_of(&self, path: &Path, rights: Option<Arc<dyn Rights>>) -> Result<Place, NoWay> {
        // By the caller's path, links gone through, and without
        // reading: the folder is only asked where it is.
        let folder = rights::with(rights.as_deref(), || {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                .open(path)
        })
        .map_err(NoWay::Rights)?
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => NoWay::NotThere(String::new()),
            io::ErrorKind::NotADirectory => NoWay::NoFolder(String::new()),
            io::ErrorKind::PermissionDenied => NoWay::NotAllowed(error),
            _ => NoWay::Failed(error),
        })?;
        OfTheSystem.place_of(&folder).map_err(NoWay::Failed)
    }

    fn look(
        &self,
        place: &Place,
        name: &str,
        rights: Option<Arc<dyn Rights>>,
    ) -> Result<At, NoWay> {
        // The same way, and the same folders held for the moment of
        // the look: on these systems a folder that is held is asked
        // for nothing more than one that is looked at.
        self.open(place, rights)?.at(name).map_err(NoWay::Failed)
    }

    fn open(
        &self,
        place: &Place,
        rights: Option<Arc<dyn Rights>>,
    ) -> Result<Box<dyn HeldFolder>, NoWay> {
        // Checked as a whole first: one name means one name.
        path_of(place).map_err(NoWay::Failed)?;
        let on_the_way = libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY;
        let opened = |opening: &dyn Fn() -> io::Result<File>| -> Result<File, NoWay> {
            rights::with(rights.as_deref(), opening)
                .map_err(NoWay::Rights)?
                .map_err(|error| match error.kind() {
                    io::ErrorKind::PermissionDenied => NoWay::NotAllowed(error),
                    _ => NoWay::Failed(error),
                })
        };
        let mut at = opened(&|| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                .open("/")
        })?;
        let mut way = Vec::with_capacity(place.names.len());
        for name in &place.names {
            let here = in_it(&at, name);
            // What has the name, itself: a link is not gone through.
            let seen = match fs::symlink_metadata(&here) {
                Ok(seen) => seen,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(NoWay::NotThere(name.clone()));
                }
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(NoWay::NotAllowed(error));
                }
                Err(error) => return Err(NoWay::Failed(error)),
            };
            if seen.is_symlink() {
                return Err(NoWay::Link(name.clone()));
            }
            if !seen.is_dir() {
                return Err(NoWay::NoFolder(name.clone()));
            }
            let next = opened(&|| {
                OpenOptions::new()
                    .read(true)
                    .custom_flags(on_the_way)
                    .open(&here)
            })?;
            // If what was opened is not what was looked at a moment
            // ago, something was put there between the two.
            let now = next.metadata().map_err(NoWay::Failed)?;
            if (now.dev(), now.ino()) != (seen.dev(), seen.ino()) {
                return Err(NoWay::Failed(io::Error::other(
                    "what is on the way to the folder changed while it was being opened",
                )));
            }
            way.push(std::mem::replace(&mut at, next));
        }
        // The folder that was reached has to be on the volume that the
        // place names: a path leads to whatever volume is there now.
        let about = at.metadata().map_err(NoWay::Failed)?;
        if format!("{DEVICE}{}", about.dev()) != place.volume {
            return Err(NoWay::NoVolume);
        }
        Ok(Box::new(Folder {
            _way: way,
            folder: at,
            rights,
        }))
    }
}

impl HeldFolder for Folder {
    fn place(&self) -> io::Result<Place> {
        OfTheSystem.place_of(&self.folder)
    }

    fn at(&self, name: &str) -> io::Result<At> {
        one_name(name)?;
        match fs::symlink_metadata(in_it(&self.folder, name)) {
            Ok(seen) if seen.is_file() => Ok(At::File(seen.len())),
            Ok(seen) if seen.is_dir() => Ok(At::Other("a folder")),
            Ok(seen) if seen.is_symlink() => Ok(At::Other("a link")),
            Ok(_) => Ok(At::Other("something that is no file")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(At::Nothing),
            Err(error) => Err(error),
        }
    }

    fn make(&self, name: &str, _info: &EntryInfo) -> Result<Box<dyn Made>, NotMade> {
        one_name(name).map_err(NotMade::Failed)?;
        // Nobody but its owner can read it until it has the permission
        // bits of the original. Only if nothing has the name, and
        // never through a link.
        let file = rights::with(self.rights.as_deref(), || {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(in_it(&self.folder, name))
        })
        .map_err(NotMade::Rights)?
        .map_err(not_made)?;
        let folder = self.folder.try_clone().map_err(NotMade::Failed)?;
        Ok(Box::new(MadeFile {
            folder,
            name: OsString::from(name),
            file,
            rights: self.rights.clone(),
        }))
    }

    fn remove_file(&self, name: &str) -> io::Result<bool> {
        if !matches!(self.at(name)?, At::File(_)) {
            return Ok(false);
        }
        rights::with(self.rights.as_deref(), || {
            fs::remove_file(in_it(&self.folder, name))
        })??;
        Ok(true)
    }
}

/// An error of the system as a reason for which a file was not made,
/// or not named.
fn not_made(error: io::Error) -> NotMade {
    match error.kind() {
        io::ErrorKind::AlreadyExists => NotMade::Taken,
        io::ErrorKind::PermissionDenied => NotMade::NotAllowed(error),
        _ => NotMade::Failed(error),
    }
}

/// A file that was made in a held folder, with the name that it has
/// there now.
struct MadeFile {
    folder: File,
    name: OsString,
    file: File,
    rights: Option<Arc<dyn Rights>>,
}

impl Made for MadeFile {
    fn content(&mut self) -> &mut dyn io::Write {
        &mut self.file
    }

    fn dress(&mut self, info: &EntryInfo) -> io::Result<Vec<String>> {
        // Nothing is kept back here: every write went to the file.
        Ok(warden_quarantine::give_back_before_name(&self.file, info))
    }

    fn name(&mut self, name: &str, replace: bool) -> Result<(), NotMade> {
        one_name(name).map_err(NotMade::Failed)?;
        let now = in_it(&self.folder, &self.name);
        let then = in_it(&self.folder, name);
        rights::with(self.rights.as_deref(), || {
            // What has the name, itself: a link is not gone through.
            let there = match fs::symlink_metadata(&then) {
                Ok(there) => Some(there),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            if replace {
                // In the place of a file, and of nothing else. Between
                // this look and the rename a link can be put where the
                // file was; the rename then takes the place of the
                // link itself and goes through nothing.
                if there.is_some_and(|there| !there.is_file()) {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                return fs::rename(&now, &then);
            }
            // A second name, which the system gives only if nothing
            // has it, and then the first one goes.
            match fs::hard_link(&now, &then) {
                Ok(()) => fs::remove_file(&now),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(error),
                // A file system without second names, the FAT family
                // for one: look, then rename.
                Err(_) if there.is_some() => Err(io::ErrorKind::AlreadyExists.into()),
                Err(_) => fs::rename(&now, &then),
            }
        })
        .map_err(NotMade::Rights)?
        .map_err(not_made)?;
        self.name = OsString::from(name);
        Ok(())
    }

    fn seal(&mut self, info: &EntryInfo) -> (Vec<String>, io::Result<()>) {
        let notes = warden_quarantine::give_back_after_name(&self.file, info);
        // The file, and then the folder that has its name: after this
        // a power cut leaves the file under that name.
        let through = self.file.sync_all().and_then(|()| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY)
                .open(in_it(&self.folder, "."))?
                .sync_all()
                .or_else(|error| match error.kind() {
                    // The file system has no call for writing a
                    // folder through.
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported => Ok(()),
                    _ => Err(error),
                })
        });
        (notes, through)
    }

    fn discard(&mut self) -> io::Result<()> {
        // Emptied first, through what is open: a file that does not go
        // is left without the content.
        let emptied = self.file.set_len(0);
        let removed = rights::with(self.rights.as_deref(), || {
            fs::remove_file(in_it(&self.folder, &self.name))
        })
        .and_then(|removed| removed);
        match removed {
            Ok(()) => Ok(()),
            Err(not_removed) => Err(not_discarded(emptied, &not_removed)),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use warden_engine::places::{OfTheSystem, Places};

    use super::*;

    fn place_of(folder: &Path) -> Place {
        OfTheSystem.place_of(&File::open(folder).unwrap()).unwrap()
    }

    #[test]
    fn a_folder_is_reached_from_the_root_and_a_link_on_the_way_is_not_gone_through() {
        let scratch = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(scratch.path()).unwrap();
        let folder = root.join("a").join("b");
        fs::create_dir_all(&folder).unwrap();
        let place = place_of(&folder);

        let held = Unix.open(&place, None).unwrap();
        assert_eq!(held.place().unwrap(), place);
        drop(held);

        // A folder of the way is gone: named.
        let missing = Place {
            volume: place.volume.clone(),
            names: [place.names.clone(), vec!["c".to_owned()]].concat(),
        };
        assert!(matches!(
            Unix.open(&missing, None),
            Err(NoWay::NotThere(name)) if name == "c"
        ));
        // A file where a folder should be.
        fs::write(folder.join("c"), b"a file").unwrap();
        assert!(matches!(
            Unix.open(&missing, None),
            Err(NoWay::NoFolder(name)) if name == "c"
        ));
        // A link where a folder was, in the middle of the way and at
        // its end: not gone through, and named.
        let elsewhere = root.join("elsewhere");
        fs::create_dir_all(elsewhere.join("b")).unwrap();
        fs::remove_file(folder.join("c")).unwrap();
        fs::remove_dir(&folder).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("b"), &folder).unwrap();
        assert!(matches!(
            Unix.open(&place, None),
            Err(NoWay::Link(name)) if name == "b"
        ));
        fs::remove_file(&folder).unwrap();
        fs::remove_dir(root.join("a")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("a")).unwrap();
        assert!(matches!(
            Unix.open(&place, None),
            Err(NoWay::Link(name)) if name == "a"
        ));
        // By a path, the caller's, a link is gone through, and the
        // place is where the folder really is.
        assert_eq!(
            Unix.folder_of(&root.join("a").join("b"), None).unwrap(),
            place_of(&elsewhere.join("b"))
        );
        assert!(matches!(
            Unix.folder_of(&root.join("nothing"), None),
            Err(NoWay::NotThere(_))
        ));
        fs::write(root.join("a-file"), b"x").unwrap();
        assert!(matches!(
            Unix.folder_of(&root.join("a-file"), None),
            Err(NoWay::NoFolder(_))
        ));
        // Another volume than the place's.
        let away = Place {
            volume: format!("{DEVICE}18446744073709551615"),
            names: place_of(&root).names,
        };
        assert!(matches!(Unix.open(&away, None), Err(NoWay::NoVolume)));
    }

    #[test]
    fn a_file_that_is_thrown_away_is_emptied_and_what_does_not_go_has_no_content() {
        let scratch = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(scratch.path()).unwrap();
        let held = Unix.open(&place_of(&root), None).unwrap();
        let info = an_entry();

        // Thrown away, a file is gone.
        let mut made = held.make(".moment", &info).unwrap();
        made.content().write_all(b"the content").unwrap();
        made.discard().unwrap();
        drop(made);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);

        // One that does not go, here because something gave it another
        // name meanwhile: it is emptied all the same, through what is
        // open, and the error says both.
        let mut made = held.make(".moment", &info).unwrap();
        made.content().write_all(b"the content").unwrap();
        fs::rename(root.join(".moment"), root.join("moved")).unwrap();
        let error = made.discard().unwrap_err();
        drop(made);
        assert!(
            error
                .to_string()
                .starts_with("it was emptied, and it could not be removed ("),
            "{error}"
        );
        assert_eq!(fs::read(root.join("moved")).unwrap(), b"");
    }

    #[test]
    fn a_file_is_made_named_and_never_put_in_the_place_of_something() {
        let scratch = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(scratch.path()).unwrap();
        let held = Unix.open(&place_of(&root), None).unwrap();
        let info = an_entry();

        assert_eq!(held.at("back.bin").unwrap(), At::Nothing);
        let mut made = held.make(".moment", &info).unwrap();
        // The name of the moment is taken now.
        assert!(matches!(held.make(".moment", &info), Err(NotMade::Taken)));
        made.content().write_all(b"the content").unwrap();
        assert!(made.dress(&info).unwrap().is_empty());
        made.name("back.bin", false).unwrap();
        let (notes, through) = made.seal(&info);
        assert!(notes.is_empty(), "{notes:?}");
        through.unwrap();
        drop(made);
        assert_eq!(fs::read(root.join("back.bin")).unwrap(), b"the content");
        assert!(!root.join(".moment").exists());
        assert_eq!(held.at("back.bin").unwrap(), At::File(11));

        // A second file does not take the name of the first.
        let mut second = held.make(".moment", &info).unwrap();
        second.content().write_all(b"another").unwrap();
        assert!(matches!(
            second.name("back.bin", false),
            Err(NotMade::Taken)
        ));
        assert_eq!(fs::read(root.join("back.bin")).unwrap(), b"the content");
        // Unless that is asked for.
        second.name("back.bin", true).unwrap();
        drop(second);
        assert_eq!(fs::read(root.join("back.bin")).unwrap(), b"another");

        // A folder and a link are neither replaced nor removed.
        fs::create_dir(root.join("a-folder")).unwrap();
        std::os::unix::fs::symlink(root.join("back.bin"), root.join("a-link")).unwrap();
        assert_eq!(held.at("a-folder").unwrap(), At::Other("a folder"));
        assert_eq!(held.at("a-link").unwrap(), At::Other("a link"));
        assert!(!held.remove_file("a-folder").unwrap());
        assert!(!held.remove_file("a-link").unwrap());
        assert!(!held.remove_file("nothing").unwrap());
        let mut third = held.make(".moment", &info).unwrap();
        for name in ["a-folder", "a-link"] {
            assert!(
                matches!(third.name(name, true), Err(NotMade::Taken)),
                "{name}"
            );
            assert!(
                matches!(third.name(name, false), Err(NotMade::Taken)),
                "{name}"
            );
        }
        assert!(root.join("a-link").is_symlink());
        // Thrown away, under the name that it still has.
        third.discard().unwrap();
        assert!(!root.join(".moment").exists());
        // What a putting back left behind goes, if it is a file.
        fs::write(root.join(".left"), b"half").unwrap();
        assert!(held.remove_file(".left").unwrap());
        assert!(!root.join(".left").exists());
        // And no name leads out of the folder.
        for name in ["", ".", "..", "a/b", "../x"] {
            assert!(held.at(name).is_err(), "{name:?}");
            assert!(held.make(name, &info).is_err(), "{name:?}");
        }
    }

    /// The record of a file from this system, as an entry has one.
    fn an_entry() -> EntryInfo {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("a-file");
        fs::write(&path, b"x").unwrap();
        let (quarantine, _) =
            warden_quarantine::Quarantine::open(scratch.path().join("q")).unwrap();
        quarantine
            .add(&path, warden_quarantine::Reason::default())
            .unwrap()
            .info
    }
}
