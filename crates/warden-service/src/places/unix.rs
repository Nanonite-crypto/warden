//! The questions about folders, on systems other than Windows.
//!
//! Where a file is, is asked as the engine asks it, which has an answer
//! on Linux and none elsewhere. The rest is what every such system
//! says about an open file: the device it is on, its number there, who
//! owns it and who may write to it.
//!
//! Warden's service is installed on Windows. This is here so that the
//! service in a terminal does on Linux what it does there, and so that
//! most of what is decided from the answers is tested against a real
//! system on the way.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use warden_engine::places::OfTheSystem;

use super::{Listed, Named, NotOpened, Place, Places, System};

/// What a place's volume begins with, as the engine writes one on
/// these systems: the number of the device follows.
const DEVICE: &str = "device ";

/// The mark of every folder on these systems: see
/// [`System::mark_of`].
const IN_THE_NUMBER: &str = "in its number";

/// The system's own answers.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Unix;

/// The path that leads to `place`, from the root of everything.
fn path_of(place: &Place) -> io::Result<PathBuf> {
    if !place.volume.starts_with(DEVICE) {
        return Err(io::Error::other(
            "the place is on a volume that this system does not name like that",
        ));
    }
    let mut path = PathBuf::from("/");
    for name in &place.names {
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
            return Err(io::Error::other(
                "the place has a name in it that is no name of a file",
            ));
        }
        path.push(name);
    }
    Ok(path)
}

/// One look at what is at `place`: see [`System::open`].
fn open_once(place: &Place) -> Result<File, NotOpened> {
    let path = path_of(place).map_err(NotOpened::Failed)?;
    // A path leads to whatever volume is there now: another one,
    // where one is mounted over a folder or the place's own is
    // away. Only what is on the volume that the place names says
    // anything about the folder that was named.
    let on_its_volume = |about: &fs::Metadata| format!("{DEVICE}{}", about.dev()) == place.volume;
    let not_there = |error: io::Error| {
        if error.kind() != io::ErrorKind::NotFound {
            return NotOpened::Failed(error);
        }
        // "Nothing is there" is an answer about the place only if
        // the nearest folder above it that is there is on the
        // place's volume. Otherwise that volume is away.
        let above = path
            .ancestors()
            .skip(1)
            .find_map(|above| fs::symlink_metadata(above).ok());
        match above {
            Some(above) if on_its_volume(&above) => NotOpened::NotThere,
            _ => NotOpened::NoVolume,
        }
    };
    // What is there, asked without following a link at the end.
    let seen = fs::symlink_metadata(&path).map_err(not_there)?;
    if !on_its_volume(&seen) {
        return Err(NotOpened::NoVolume);
    }
    if seen.is_symlink() {
        return Err(NotOpened::NoFolder("a link"));
    }
    if !seen.is_dir() {
        return Err(NotOpened::NoFolder("a file"));
    }
    let open = File::open(&path).map_err(not_there)?;
    // The opening follows a link. If what was opened is not what
    // was looked at a moment ago, something was put there between
    // the two.
    let opened = open.metadata().map_err(NotOpened::Failed)?;
    if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
        return Err(NotOpened::Failed(io::Error::other(
            "what is at the place changed while it was being opened",
        )));
    }
    Ok(open)
}

impl Places for Unix {
    fn place_of(&self, open: &File) -> io::Result<Place> {
        OfTheSystem.place_of(open)
    }

    fn names_of(&self, open: &File) -> io::Result<u64> {
        OfTheSystem.names_of(open)
    }
}

impl System for Unix {
    fn open(&self, place: &Place) -> Result<File, NotOpened> {
        super::twice(|| open_once(place))
    }

    fn is_the_volume_of(&self, place: &Place, number: &str) -> io::Result<bool> {
        // Here a volume is known by the number of its device, which a
        // place names and which every answer about the place is held
        // to already. Another medium that the system has under the
        // same device number is not told apart from the first.
        let device = place
            .volume
            .strip_prefix(DEVICE)
            .and_then(|device| device.parse::<u64>().ok())
            .ok_or_else(|| io::Error::other("the place names no device"))?;
        Ok(format!("{device:x}") == super::volume_part(number))
    }

    fn number_of(&self, open: &File) -> io::Result<String> {
        let about = open.metadata()?;
        // The number of a folder on its device is given to a new folder
        // once the old one is gone, at once on some file systems. With
        // the moment at which the folder was made, it is this folder's
        // alone.
        let made = about.created().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "its file system does not say when a folder was made, and without that \
                     a folder has no number that lasts: {error}"
                ),
            )
        })?;
        let made = made
            .duration_since(UNIX_EPOCH)
            .map(|since| since.as_nanos())
            .unwrap_or(0);
        Ok(format!("{:x}-{:x}-{made:x}", about.dev(), about.ino()))
    }

    fn owner_of(&self, open: &File) -> io::Result<String> {
        Ok(format!("uid {}", open.metadata()?.uid()))
    }

    fn mark_of(&self, _open: &File, _make: bool) -> io::Result<Option<String>> {
        // Here the number has what a mark is for: the moment at which
        // the folder was made, which no user can set. So every folder
        // has the same mark, and nothing is written to any of them.
        Ok(Some(IN_THE_NUMBER.to_owned()))
    }

    fn others_who_can_write(&self, open: &File) -> io::Result<Vec<String>> {
        let about = open.metadata()?;
        let mode = about.mode();
        let mut others = Vec::new();
        if about.uid() != 0 {
            others.push(format!(
                "it belongs to the user uid {}, who can put files into it and change who \
                 else may",
                about.uid()
            ));
        }
        if mode & 0o002 != 0 {
            others.push("every user of this computer can put files into it".to_owned());
        } else if mode & 0o020 != 0 && about.gid() != 0 {
            others.push(format!(
                "the users of the group gid {} can put files into it",
                about.gid()
            ));
        }
        Ok(others)
    }

    fn folders_in(&self, place: &Place) -> io::Result<Listed> {
        let mut listed = Listed::default();
        for entry in fs::read_dir(path_of(place)?)? {
            let entry = entry?;
            // What the entry is, without following a link.
            if !entry.file_type()?.is_dir() {
                continue;
            }
            match entry.file_name().into_string() {
                Ok(name) => listed.folders.push(name),
                Err(_) => listed.without_a_place += 1,
            }
        }
        listed.folders.sort();
        Ok(listed)
    }

    fn can_be_taken_out(&self, _place: &Place) -> bool {
        // Not asked on these systems.
        false
    }

    fn named(&self) -> Vec<(Named, Place)> {
        Vec::new()
    }

    fn written(&self, place: &Place) -> String {
        format!("/{}", place.names.join("/"))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn folder() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let real = fs::canonicalize(dir.path()).unwrap();
        (dir, real)
    }

    fn place_at(path: &std::path::Path) -> Place {
        Unix.place_of(&File::open(path).unwrap()).unwrap()
    }

    #[test]
    fn a_folder_is_opened_by_its_place_and_a_link_or_a_file_there_is_no_folder() {
        let (_keep, dir) = folder();
        fs::create_dir(dir.join("games")).unwrap();
        let place = place_at(&dir.join("games"));
        assert_eq!(Unix.written(&place), dir.join("games").to_string_lossy());

        let open = Unix.open(&place).unwrap();
        assert_eq!(Unix.place_of(&open).unwrap(), place);

        // Nothing there.
        fs::remove_dir(dir.join("games")).unwrap();
        assert!(matches!(Unix.open(&place), Err(NotOpened::NotThere)));
        // A file there.
        fs::write(dir.join("games"), "x").unwrap();
        assert!(matches!(
            Unix.open(&place),
            Err(NotOpened::NoFolder("a file"))
        ));
        // A link to a folder there: it is not followed.
        fs::remove_file(dir.join("games")).unwrap();
        fs::create_dir(dir.join("elsewhere")).unwrap();
        symlink(dir.join("elsewhere"), dir.join("games")).unwrap();
        assert!(matches!(
            Unix.open(&place),
            Err(NotOpened::NoFolder("a link"))
        ));
        // The same names on a volume that is not this one: that
        // volume is away, whether a folder, a link, a file or nothing
        // is at the path now. None of that is an answer about the
        // folder that was named.
        let on_another_volume = |path: &std::path::Path| Place {
            volume: "device 4294967295".to_owned(),
            names: place_at(&dir)
                .names
                .into_iter()
                .chain(
                    path.strip_prefix(&dir)
                        .unwrap()
                        .iter()
                        .map(|name| name.to_string_lossy().into_owned()),
                )
                .collect(),
        };
        fs::write(dir.join("a-file"), "x").unwrap();
        for at in [
            "elsewhere",
            "games",
            "a-file",
            "nothing",
            "nothing/below/it",
        ] {
            let opened = Unix.open(&on_another_volume(&dir.join(at)));
            assert!(
                matches!(opened, Err(NotOpened::NoVolume)),
                "{at}: {opened:?}"
            );
        }
        // On its own volume, nothing is there, also where the folders
        // above it are gone as well: the nearest one that is there is
        // on the volume.
        let gone = Place {
            volume: place.volume.clone(),
            names: on_another_volume(&dir.join("nothing/below/it")).names,
        };
        assert!(matches!(Unix.open(&gone), Err(NotOpened::NotThere)));
        for bad in [
            Place {
                volume: "C:".to_owned(),
                names: Vec::new(),
            },
            Place {
                volume: place.volume.clone(),
                names: vec!["..".to_owned()],
            },
            Place {
                volume: place.volume.clone(),
                names: vec!["a/b".to_owned()],
            },
        ] {
            assert!(
                matches!(Unix.open(&bad), Err(NotOpened::Failed(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_volume_at_a_place_is_the_one_that_a_folders_number_begins_with() {
        let (_keep, dir) = folder();
        fs::create_dir(dir.join("games")).unwrap();
        let place = place_at(&dir.join("games"));
        let number = Unix
            .number_of(&File::open(dir.join("games")).unwrap())
            .unwrap();
        assert!(Unix.is_the_volume_of(&place, &number).unwrap());
        // Also when the folder is gone: the question is about the
        // volume.
        fs::remove_dir(dir.join("games")).unwrap();
        assert!(Unix.is_the_volume_of(&place, &number).unwrap());
        // A number of another volume, with the rest as it was.
        let (volume, rest) = number.split_once('-').unwrap();
        let elsewhere = format!("{volume}0-{rest}");
        assert!(!Unix.is_the_volume_of(&place, &elsewhere).unwrap());
        // A place that names no device is no place of this system's.
        let nowhere = Place {
            volume: "somewhere".to_owned(),
            names: place.names.clone(),
        };
        assert!(Unix.is_the_volume_of(&nowhere, &number).is_err());
    }

    #[test]
    fn a_folders_number_stays_with_it_and_a_new_folder_of_its_name_has_another() {
        let (_keep, dir) = folder();
        fs::create_dir(dir.join("games")).unwrap();
        let number = Unix
            .number_of(&File::open(dir.join("games")).unwrap())
            .unwrap();
        // Asked again, renamed, moved, and with something put into it.
        assert_eq!(
            Unix.number_of(&File::open(dir.join("games")).unwrap())
                .unwrap(),
            number
        );
        fs::create_dir(dir.join("other")).unwrap();
        fs::rename(dir.join("games"), dir.join("other").join("Games")).unwrap();
        fs::write(dir.join("other").join("Games").join("file"), "x").unwrap();
        assert_eq!(
            Unix.number_of(&File::open(dir.join("other").join("Games")).unwrap())
                .unwrap(),
            number
        );
        // Removed, and a folder made under the name it had: on the file
        // systems that give the number of the old folder to the new
        // one, the moment at which it was made tells the two apart.
        fs::remove_dir_all(dir.join("other")).unwrap();
        fs::create_dir(dir.join("games")).unwrap();
        assert_ne!(
            Unix.number_of(&File::open(dir.join("games")).unwrap())
                .unwrap(),
            number
        );
        // And two folders that are there together have two numbers.
        fs::create_dir(dir.join("games2")).unwrap();
        assert_ne!(
            Unix.number_of(&File::open(dir.join("games")).unwrap())
                .unwrap(),
            Unix.number_of(&File::open(dir.join("games2")).unwrap())
                .unwrap()
        );
    }

    #[test]
    fn who_else_can_write_is_read_from_the_owner_and_the_rights() {
        let (_keep, dir) = folder();
        let games = dir.join("games");
        fs::create_dir(&games).unwrap();
        let own = fs::metadata(&games).unwrap().uid();
        let look = |mode: u32| {
            fs::set_permissions(&games, fs::Permissions::from_mode(mode)).unwrap();
            Unix.others_who_can_write(&File::open(&games).unwrap())
                .unwrap()
        };
        let owner: Vec<String> = if own == 0 {
            Vec::new()
        } else {
            vec![format!(
                "it belongs to the user uid {own}, who can put files into it and change who else may"
            )]
        };
        // Who owns it, as an entry of the list keeps it.
        assert_eq!(
            Unix.owner_of(&File::open(&games).unwrap()).unwrap(),
            format!("uid {own}")
        );
        // Closed to everybody but its owner.
        assert_eq!(look(0o755), owner);
        // Open to everybody, with and without the mark that keeps one
        // user from removing another's files.
        for mode in [0o777, 0o1777, 0o757] {
            let others = look(mode);
            assert_eq!(
                others.last().map(String::as_str),
                Some("every user of this computer can put files into it"),
                "{mode:o}"
            );
            assert_eq!(others.len(), owner.len() + 1);
        }
        // Open to a group, which is said unless it is the system's own.
        let group = fs::metadata(&games).unwrap().gid();
        let others = look(0o775);
        if group == 0 {
            assert_eq!(others, owner);
        } else {
            assert_eq!(
                others.last().unwrap(),
                &format!("the users of the group gid {group} can put files into it")
            );
        }
    }

    #[test]
    fn the_folders_in_a_folder_are_its_folders_and_no_links_or_files() {
        use std::os::unix::ffi::OsStrExt;

        let (_keep, dir) = folder();
        for name in ["b", "a", "c"] {
            fs::create_dir(dir.join(name)).unwrap();
        }
        fs::write(dir.join("a-file"), "x").unwrap();
        symlink(dir.join("a"), dir.join("a-link")).unwrap();
        fs::create_dir(dir.join(std::ffi::OsStr::from_bytes(&[0xff]))).unwrap();

        let listed = Unix.folders_in(&place_at(&dir)).unwrap();
        assert_eq!(listed.folders, ["a", "b", "c"]);
        assert_eq!(listed.without_a_place, 1);
        assert!(Unix.folders_in(&place_at(&dir).of("not-there")).is_err());
    }
}
