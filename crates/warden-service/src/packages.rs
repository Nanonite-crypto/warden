//! The way to a file's package for a scan that goes by no name.
//!
//! The files of an app from the Microsoft Store carry no signature of
//! their own. The app's package is signed as a whole, and two files in
//! its folder say so: a list of every file with the digests of its
//! blocks, and the signature over that list. The check of who signed a
//! file finds a package by the names of the folders above the file's
//! path ([`warden_trust::package::locate`]), and asks for the two files
//! by their paths.
//!
//! A scan that the service makes with its own rights may not go that
//! way. The service reads more than the people who can write where it
//! scans, and a path is gone through anew at every opening: whoever
//! can write above a file can make the path of "the list of this
//! package" lead to a file that only the service may read. So such a
//! scan is handed its files open, and its check goes by no name. On its
//! own that would mean that it looks for no package, and a finding in a
//! file of an app that nobody doubts would be reported in every scan of
//! the folder in which Windows keeps those apps.
//!
//! [`ByWhereItIs`] is the other way to a package, which goes by what
//! the system says of the open file and by nothing that anybody wrote:
//!
//! 1. The open file is asked where it is: its volume, and the names
//!    from the volume's top ([`Places::place_of`]).
//! 2. The folders on that way are opened from the top of the volume,
//!    each by its name from the one before it and as what it is, with
//!    no link gone through, and each to be told about it and for no
//!    more ([`System::open_the_way`]).
//! 3. The two files of a package are asked for by their names, from the
//!    file's own folder upwards, as a scan opens a file by its name
//!    from an open folder ([`Tree::file`]): as files, through no link,
//!    and without waiting for a program that holds one. The first
//!    folder that has both is the package, and nothing above it is
//!    asked. At most [`FOLDERS_ASKED`] folders are asked, the file's own
//!    included, which is as many as the search by names asks.
//! 4. The two files are handed to the check open, with the names that
//!    lead from the package's folder to the file. What they say is held
//!    against the bytes that were scanned there, as on the other way.
//!
//! # What can stand under one of the two names
//!
//! | What is there | What the search does |
//! |---|---|
//! | Nothing | This folder is no package, and the search goes on upwards |
//! | A folder, or anything else that is neither a file nor a link | The same: it is not the file, and nothing is gone into |
//! | A link | The search ends with no package. The link is not gone through |
//! | Something that the system refuses, or a file that another program holds | The search ends with no package |
//! | A file whose content is not on this disk | The search ends with no package. Nothing is read through what was opened |
//!
//! Where the search ends, the check is told why, and so is the log if
//! there is one. The scan of the file is over by then and is not
//! undone: the finding stays as it is, with the reason beside it.
//!
//! On Windows the rows are cut where Windows cuts them. A link that was
//! made as a folder's, which is a junction or a symbolic link for a
//! folder, is answered as a folder is, wherever it leads: the search
//! goes on, and going on clears nothing by itself, since a package that
//! is found further up still has to vouch for the bytes. A link that
//! was made as a file's is answered as a link. On other systems every
//! link is a link.
//!
//! The second of the two names is asked for only in a folder that has
//! a file under the first. A folder without the first is no package,
//! whatever stands under the second.
//!
//! A listing says beforehand that the content of a file is not on this
//! disk, and a scan does not open such a file at all. This search lists
//! no folder: it opens each to be told about it and for no more, so
//! that a program which holds a folder above cannot keep a package
//! from every file in it. So one of the two files is opened first and
//! asked afterwards, and what is read is nothing.
//!
//! # What it opens with the service's rights
//!
//! Nothing is trusted for where it lies. Whoever can write above a file
//! can put two such files there, and they are read, with bounds, by
//! readers that are fuzzed; a signature that Windows does not trace to
//! a publisher of the list vouches for nothing. What the way there must
//! not do is open something with the service's rights that a user chose
//! by a name, and it does not: it opens the folders that are on the
//! real way from the top of the volume to the open file, and in them
//! two names that are the check's own.
//!
//! [`Places::place_of`]: crate::places::Places::place_of
//! [`Tree::file`]: crate::places::Tree::file

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::sync::Arc;

use warden_trust::package::{
    BLOCK_MAP_FILE, ByPlace, FOLDERS_ASKED, Reached, SIGNATURE_FILE, Sought,
};

use crate::Log;
use crate::places::{NotOpened, Place, System, Unopened};

/// The way to a file's package by where the open file is: see the
/// [module](self).
pub struct ByWhereItIs {
    system: Arc<dyn System>,
    log: Option<Arc<Log>>,
}

impl std::fmt::Debug for ByWhereItIs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ByWhereItIs")
            .field("logs", &self.log.is_some())
            .finish_non_exhaustive()
    }
}

/// Which folder one of the two names was asked for in, counted from
/// the file's own: as words that go after the name and a comma.
fn above(up: usize) -> String {
    match up {
        0 => "in the file's own folder".to_owned(),
        1 => "in the folder above the file's".to_owned(),
        up => format!("{up} folders above the file's"),
    }
}

/// Whether the content of an open file is kept elsewhere than on this
/// disk, as the system marks such a file. Nothing is marked so on a
/// system other than Windows.
fn content_is_elsewhere(open: &File) -> io::Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        Ok(warden_engine::tree::content_is_elsewhere(
            open.metadata()?.file_attributes(),
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = open;
        Ok(false)
    }
}

impl ByWhereItIs {
    /// The way, asking `system`.
    #[must_use]
    pub fn new(system: Arc<dyn System>) -> Self {
        Self { system, log: None }
    }

    /// The same, with a line to `log` for every search that ends before
    /// it comes to an answer: where the file is, and why the search
    /// ended. The line names a place, so `log` is one that is closed to
    /// the users of the computer.
    #[must_use]
    pub fn telling(mut self, log: Arc<Log>) -> Self {
        self.log = Some(log);
        self
    }

    /// One of the two files of a package, asked for by its name in an
    /// open folder that is `up` above the file's own. `None` if the
    /// folder has no file of that name, which makes it no package.
    ///
    /// # Errors
    ///
    /// With why the search ends here: see the table of the
    /// [module](self).
    fn one_of_the_two(&self, folder: &File, name: &str, up: usize) -> Result<Option<File>, String> {
        let open = match self.system.file(folder, OsStr::new(name)) {
            Ok(open) => open,
            // No such name, or something that is not the file and is
            // not gone into: this folder is no package.
            Err(Unopened::NotThere | Unopened::Other(_)) => return Ok(None),
            Err(Unopened::Link) => {
                return Err(format!(
                    "{name}, {}, is a link, and the service does not go through a link to see \
                     what is behind it",
                    above(up)
                ));
            }
            Err(Unopened::Held) => {
                return Err(format!(
                    "{name}, {}, is held back by another program, and the service does not wait \
                     for that",
                    above(up)
                ));
            }
            Err(Unopened::Failed(error)) => {
                return Err(format!("{name}, {}, was not opened: {error}", above(up)));
            }
        };
        match content_is_elsewhere(&open) {
            Ok(false) => Ok(Some(open)),
            Ok(true) => Err(format!(
                "the content of {name}, {}, is not on this disk, and the service does not fetch it",
                above(up)
            )),
            Err(error) => Err(format!(
                "{name}, {}, did not say whether its content is on this disk: {error}",
                above(up)
            )),
        }
    }

    /// The search, for a file that is at `place`.
    ///
    /// # Errors
    ///
    /// With why the search ended before it came to an answer.
    fn search(&self, place: &Place) -> Result<Option<Reached>, String> {
        let Some((_, folders)) = place.names.split_last() else {
            return Err("what is open is the top of a volume, and no file".to_owned());
        };
        let its_folder = Place {
            volume: place.volume.clone(),
            names: folders.to_vec(),
        };
        // Down from the top of the volume to the file's own folder,
        // and every folder on the way stays open: the two names are
        // asked for in them, from the last one upwards.
        let way = self
            .system
            .open_the_way(&its_folder)
            .map_err(|not_opened| match not_opened {
                NotOpened::NotThere => {
                    "nothing is where the system said that the file's folder is".to_owned()
                }
                NotOpened::NoVolume => "the volume that the file is on is not there".to_owned(),
                NotOpened::NoFolder(what) => {
                    format!("there is {what} where the system said that the file's folder is")
                }
                NotOpened::Failed(error) => {
                    format!("a folder on the way to the file was not opened: {error}")
                }
            })?;
        for (up, folder) in way.iter().rev().enumerate().take(FOLDERS_ASKED) {
            let Some(block_map) = self.one_of_the_two(folder, BLOCK_MAP_FILE, up)? else {
                continue;
            };
            let Some(signature) = self.one_of_the_two(folder, SIGNATURE_FILE, up)? else {
                continue;
            };
            // The folder that has both is `up` above the file's own, so
            // that many names fewer lead to it, and the rest lead from
            // it to the file.
            let Some(at) = folders.len().checked_sub(up) else {
                return Err(
                    "the way to the file has more folders than its place has names".to_owned(),
                );
            };
            return Ok(Some(Reached {
                signature,
                block_map,
                name: place.names[at..].join("\\"),
                place: self.system.written(&Place {
                    volume: place.volume.clone(),
                    names: folders[..at].to_vec(),
                }),
            }));
        }
        Ok(None)
    }
}

impl ByPlace for ByWhereItIs {
    fn package_of(&self, open: &File) -> Sought {
        let place = match self.system.place_of(open) {
            Ok(place) => place,
            Err(error) => {
                let why = format!("the open file was not told where it is: {error}");
                if let Some(log) = &self.log {
                    log(&format!(
                        "the search for the package of a file ended before it came to one: {why}"
                    ));
                }
                return Sought::Ended(why);
            }
        };
        match self.search(&place) {
            Ok(Some(reached)) => Sought::Package(reached),
            Ok(None) => Sought::NoPackage,
            Err(why) => {
                if let Some(log) = &self.log {
                    log(&format!(
                        "the search for the package of the file at {} ended before it came to \
                         one: {why}",
                        self.system.written(&place)
                    ));
                }
                Sought::Ended(why)
            }
        }
    }
}
