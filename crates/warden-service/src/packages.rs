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
//! And before either name is asked for in a folder, the folder itself
//! is asked whether its content is kept elsewhere: a folder that a
//! cloud service fills in. In such a folder a name that is not there
//! can be a question to that service, which answers when it likes. A
//! scan does not go into such a folder, so no file that it reads lies
//! below one that a listing has shown it. But the folders above where
//! a scan starts were listed by nobody, and the search goes up through
//! them. At such a folder the search ends, with no name asked for in
//! it.
//!
//! Where the search ends, the check is told why. The scan of the file
//! is over by then and is not undone: the finding stays as it is, with
//! the reason beside it.
//!
//! # The log
//!
//! A log that is handed to the way is told of a search that ended:
//! why, and where the file is. Whoever can write files can have as
//! many searches end as there are files with a finding that gives way,
//! and a log has a size at which its oldest lines go. So only the
//! first [`WRITTEN_ONE_BY_ONE`] are written, and the rest are counted:
//! [`ByWhereItIs::take_ended`] says how many, and begins anew. Whoever
//! runs a scan asks it when the scan is over.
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
use std::sync::Arc;

use warden_trust::package::{
    BLOCK_MAP_FILE, ByPlace, FOLDERS_ASKED, Reached, SIGNATURE_FILE, Sought,
};

use std::sync::atomic::{AtomicU64, Ordering};

use warden_engine::text::printable;

use crate::Log;
use crate::places::{NotOpened, Place, System, Unopened};

/// How many searches that ended are written to the log one by one,
/// counted from when the count was last taken. Those after them are
/// only counted.
pub const WRITTEN_ONE_BY_ONE: u64 = 8;

/// The way to a file's package by where the open file is: see the
/// [module](self).
pub struct ByWhereItIs {
    system: Arc<dyn System>,
    log: Option<Arc<Log>>,
    /// How many searches have ended since the count was last taken.
    ended: AtomicU64,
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

/// The same folder as the one that a sentence is about.
fn the_folder(up: usize) -> String {
    match up {
        0 => "the file's own folder".to_owned(),
        1 => "the folder above the file's".to_owned(),
        up => format!("the folder {up} above the file's"),
    }
}

impl ByWhereItIs {
    /// The way, asking `system`.
    #[must_use]
    pub fn new(system: Arc<dyn System>) -> Self {
        Self {
            system,
            log: None,
            ended: AtomicU64::new(0),
        }
    }

    /// The same, with a line to `log` for a search that ends before it
    /// comes to an answer: why the search ended, and where the file
    /// is. Only the first [`WRITTEN_ONE_BY_ONE`] are written, see
    /// [the module](self#the-log). The line names a place, so `log` is
    /// one that is closed to the users of the computer.
    #[must_use]
    pub fn telling(mut self, log: Arc<Log>) -> Self {
        self.log = Some(log);
        self
    }

    /// How many searches have ended before they came to an answer since
    /// this was last asked, and how many of them were not written to
    /// the log. The count begins anew with the question.
    ///
    /// The count is this way's, and not a scan's. The service hands
    /// one way to its scans on a schedule and to no scan of a caller,
    /// runs those scans one at a time and asks at the end of each, so
    /// what was counted between two questions is one scan's. But for
    /// this: a scan that was given up, whose thread comes back while
    /// the next scan runs, can end one more search on its way out,
    /// and that one is counted with the next scan's. It is a number in
    /// a line of the log, and is left so.
    pub fn take_ended(&self) -> (u64, u64) {
        let ended = self.ended.swap(0, Ordering::SeqCst);
        (ended, ended.saturating_sub(WRITTEN_ONE_BY_ONE))
    }

    /// Counts a search that ended, and writes it to the log if it is
    /// one of the first. `at` is where the file is, if the system said.
    fn ended(&self, why: &str, at: Option<&Place>) {
        let so_far = self.ended.fetch_add(1, Ordering::SeqCst);
        let Some(log) = &self.log else {
            return;
        };
        if so_far >= WRITTEN_ONE_BY_ONE {
            return;
        }
        // The reason first: a line has a length at which it is cut, and
        // the place is the long part. What Windows says in an error and
        // what a file is called are not this program's words, so the
        // line is made safe to print as a whole.
        let line = match at {
            Some(place) => format!(
                "the search for a file's package ended before it came to one: {why}; the file \
                 is at {}",
                crate::exclusions::shown(&self.system.written(place))
            ),
            None => format!("the search for a file's package ended before it came to one: {why}"),
        };
        log(&printable(&line, crate::log::MAX_LINE));
    }

    /// Whether a name may be asked for in the open folder that is `up`
    /// above the file's own: not in one whose content is kept
    /// elsewhere.
    ///
    /// # Errors
    ///
    /// With why the search ends at this folder.
    fn may_be_asked(&self, folder: &File, up: usize) -> Result<(), String> {
        match self.system.content_is_elsewhere(folder) {
            Ok(false) => Ok(()),
            Ok(true) => Err(format!(
                "the content of {} is not on this disk, and the service asks for no name in \
                 such a folder",
                the_folder(up)
            )),
            Err(error) => Err(format!(
                "{} did not say whether its content is on this disk: {error}",
                the_folder(up)
            )),
        }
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
        match self.system.content_is_elsewhere(&open) {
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
            self.may_be_asked(folder, up)?;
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
                self.ended(&why, None);
                return Sought::Ended(why);
            }
        };
        match self.search(&place) {
            Ok(Some(reached)) => Sought::Package(reached),
            Ok(None) => Sought::NoPackage,
            Err(why) => {
                self.ended(&why, Some(&place));
                Sought::Ended(why)
            }
        }
    }
}
