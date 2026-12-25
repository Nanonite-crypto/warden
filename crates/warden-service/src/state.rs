//! What the service keeps from one run to the next.
//!
//! Each part of the state is a small file of JSON in a folder that the
//! service is given: the installed service's own folder, which is closed
//! to the users of the computer, or the folder that a service in a
//! terminal was started with. A service without a folder keeps nothing.
//!
//! # A file is replaced as a whole
//!
//! A change is written to a new file beside the old one, written through
//! to the disk, and put in the old one's place in one step. So what is
//! under the part's name is the old file or the new one and never half
//! of each, whenever the program ends, and whenever the power goes on a
//! file system that replaces a name in one step, as NTFS and the common
//! ones of Linux do. The new file is always one that this program made:
//! a file that is in the way under its name is removed first, so that
//! what takes the part's place has the access rights that the folder
//! gives a new file, and not those of a file that somebody put there.
//!
//! # A file that cannot be used
//!
//! does not stop the service, and is not passed over in silence. A file
//! that is not there means the defaults. Three other cases are told
//! apart, because the right thing to do differs:
//!
//! - **It cannot be opened or read at this moment.** A backup holds it,
//!   or the disk fails. It is tried a few times. Then the defaults are
//!   used, the file is left where it is, and changes to this part are
//!   refused: a file that was only busy must not be written over.
//! - **It was read, and is not what it should be.** It is put aside under
//!   another name, never over a file that was put aside before, and the
//!   defaults are used.
//! - **It was written by a newer program.** It is left alone, the
//!   defaults are used, and changes are refused.
//!
//! In each case [`Part::notes`] says so for as long as it is so, for
//! `status` and for the log. For a file that was put aside, that is until
//! somebody who may has set this part of the state again, and it is told
//! from the file put aside still being there: a note in memory would be
//! gone with the next start, and the service would then say nothing
//! about a file that is simply missing.
//!
//! # A file that somebody else could have written
//!
//! The installed service's folder is closed to the users of the
//! computer. That says who may put a file into the folder, and not who
//! may write to a file that is in it: a file has access rights of its
//! own, and one that an administrator moved there brought them along.
//! So a service that runs with more rights than its callers has every
//! file of its state looked at before it reads it or adds to it, by
//! whoever knows what "closed" means on the system: see [`Vetting`]. A
//! file that does not pass is put aside like one that is not what it
//! should be, and for the same reason: what it holds is not known to
//! be what somebody who may set it.
//!
//! A file there that the service itself is refused, the look at it or
//! the opening, is not a file that the service made either, and it is
//! not a file that is only busy. It is tried a few times, as a busy one
//! is, and then the service tries to put it aside.
//!
//! # A file that is in the way
//!
//! On Windows the move can be refused as well, which CI showed: a file
//! whose access rights give the system nothing was neither looked at
//! nor moved away by a service that has kept none of the system's
//! privileges for that. Such a file is not to be used and is still
//! there. What is left is to put another file in its place, and that
//! the service could do on CI's Windows, to a file that leaves the
//! system out and to one that refuses it by name. Windows documents a
//! right on a folder to delete what is in it, and the service has
//! every right on its folder. It could not do so to a file like that
//! which is marked read-only besides: Windows puts no file in the
//! place of one that is marked so, and taking the mark off asks for a
//! right on that file.
//!
//! The service does not do that by itself to a part of the state. It
//! has not read what that file holds, and it may be what somebody set.
//! The part stands as [`Standing::InTheWay`], with the defaults
//! and a note that says so at every start, and the next time somebody
//! who may changes the part, the new file takes the place of the one
//! that was in the way: that somebody has then said what the part is to
//! be. If the new file is refused too, the change is refused, with what
//! is to be done about the file ([`NotChanged::InTheWay`]). A file that
//! is only busy, or one that a newer program wrote, is never replaced
//! like that. For a file of lines, a log or a record, see
//! [`open_lines`].
//!
//! # When a layout changes
//!
//! A file says the number of its layout. A program that adds a field
//! raises the number and says in [`Stored::from_older`] how a file of a
//! number before it is read; one that meets a higher number than its
//! own leaves the file alone, and one that meets a lower number that it
//! has no way to read puts the file aside. A field that a program does
//! not know, in a file of a layout that it does know, makes the file
//! one that is not what it should be: half of what somebody set is not
//! what they set.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use warden_engine::text::printable;

use crate::log::{FileLog, not_read_only, put_in_place};

/// The largest file of state that is read. One that is larger is not
/// what the service wrote.
const MAX_BYTES: u64 = 1024 * 1024;

/// How often a file that cannot be opened or read is tried.
pub(crate) const TRIES: u32 = 5;

/// How long is waited between two tries.
pub const PAUSE: Duration = Duration::from_millis(200);

/// How many files that were put aside and have been seen are kept for
/// one part. Older ones are removed.
const SEEN_KEPT: usize = 3;

/// How many characters of what is wrong with a file go into a sentence
/// about it.
const REASON_CHARS: usize = 300;

/// What marks a file that was put aside, after the part's own name.
const BROKEN: &str = ".broken-";

/// What is added to the name of a file that was put aside once the part
/// has been set again.
const SEEN: &str = ".seen";

/// The look at a file of the state before it is used, where the folder
/// of the state is one that the users of the computer are kept out of:
/// whether nobody but the service's own side can change the file. The
/// inner error says why not, in words that go into a sentence after
/// "it is not closed to the users of this computer:". The outer one is
/// for a file that could not be opened or asked.
pub type Vetting<'a> = dyn Fn(&Path) -> io::Result<Result<(), String>> + Sync + 'a;

/// The same look, as a service keeps it: the state is read when the
/// service starts, and a part of it that could not be read then is
/// read again later ([`Part::read_again`]), with the same look.
pub type KeptVetting = Arc<dyn Fn(&Path) -> io::Result<Result<(), String>> + Send + Sync>;

/// One part of the state, as it is laid out in its file.
pub trait Stored: Serialize + DeserializeOwned + Default + Clone {
    /// The file's name in the folder of the state.
    const FILE: &'static str;
    /// What the part is called in a sentence: "the settings".
    const CALLED: &'static str;
    /// The number of this layout. A file says which layout it has, and
    /// one with a higher number was written by a newer program.
    const LAYOUT: u32;
    /// What holds while the part's file cannot be used, as a sentence
    /// says it: the part is then what it is without a file. For most
    /// parts that is "the defaults"; a part whose empty state has a
    /// plainer name says that.
    const DEFAULTS: &'static str = "the defaults are in use";
    /// What ends the saying about a file of this part that was put
    /// aside, as the words after "this is said until". `None` for a
    /// part that an administrator sets as itself: then it is "an
    /// administrator has set" the part "again".
    const SAID_UNTIL: Option<&'static str> = None;
    /// What tries to put a new file in the place of one that is in the
    /// way, as the beginning of a sentence. `None` for a part that an
    /// administrator sets as itself: then it is "The next change that
    /// an administrator makes to" the part.
    const REPLACED_BY: Option<&'static str> = None;
    /// What is said of the part while its file could not be read, as
    /// the words after the reason and a colon, for a part that the
    /// service reads again by itself ([`Part::read_again`]). `None` for
    /// a part that is read when the service starts and at no other
    /// time: of such a one it is said that what holds without its file
    /// holds, and that nothing can be changed until a start of the
    /// service has read it.
    const WHILE_UNREAD: Option<&'static str> = None;

    /// What the part is while a file of it cannot be used, and for as
    /// long as one that was put aside has not been seen to: what stands
    /// in for what somebody may have set.
    ///
    /// For most parts that is what the part is without any file. It is
    /// its own thing all the same, because the two are not the same
    /// case. Where there never was a file, nobody chose anything, and
    /// the program's own choice holds. Where there was one, somebody
    /// may have chosen otherwise in it, and what the file held is not
    /// known. A part whose default does something that cannot be taken
    /// back says the careful value here.
    fn in_place_of_what_was_set() -> Self {
        Self::default()
    }

    /// Brings the fields of a file of the older layout `layout` to the
    /// current one, and says whether it could. What an older program
    /// wrote has to be read by the one that comes after it: a setting
    /// that an update loses is a setting that somebody set and that
    /// does not hold. A part that has had one layout so far knows no
    /// older one, which is what this says unless it is written anew.
    fn from_older(_layout: u32, _fields: &mut serde_json::Map<String, Value>) -> bool {
        false
    }
}

/// The settings are kept as they travel: the file has what a caller is
/// told, and its layout's number.
///
/// Layout 2 has the second setting, whether lists of revoked
/// certificates are fetched.
impl Stored for warden_ipc::Settings {
    const FILE: &'static str = "settings.json";
    const CALLED: &'static str = "the settings";
    const LAYOUT: u32 = 2;
    /// Not only the defaults: see
    /// [`in_place_of_what_was_set`](Self::in_place_of_what_was_set).
    const DEFAULTS: &'static str =
        "the defaults are in use, with the lists of revoked certificates switched off";

    /// As the program comes, but for one thing: no list of revoked
    /// certificates is fetched. That is the one setting which does
    /// something outside the computer, and somebody may have switched
    /// it off in the file that cannot be used. A request that goes out
    /// against such a word cannot be taken back, and a list that is not
    /// fetched costs some reports. So the lists are off until somebody
    /// who may switches them on: shown as off, off for every scan, and
    /// written as off by the next change that does not name them.
    fn in_place_of_what_was_set() -> Self {
        Self {
            revocation_lists: false,
            ..Self::default()
        }
    }

    /// A file of layout 1 says how archives are handled and nothing
    /// about lists of revoked certificates, which no service fetched
    /// then. Nobody set that either way, so it is what the program
    /// comes with, as on a computer that has no file of settings: an
    /// update must not make two computers differ by whether somebody
    /// once changed another setting there.
    fn from_older(layout: u32, fields: &mut serde_json::Map<String, Value>) -> bool {
        if layout != 1 {
            return false;
        }
        fields
            .entry("revocation_lists")
            .or_insert(Value::from(warden_ipc::REVOCATION_LISTS_BY_DEFAULT));
        true
    }
}

/// How a part of the state stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// As it should be: its file was read, or there is none and the
    /// defaults hold.
    Sound,
    /// The service was given no folder, so this part is the defaults and
    /// stays the defaults.
    NotKept,
    /// The file is there and could not be opened or read, with the
    /// reason. The defaults hold for this run, and the part cannot be
    /// changed.
    Unreadable(String),
    /// The file was written by a newer program, in this layout. The
    /// defaults hold, and the part cannot be changed.
    Newer(u32),
    /// In a folder that users are kept out of: the file is not the
    /// service's to use, because somebody else could have written it or
    /// because the service itself is refused it, and it could not be
    /// put aside, with the reason. The defaults hold. The part can be
    /// changed, and the file that is written then takes the place of
    /// this one.
    InTheWay(String),
}

/// One part of the state: what it is now, where it is kept, and how it
/// stands.
#[derive(Debug)]
pub struct Part<T> {
    folder: Option<PathBuf>,
    value: T,
    standing: Standing,
    /// The files of this part that were put aside and that nobody has
    /// seen to yet, by name.
    put_aside: Vec<String>,
    /// The file that this reading of the part put aside, with what was
    /// wrong with it.
    just_put_aside: Option<(String, String)>,
    /// How long is waited between two tries, of a file that is held.
    pause: Duration,
}

/// What a change of a part came to, beyond that it was made.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Done {
    /// The files of the part that had been put aside and that count as
    /// seen to since this change, by the names they had until now.
    pub seen_to: Vec<String>,
    /// Why the change, which was made and holds, may not outlast the
    /// power going at this moment: the folder could not be written
    /// through to the disk.
    pub not_through: Option<String>,
    /// If the new file took the place of one that was in the way
    /// ([`Standing::InTheWay`]): what was the matter with that one.
    /// What it held is gone, and the service never read it.
    pub replaced: Option<String>,
}

/// Why a part of the state was not changed.
#[derive(Debug, thiserror::Error)]
pub enum NotChanged {
    /// The service keeps no state.
    #[error("this service was started without a folder for its state, so {0} cannot be changed")]
    NotKept(&'static str),
    /// The part's file could not be read when the service started.
    #[error(
        "{called} could not be read when the service started ({reason}), and are not changed \
         before they were read: the file may hold what somebody set"
    )]
    Unreadable {
        /// What the part is called.
        called: &'static str,
        /// Why it could not be read.
        reason: String,
    },
    /// The part's file was written by a newer program.
    #[error(
        "{called} were written by a newer Warden (layout {found}, and this one reads {known}), \
         and this one does not write over them"
    )]
    Newer {
        /// What the part is called.
        called: &'static str,
        /// The layout that the file has.
        found: u32,
        /// The layout that this program reads.
        known: u32,
    },
    /// The part's file is in the way ([`Standing::InTheWay`]), and the
    /// new file could not be put in its place either.
    #[error(
        "{called} were not changed: the file {file} is one that the service can neither use \
         nor replace ({reason}; and a new file could not be put in its place: {source}). An \
         administrator has to remove that file, which may be marked read-only, and \
         {defaults} until then"
    )]
    InTheWay {
        /// What the part is called.
        called: &'static str,
        /// What holds without the part's file: [`Stored::DEFAULTS`].
        defaults: &'static str,
        /// The name of the part's file.
        file: &'static str,
        /// What was the matter with the file.
        reason: String,
        /// What the system said to the new file.
        source: io::Error,
    },
    /// The new file could not be written or put in place.
    #[error("{called} could not be written: {source}")]
    Write {
        /// What the part is called.
        called: &'static str,
        /// What the system said.
        source: io::Error,
    },
}

/// What reading a file came to.
enum Read_<T> {
    Missing,
    Value(T),
    /// Read, and not what it should be, with what is wrong with it.
    Broken(String),
    /// In a folder that users are kept out of: not read, because
    /// somebody else could have written it, with what the look found.
    NotOurs(String),
    Newer(u32),
    /// Not opened or not read to its end.
    Unreadable(io::Error),
    /// In a folder that users are kept out of: the service itself was
    /// refused the file, or the look at it.
    Denied(io::Error),
}

impl<T: Stored> Part<T> {
    /// The part of a service that keeps no state: the defaults.
    #[must_use]
    pub fn not_kept() -> Self {
        Self {
            folder: None,
            value: T::default(),
            standing: Standing::NotKept,
            put_aside: Vec::new(),
            just_put_aside: None,
            pause: PAUSE,
        }
    }

    /// Reads the part from its file in `folder`, as the top of this file
    /// describes. Never fails: what cannot be used is in
    /// [`standing`](Self::standing) and [`notes`](Self::notes).
    #[must_use]
    pub fn load(folder: &Path) -> Self {
        Self::load_with(folder, PAUSE, None)
    }

    /// [`load`](Self::load) from a folder that the users of the
    /// computer are kept out of: the file is used only if `vet` finds
    /// that none of them could have changed it.
    #[must_use]
    pub fn load_vetted(folder: &Path, vet: &Vetting<'_>) -> Self {
        Self::load_with(folder, PAUSE, Some(vet))
    }

    /// [`load`](Self::load) with a say in how long to wait between two
    /// tries to open the file, and with the look at the file if there
    /// is to be one.
    #[must_use]
    pub fn load_with(folder: &Path, pause: Duration, vet: Option<&Vetting<'_>>) -> Self {
        let path = folder.join(T::FILE);
        // A new file that never got its name is what the end of the
        // program left in the middle of a change. The change did not
        // happen: the file under the part's name is the one that counts.
        let _ = fs::remove_file(folder.join(format!("{}.new", T::FILE)));
        let mut tries = 0;
        let read = loop {
            tries += 1;
            match read::<T>(&path, vet) {
                Read_::Unreadable(_) | Read_::Denied(_) if tries < TRIES => thread::sleep(pause),
                other => break other,
            }
        };
        // A file that is not to be used is put aside. `stays` says how
        // the part stands if it cannot be.
        let mut just_put_aside = None;
        let mut aside = |what: String, stays: fn(String) -> Standing| match put_aside(&path) {
            Ok(name) => {
                just_put_aside = Some((name, what));
                Standing::Sound
            }
            Err(error) => stays(format!(
                "{what}, and the file could not be put aside: {error}"
            )),
        };
        // A file that cannot be used leaves the part as what stands in
        // for what somebody may have set, and not as what it is where
        // there never was a file: see `in_place_of_what_was_set`.
        let stands_in = T::in_place_of_what_was_set;
        let missing = matches!(read, Read_::Missing);
        let (value, standing) = match read {
            Read_::Missing => (T::default(), Standing::Sound),
            Read_::Value(value) => (value, Standing::Sound),
            Read_::Newer(layout) => (stands_in(), Standing::Newer(layout)),
            Read_::Unreadable(error) => (stands_in(), Standing::Unreadable(error.to_string())),
            // The service's own file, which is not what it should be.
            // If it cannot be moved, it may be only held by another
            // program at this moment: it is still in the way of a new
            // file, and still what somebody may want to look at.
            Read_::Broken(what) => (stands_in(), aside(what, Standing::Unreadable)),
            // In a folder that the users of the computer are kept out
            // of, a file that somebody else could have written is not
            // the service's to use, and neither is one that the service
            // itself may not open: the service did not make that one.
            // Nothing in such a file is the service's to go by, so if
            // it cannot be moved, the next change of the part puts a
            // new file in its place.
            Read_::NotOurs(what) => (stands_in(), aside(what, Standing::InTheWay)),
            Read_::Denied(error) => (
                stands_in(),
                aside(not_the_services(&error), Standing::InTheWay),
            ),
        };
        let put_aside = files_put_aside(folder, T::FILE);
        // No file, and one that was put aside and that nobody who may
        // has seen to: the start after the one that moved it. What that
        // file held is as little known now as it was then.
        let value = if missing && !put_aside.is_empty() {
            stands_in()
        } else {
            value
        };
        Self {
            folder: Some(folder.to_path_buf()),
            value,
            standing,
            put_aside,
            just_put_aside,
            pause,
        }
    }

    /// Reads the part again, if its file could not be read when it was
    /// last read ([`Standing::Unreadable`]) or could be neither used
    /// nor put aside ([`Standing::InTheWay`]): what
    /// [`load_with`](Self::load_with) does, once more, with the look
    /// that the service keeps for its state, and without a wait
    /// between the tries. A file that is in the way is tried to be put
    /// aside again by this. Returns whether the part stands otherwise
    /// than it did.
    ///
    /// This is for a part that the service itself goes by all the time
    /// and that nobody sets as themselves: for the others, what could
    /// not be read holds as unread until the service starts again, and
    /// what is said of them says so.
    pub fn read_again(&mut self, vet: Option<&Vetting<'_>>) -> bool {
        if !matches!(
            self.standing,
            Standing::Unreadable(_) | Standing::InTheWay(_)
        ) {
            return false;
        }
        let Some(folder) = self.folder.clone() else {
            return false;
        };
        let again = Self::load_with(&folder, Duration::ZERO, vet);
        if again.standing == self.standing {
            return false;
        }
        let pause = self.pause;
        *self = again;
        self.pause = pause;
        true
    }

    /// What the part is now.
    #[must_use]
    pub fn get(&self) -> &T {
        &self.value
    }

    /// How the part stands.
    #[must_use]
    pub fn standing(&self) -> &Standing {
        &self.standing
    }

    /// Whether the part may be other than what somebody set: a file of
    /// it is there and cannot be used, or one was put aside and nobody
    /// who may has set the part since. The part is then what
    /// [stands in](Stored::in_place_of_what_was_set) for what somebody
    /// may have set, and what the file held is not known.
    #[must_use]
    pub fn may_not_be_what_was_set(&self) -> bool {
        !matches!(self.standing, Standing::Sound | Standing::NotKept) || !self.put_aside.is_empty()
    }

    /// The file that the reading of this part put aside, by its new
    /// name, with what was wrong with it: for the one who read the part
    /// to write down that the part became the defaults just now. None
    /// if the file was as it should be, and for a file that an earlier
    /// run put aside.
    #[must_use]
    pub fn just_put_aside(&self) -> Option<(&str, &str)> {
        self.just_put_aside
            .as_ref()
            .map(|(name, what)| (name.as_str(), what.as_str()))
    }

    /// What somebody who looks after the computer has to know about this
    /// part, a sentence for each thing: nothing, if all is as it should
    /// be.
    #[must_use]
    pub fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        match &self.standing {
            Standing::Sound | Standing::NotKept => {}
            Standing::Unreadable(reason) => notes.push(match T::WHILE_UNREAD {
                None => format!(
                    "{} could not be read ({reason}): {}, the file {} is left \
                     as it is, and nothing can be changed here until a start of the service \
                     has read it",
                    T::CALLED,
                    T::DEFAULTS,
                    T::FILE
                ),
                Some(meanwhile) => format!(
                    "{} could not be read ({reason}): {meanwhile}, and the file {} is left \
                     as it is",
                    T::CALLED,
                    T::FILE
                ),
            }),
            Standing::Newer(layout) => notes.push(format!(
                "{} were written by a newer Warden (layout {layout}, and this one reads {}): \
                 {}, and the file {} is left as it is",
                T::CALLED,
                T::LAYOUT,
                T::DEFAULTS,
                T::FILE
            )),
            Standing::InTheWay(reason) => notes.push(format!(
                "the file of {} could not be used ({reason}): {}. {} \
                 tries to put a new file in \
                 the place of {}, and what that file holds is then gone",
                T::CALLED,
                T::DEFAULTS,
                T::REPLACED_BY.map_or_else(
                    || format!(
                        "The next change that an administrator makes to {}",
                        T::CALLED
                    ),
                    str::to_owned
                ),
                T::FILE
            )),
        }
        if !self.put_aside.is_empty() {
            let (named, older) = newest(&self.put_aside);
            notes.push(format!(
                "a file of {} that could not be used was put aside as {}{}: what it held is \
                 not in use, and this is said until {}",
                T::CALLED,
                named.join(", "),
                match older {
                    0 => String::new(),
                    1 => " and 1 older one".to_owned(),
                    more => format!(" and {more} older ones"),
                },
                T::SAID_UNTIL.map_or_else(
                    || format!("an administrator has set {} again", T::CALLED),
                    str::to_owned
                )
            ));
        }
        notes
    }

    /// Makes `value` the part, on the disk first and then here. After
    /// this, files of the part that were put aside count as seen to,
    /// and what comes back names them.
    ///
    /// # Errors
    ///
    /// If the part cannot be changed as it stands, or the new file could
    /// not be written or put in place. The part is then what it was,
    /// here and on the disk.
    pub fn set(&mut self, value: T) -> Result<Done, NotChanged> {
        self.replace(value, true)
    }

    /// Makes `value` the part as [`set`](Self::set) does, for a change
    /// that the service makes by itself. Nobody who may has looked at
    /// the part for it, so files of the part that were put aside are
    /// not seen to by this, and what is said about them goes on being
    /// said.
    ///
    /// # Errors
    ///
    /// As for [`set`](Self::set).
    pub fn set_by_the_service(&mut self, value: T) -> Result<Done, NotChanged> {
        self.replace(value, false)
    }

    /// Whether the part can be changed as it stands: what
    /// [`set`](Self::set) refuses before it writes anything, without
    /// writing anything. For a change that writes two parts and must
    /// not write the first if the second is not to be had.
    ///
    /// # Errors
    ///
    /// If the service keeps no state, or the part's file could not be
    /// read or was written by a newer program.
    pub fn can_be_set(&self) -> Result<(), NotChanged> {
        self.where_it_is_written().map(|_| ())
    }

    /// The folder that a change of the part is written to, if the part
    /// can be changed as it stands.
    fn where_it_is_written(&self) -> Result<PathBuf, NotChanged> {
        match (&self.folder, &self.standing) {
            (None, _) | (_, Standing::NotKept) => Err(NotChanged::NotKept(T::CALLED)),
            (_, Standing::Unreadable(reason)) => Err(NotChanged::Unreadable {
                called: T::CALLED,
                reason: reason.clone(),
            }),
            (_, Standing::Newer(found)) => Err(NotChanged::Newer {
                called: T::CALLED,
                found: *found,
                known: T::LAYOUT,
            }),
            (Some(folder), Standing::Sound | Standing::InTheWay(_)) => Ok(folder.clone()),
        }
    }

    fn replace(&mut self, value: T, by_somebody_who_may: bool) -> Result<Done, NotChanged> {
        let folder = self.where_it_is_written()?;
        // The file that is in the way, if it still is: somebody may
        // have removed it since the service started, and then nothing
        // is replaced by this.
        let in_the_way = match &self.standing {
            Standing::InTheWay(reason) if fs::symlink_metadata(folder.join(T::FILE)).is_ok() => {
                Some(reason.clone())
            }
            _ => None,
        };
        let written = write_whole(&folder, &value, self.pause);
        let (not_through, replaced) = match (written, in_the_way) {
            (Ok(not_through), replaced) => (not_through, replaced),
            // The new file was there, whole, and was refused the place
            // of the one that is in the way: that file is what has to
            // go, and the answer says so.
            (Err(NotWritten::Placed(source)), Some(reason)) => {
                return Err(NotChanged::InTheWay {
                    called: T::CALLED,
                    defaults: T::DEFAULTS,
                    file: T::FILE,
                    reason,
                    source,
                });
            }
            // Anything else is a change that could not be written, with
            // or without a file in the way: removing that file would
            // not have helped.
            (Err(NotWritten::Made(source) | NotWritten::Placed(source)), _) => {
                return Err(NotChanged::Write {
                    called: T::CALLED,
                    source,
                });
            }
        };
        self.value = value;
        self.standing = Standing::Sound;
        // Somebody who may has set the part again: what was put aside
        // has been seen to. The files stay, under a name that says so,
        // and only the newest few of them.
        let mut seen_to = Vec::new();
        if by_somebody_who_may {
            for name in std::mem::take(&mut self.put_aside) {
                if fs::rename(folder.join(&name), folder.join(format!("{name}{SEEN}"))).is_ok() {
                    seen_to.push(name);
                }
            }
            forget_the_oldest_seen(&folder, T::FILE);
            self.put_aside = files_put_aside(&folder, T::FILE);
        }
        Ok(Done {
            seen_to,
            not_through,
            replaced,
        })
    }
}

/// Reads and checks one file.
fn read<T: Stored>(path: &Path, vet: Option<&Vetting<'_>>) -> Read_<T> {
    // No file is the defaults, and nothing to look at.
    if let Err(error) = fs::symlink_metadata(path)
        && error.kind() == io::ErrorKind::NotFound
    {
        return Read_::Missing;
    }
    // Who could have written it comes before what it says, and before
    // the file is opened to be read: what is said about a file that is
    // not the service's is then why it is not.
    if let Some(vet) = vet {
        match vet(path) {
            Ok(Ok(())) => {}
            Ok(Err(why)) => return Read_::NotOurs(not_closed(&why)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Read_::Missing,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Read_::Denied(error);
            }
            Err(error) => return Read_::Unreadable(error),
        }
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Read_::Missing,
        Err(error) if vet.is_some() && error.kind() == io::ErrorKind::PermissionDenied => {
            return Read_::Denied(error);
        }
        Err(error) => return Read_::Unreadable(error),
    };
    let mut bytes = Vec::new();
    // One byte more than may be there, to tell a file of exactly the
    // limit from one that is larger.
    match (&mut file).take(MAX_BYTES + 1).read_to_end(&mut bytes) {
        Ok(_) => {}
        Err(error) => return Read_::Unreadable(error),
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Read_::Broken(format!("it is larger than {MAX_BYTES} bytes"));
    }
    let mut whole: Value = match serde_json::from_slice(&bytes) {
        Ok(whole) => whole,
        Err(error) => {
            return Read_::Broken(printable(&format!("it is not JSON: {error}"), REASON_CHARS));
        }
    };
    let Some(fields) = whole.as_object_mut() else {
        return Read_::Broken("it is not a JSON object".to_owned());
    };
    let layout = match fields.remove("layout").as_ref().and_then(Value::as_u64) {
        Some(layout) => u32::try_from(layout).unwrap_or(u32::MAX),
        None => return Read_::Broken("it does not say which layout it has".to_owned()),
    };
    if layout > T::LAYOUT {
        return Read_::Newer(layout);
    }
    if layout < T::LAYOUT && !T::from_older(layout, fields) {
        return Read_::Broken(format!(
            "it has the layout {layout}, which this program has no way to read"
        ));
    }
    match serde_json::from_value::<T>(whole) {
        Ok(value) => Read_::Value(value),
        // The error names what it met in the file, a field's name for
        // one, and a name can be as long as the file. What goes into a
        // sentence is a bounded piece of it, made safe to print.
        Err(error) => Read_::Broken(printable(
            &format!("it is not laid out as it should be: {error}"),
            REASON_CHARS,
        )),
    }
}

/// What is wrong with a file that did not pass the look at it.
fn not_closed(why: &str) -> String {
    printable(
        &format!("it is not closed to the users of this computer: {why}"),
        REASON_CHARS,
    )
}

/// What a look at a file that is no [`Part`] came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Looked {
    /// The file may be used, or there is none.
    Fine,
    /// It did not pass, and was put aside under this name.
    PutAside {
        /// The name it has now.
        name: String,
        /// What was the matter with it.
        why: String,
    },
    /// It is not to be used, and it is still where it was: it could not
    /// be put aside. The reason says both.
    Stuck {
        /// What was the matter with it, and why it could not be moved.
        why: String,
    },
}

/// Looks at the file at `path` with `vet`, if there is such a file, and
/// puts it aside if it does not pass or if the service is refused the
/// look: for a file of the state that is not a [`Part`], before it is
/// read or added to.
///
/// # Errors
///
/// If the file could not be asked for a reason other than that the
/// service is refused it: a file that is busy, a disk that fails. It is
/// then tried a few times first.
pub fn put_aside_unless_closed(
    path: &Path,
    vet: &Vetting<'_>,
    pause: Duration,
) -> io::Result<Looked> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Looked::Fine),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let mut tries = 0;
    let looked = loop {
        tries += 1;
        match vet(path) {
            Err(error) if tries < TRIES && error.kind() != io::ErrorKind::NotFound => {
                thread::sleep(pause);
            }
            looked => break looked,
        }
    };
    let why = match looked {
        Ok(Ok(())) => return Ok(Looked::Fine),
        Ok(Err(why)) => not_closed(&why),
        // Gone between the two looks.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Looked::Fine),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => not_the_services(&error),
        Err(error) => return Err(error),
    };
    Ok(match put_aside(path) {
        Ok(name) => Looked::PutAside { name, why },
        Err(error) => Looked::Stuck {
            why: format!("{why}, and the file could not be put aside: {error}"),
        },
    })
}

/// What was done about a file that was found where a file of lines is
/// to be, or where the one before it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cleared {
    /// It did not pass the look, or the opening, and was put aside
    /// under this name.
    PutAside {
        /// The name it has now.
        name: String,
        /// What was the matter with it.
        why: String,
    },
    /// A log that was not the service's to use and could not be put
    /// aside: a new file was put in its place, and what it held is
    /// gone.
    Replaced {
        /// What was the matter with it.
        why: String,
    },
    /// The file before this one, which was not the service's to use and
    /// could not be put aside. It is left where it is. Nothing is ever
    /// added to it and it is not read back; a log puts its next full
    /// file in its place, and a file of data holds instead.
    LeftAlone {
        /// Its name.
        name: String,
        /// What was the matter with it.
        why: String,
    },
}

/// Why a file of lines was not opened.
#[derive(Debug, thiserror::Error)]
pub enum NotOpened {
    /// A file is in its place that is not to be used and could not be
    /// moved, with what was the matter with it, and it is not replaced
    /// because its lines are data.
    #[error("{0}")]
    InTheWay(String),
    /// Anything else: the file could be neither made nor opened, or a
    /// look at what is there failed for a reason of the moment.
    #[error(transparent)]
    Failed(#[from] io::Error),
}

/// Opens the file of lines at `path`, in a folder that the users of the
/// computer are kept out of if `vet` is given. The file and the one
/// before it are looked at first, and one that does not pass is put
/// aside. So is the file itself if it passed and the service is then
/// refused the opening: with an empty list of access rights nobody but
/// the owner can change a file, and nobody can write to it either.
///
/// A file that is in the way, not to be used and not to be moved, is
/// dealt with by what it is:
///
/// - **A log** is replaced: a new file is put in its place. A log's
///   lines are worth less than a service that starts and says what it
///   found, and losing them is what a log does when it is full and
///   cannot be put aside.
/// - **A file of data** is not replaced: that is an error of its own
///   ([`NotOpened::InTheWay`]), and whoever opens the file says that
///   the data is not being kept, and what ends that.
/// - **The file before it**, of either kind, is left where it is.
///   Nothing is added to it, and it is not read back.
///
/// A file that another program holds at this moment is not in the
/// way. A log is tried as often as a look is, and is an error after
/// that. A file of data is opened without its file, and every line
/// tries again: see [`FileLog::not_opened`]. And a file that passed
/// the look and is refused the writing may be marked read-only, on
/// Windows: the mark is taken off, once, before the file is given up
/// on.
///
/// What comes back is the open file, and what was done about what was
/// found.
///
/// # Errors
///
/// If the file can be neither made nor opened, or a file that is in
/// the way could be dealt with in none of these ways.
pub fn open_lines(
    path: &Path,
    limit: u64,
    data: bool,
    vet: Option<&Vetting<'_>>,
    pause: Duration,
) -> Result<(FileLog, Vec<Cleared>), NotOpened> {
    let open = |path: &Path| {
        if data {
            FileLog::open_for_data(path, limit)
        } else {
            FileLog::open(path, limit)
        }
    };
    let Some(vet) = vet else {
        return Ok((open(path)?, Vec::new()));
    };
    // The file before this one is looked at before anything is opened
    // or replaced, as the file itself is: a look that fails for a
    // reason of the moment ends this with nothing written.
    let mut before = path.as_os_str().to_owned();
    before.push(".1");
    let before = PathBuf::from(before);
    let looked_before = put_aside_unless_closed(&before, vet, pause)?;
    let (lines, mut cleared) = open_cleared(path, data, Some(vet), pause, &open)?;
    match looked_before {
        Looked::Fine => {}
        Looked::PutAside { name, why } => cleared.push(Cleared::PutAside { name, why }),
        Looked::Stuck { why } => {
            lines.leave_the_one_before_alone(&why);
            cleared.push(Cleared::LeftAlone {
                name: before
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                why,
            });
        }
    }
    Ok((lines, cleared))
}

/// The part of [`open_lines`] that is about the file itself, for any
/// file of the state that is opened to be added to: the look at it, what
/// is done if it does not pass or is in the way, and the opening, by
/// `open`. `data` says whether what the file holds is data, which is not
/// replaced.
///
/// `open` is to say that the program is refused the file with
/// [`io::ErrorKind::PermissionDenied`], which is dealt with here, and
/// to cope with a reason of the moment in its own way: a log by an
/// error, which makes this try again, and a file of data by opening
/// without its file.
///
/// # Errors
///
/// As [`open_lines`].
pub fn open_cleared<T>(
    path: &Path,
    data: bool,
    vet: Option<&Vetting<'_>>,
    pause: Duration,
    open: &dyn Fn(&Path) -> io::Result<T>,
) -> Result<(T, Vec<Cleared>), NotOpened> {
    let Some(vet) = vet else {
        return Ok((open(path)?, Vec::new()));
    };
    let looked = put_aside_unless_closed(path, vet, pause)?;

    let mut cleared = Vec::new();
    // Not to be used and not to be moved: a log is replaced, data is
    // not.
    let replace = |why: String, cleared: &mut Vec<Cleared>| -> Result<T, NotOpened> {
        if data {
            return Err(NotOpened::InTheWay(why));
        }
        put_new_in_place_of(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("{why}, and no new file could be put in its place: {error}"),
            )
        })?;
        cleared.push(Cleared::Replaced { why });
        Ok(open(path)?)
    };
    let opened = match looked {
        Looked::Stuck { why } => replace(why, &mut cleared)?,
        looked => {
            if let Looked::PutAside { name, why } = looked {
                cleared.push(Cleared::PutAside { name, why });
            }
            // A file that another program holds at this moment is
            // tried as often as a look that fails. A file of data does
            // not come here with that: it is opened without its file
            // and tries again with every line.
            let mut tries = 0;
            let opened = loop {
                tries += 1;
                match open(path) {
                    Err(error)
                        if tries < TRIES
                            && !matches!(
                                error.kind(),
                                io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                            ) =>
                    {
                        thread::sleep(pause);
                    }
                    // It passed the look, so it is the service's own,
                    // and the service may not write to it: it may be
                    // marked read-only. The mark is taken off, once.
                    Err(error) if tries == 1 && error.kind() == io::ErrorKind::PermissionDenied => {
                        not_read_only(path);
                    }
                    opened => break opened,
                }
            };
            match opened {
                Ok(opened) => opened,
                // It passed the look, and the service may not write to
                // it all the same.
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    let why = not_the_services(&error);
                    match put_aside(path) {
                        Ok(name) => {
                            cleared.push(Cleared::PutAside { name, why });
                            open(path)?
                        }
                        Err(error) => replace(
                            format!("{why}, and the file could not be put aside: {error}"),
                            &mut cleared,
                        )?,
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    };
    Ok((opened, cleared))
}

/// Makes a new, empty file and puts it in the place of the one at
/// `path`. The new file is of this program's own making, so it has the
/// access rights that the folder gives a new file.
fn put_new_in_place_of(path: &Path) -> io::Result<()> {
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    let new = PathBuf::from(new);
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    drop(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&new)?,
    );
    let replaced = put_in_place(&new, path);
    if replaced.is_err() {
        let _ = fs::remove_file(&new);
    }
    replaced
}

/// The file `name` in `folder` and every file of that name that was put
/// aside, for whoever removes them.
#[must_use]
pub fn with_those_put_aside(folder: &Path, name: &str) -> Vec<PathBuf> {
    let mut files = vec![folder.join(name)];
    files.extend(
        names_beginning(folder, &format!("{name}{BROKEN}"))
            .into_iter()
            .map(|name| folder.join(name)),
    );
    files
}

/// Writes `value` to a new file in `folder` and puts it in the place of
/// the part's file in one step. If that worked and the folder could
/// then not be written through to the disk, what comes back says why:
/// the change is made all the same.
fn write_whole<T: Stored>(
    folder: &Path,
    value: &T,
    pause: Duration,
) -> Result<Option<String>, NotWritten> {
    let mut whole = serde_json::to_value(value)
        .map_err(io::Error::other)
        .map_err(NotWritten::Made)?;
    let fields = whole.as_object_mut().ok_or_else(|| {
        NotWritten::Made(io::Error::other("a part of the state is a JSON object"))
    })?;
    fields.insert("layout".to_owned(), Value::from(T::LAYOUT));
    let mut text = serde_json::to_vec_pretty(&whole)
        .map_err(io::Error::other)
        .map_err(NotWritten::Made)?;
    text.push(b'\n');
    // What is written is what the next start reads, and a start reads
    // no file that is larger than this: it would put the file aside,
    // and everything in it would be gone from one run to the next.
    if text.len() as u64 > MAX_BYTES {
        return Err(NotWritten::Made(io::Error::other(format!(
            "that takes {} bytes, and a file of the state holds {MAX_BYTES}",
            text.len()
        ))));
    }

    let path = folder.join(T::FILE);
    let new = folder.join(format!("{}.new", T::FILE));
    let written = (|| {
        // A file of its own making, and never one that was there: a
        // file that is there has the access rights that it was given,
        // and what is put in the part's place has to have those of the
        // folder.
        match fs::remove_file(&new) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&new)?;
        file.write_all(&text)?;
        // Through to the disk before the name changes hands: a file
        // that has its new name and not yet its content is the half
        // file that this is there to prevent.
        file.sync_all()?;
        drop(file);
        Ok(())
    })()
    .map_err(NotWritten::Made)
    .and_then(|()| replace(&new, &path, pause).map_err(NotWritten::Placed));
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written?;
    // From here on the change has happened: the part's name leads to
    // the new file. The folder holds the name, and where a folder can
    // be written through to the disk, it is. If that fails, the change
    // is not taken back and not reported as one that failed, which it
    // did not: it is reported as one that may not outlast the power
    // going now. On Windows the standard library's rename does not ask
    // for the change of the name to be written through, and there is
    // no folder to write through, so nothing is promised there about
    // that moment; the file is the old one or the new one either way.
    #[cfg(unix)]
    if let Err(error) = File::open(folder).and_then(|folder| folder.sync_all()) {
        return Ok(Some(error.to_string()));
    }
    Ok(None)
}

/// Which half of replacing a part's file failed.
enum NotWritten {
    /// The new file could not be made or filled: the disk is full, say.
    Made(io::Error),
    /// The new file is whole, and could not be put in the old one's
    /// place.
    Placed(io::Error),
}

/// Puts the file at `new` in the place of the one at `path`, in one
/// step. On Windows another program can hold the new file for a moment,
/// one that looks at every file that is written, and the step is
/// refused while it does. So it is tried as often as a file that cannot
/// be read is.
pub(crate) fn replace(new: &Path, path: &Path, pause: Duration) -> io::Result<()> {
    let mut tries = 0;
    loop {
        tries += 1;
        match put_in_place(new, path) {
            Err(error) if tries < TRIES && is_held(&error) => thread::sleep(pause),
            done => return done,
        }
    }
}

/// Whether `error` is what Windows says about a file that another
/// program holds at this moment: access denied, a sharing violation or
/// a lock violation. Elsewhere a rename that is refused stays refused.
pub(crate) fn is_held(error: &io::Error) -> bool {
    cfg!(windows)
        && (error.kind() == io::ErrorKind::PermissionDenied
            || matches!(error.raw_os_error(), Some(32 | 33)))
}

/// What is wrong with a file that the service itself is refused, in a
/// folder that the users of the computer are kept out of.
fn not_the_services(error: &io::Error) -> String {
    printable(
        &format!(
            "the service itself may not open it ({error}), so it is not a file that the service \
             made"
        ),
        REASON_CHARS,
    )
}

/// Moves a file that is not what it should be out of the way, to a name
/// of its kind with a number after every number that is in use, and
/// returns that name. So it goes neither over a file that waits to be
/// seen to nor over one that was, and a higher number is a later file.
fn put_aside(path: &Path) -> io::Result<String> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let folder = path.parent().unwrap_or(Path::new("."));
    let last = names_beginning(folder, &format!("{name}{BROKEN}"))
        .last()
        .map_or(0, |name| number_of(name));
    let number = last
        .checked_add(1)
        .ok_or_else(|| io::Error::other("the numbers for files that are put aside have run out"))?;
    let aside = format!("{name}{BROKEN}{number}");
    fs::rename(path, folder.join(&aside))?;
    Ok(aside)
}

/// The names in `folder` that begin with `start`, sorted.
fn names_beginning(folder: &Path, start: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(start))
        .collect();
    names.sort_by_key(|name| number_of(name));
    names
}

/// The number in the name of a file that was put aside.
fn number_of(name: &str) -> u32 {
    name.split(BROKEN)
        .nth(1)
        .map(|rest| rest.trim_end_matches(SEEN))
        .and_then(|number| number.parse().ok())
        .unwrap_or(0)
}

/// Every file that the part `T` may have left in `folder`: its file, a
/// new one that the end of the program kept from being put in place,
/// and those that were put aside. For whoever removes the state.
#[must_use]
pub fn files_of<T: Stored>(folder: &Path) -> Vec<PathBuf> {
    let mut files = with_those_put_aside(folder, T::FILE);
    files.push(folder.join(format!("{}.new", T::FILE)));
    files
}

/// The files of the part `file` that were put aside and not yet seen to.
fn files_put_aside(folder: &Path, file: &str) -> Vec<String> {
    names_beginning(folder, &format!("{file}{BROKEN}"))
        .into_iter()
        .filter(|name| !name.ends_with(SEEN))
        .collect()
}

/// How many files that were put aside are named in one sentence. There
/// can be as many of them as there were starts that found one.
pub const NAMED: usize = 10;

/// The newest of `names`, which are in the order they were put aside
/// in, as many as one sentence names, and how many older ones there
/// are besides.
#[must_use]
pub fn newest(names: &[String]) -> (&[String], usize) {
    let older = names.len().saturating_sub(NAMED);
    (&names[older..], older)
}

/// Removes all but the newest few of the files that were put aside and
/// seen to.
fn forget_the_oldest_seen(folder: &Path, file: &str) {
    let seen: Vec<String> = names_beginning(folder, &format!("{file}{BROKEN}"))
        .into_iter()
        .filter(|name| name.ends_with(SEEN))
        .collect();
    let too_many = seen.len().saturating_sub(SEEN_KEPT);
    for name in seen.into_iter().take(too_many) {
        let _ = fs::remove_file(folder.join(name));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        careful: bool,
        depth: u32,
    }

    impl Default for Sample {
        fn default() -> Self {
            Self {
                careful: true,
                depth: 3,
            }
        }
    }

    impl Stored for Sample {
        const FILE: &'static str = "sample.json";
        const CALLED: &'static str = "the samples";
        const LAYOUT: u32 = 2;

        /// The layout before this one had no `depth`: a file of it is
        /// read with the depth that the program had then.
        fn from_older(layout: u32, fields: &mut serde_json::Map<String, Value>) -> bool {
            if layout != 1 {
                return false;
            }
            fields.entry("depth").or_insert(Value::from(5));
            true
        }
    }

    fn load(folder: &Path) -> Part<Sample> {
        Part::load_with(folder, Duration::ZERO, None)
    }

    fn changed() -> Sample {
        Sample {
            careful: false,
            depth: 7,
        }
    }

    #[test]
    fn no_file_means_the_defaults_and_nothing_to_say() {
        let dir = tempfile::tempdir().unwrap();
        let part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(part.standing(), &Standing::Sound);
        assert!(part.notes().is_empty());
    }

    #[test]
    fn what_was_set_is_there_for_the_next_run() {
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        part.set(changed()).unwrap();
        assert_eq!(part.get(), &changed());
        // The file says its layout, and nothing is left beside it.
        let text = fs::read_to_string(dir.path().join("sample.json")).unwrap();
        let json: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["layout"], 2);
        assert_eq!(json["depth"], 7);
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["sample.json"]);

        let again = load(dir.path());
        assert_eq!(again.get(), &changed());
        assert!(again.notes().is_empty());
    }

    #[test]
    fn a_service_without_a_folder_keeps_the_defaults_and_says_why_it_changes_nothing() {
        let mut part = Part::<Sample>::not_kept();
        assert_eq!(part.get(), &Sample::default());
        assert!(part.notes().is_empty());
        let refused = part.set(changed()).unwrap_err();
        assert!(matches!(refused, NotChanged::NotKept(_)), "{refused}");
        assert!(refused.to_string().contains("without a folder"));
        assert_eq!(part.get(), &Sample::default());
    }

    #[test]
    fn a_file_that_is_not_what_it_should_be_is_put_aside_and_said_until_the_part_is_set_again() {
        for (broken, why) in [
            ("not json at all", "no JSON"),
            ("[1, 2, 3]", "no object"),
            (r#"{"careful": false, "depth": 1}"#, "no layout"),
            (
                r#"{"layout": 2, "careful": "yes", "depth": 1}"#,
                "a wrong type",
            ),
            (r#"{"layout": 2, "careful": true}"#, "a field missing"),
            (
                r#"{"layout": 2, "careful": true, "depth": 1, "more": 0}"#,
                "a field too many",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("sample.json"), broken).unwrap();
            let part = load(dir.path());
            assert_eq!(part.get(), &Sample::default(), "{why}");
            // It can be set again, so it stands as sound, and says what
            // happened.
            assert_eq!(part.standing(), &Standing::Sound, "{why}");
            let notes = part.notes();
            assert_eq!(notes.len(), 1, "{why}: {notes:?}");
            assert!(notes[0].contains("sample.json.broken-1"), "{notes:?}");
            // The file is where the note says, as it was.
            assert_eq!(
                fs::read_to_string(dir.path().join("sample.json.broken-1")).unwrap(),
                broken
            );
            assert!(!dir.path().join("sample.json").exists());

            // After a restart the file is simply missing. The note is
            // still there, because the file put aside is.
            let mut again = load(dir.path());
            assert_eq!(again.notes(), notes, "{why}");

            // Until somebody sets the part. Then it is said no more, and
            // the file is kept under a name that says it was seen to.
            again.set(changed()).unwrap();
            assert!(again.notes().is_empty(), "{why}");
            assert!(dir.path().join("sample.json.broken-1.seen").exists());
            assert!(load(dir.path()).notes().is_empty(), "{why}");
        }
    }

    #[test]
    fn a_second_broken_file_does_not_take_the_place_of_the_first_put_aside() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("sample.json"), "first").unwrap();
        drop(load(dir.path()));
        fs::write(dir.path().join("sample.json"), "second").unwrap();
        let mut part = load(dir.path());
        let notes = part.notes();
        assert!(
            notes[0].contains("sample.json.broken-1, sample.json.broken-2"),
            "{notes:?}"
        );
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(read("sample.json.broken-1"), "first");
        assert_eq!(read("sample.json.broken-2"), "second");

        // Seen to, and a third comes: it does not take a name that was
        // used, whether its file was seen to or not.
        part.set(changed()).unwrap();
        fs::write(dir.path().join("sample.json"), "third").unwrap();
        let part = load(dir.path());
        assert!(part.notes()[0].contains("sample.json.broken-3"));
        assert_eq!(read("sample.json.broken-1.seen"), "first");
        assert_eq!(read("sample.json.broken-3"), "third");
    }

    #[test]
    fn only_the_newest_few_files_that_were_seen_to_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        for round in 1..=6 {
            fs::write(dir.path().join("sample.json"), format!("broken {round}")).unwrap();
            let mut part = load(dir.path());
            part.set(changed()).unwrap();
        }
        let mut seen: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".seen"))
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [
                "sample.json.broken-4.seen",
                "sample.json.broken-5.seen",
                "sample.json.broken-6.seen"
            ]
        );
    }

    #[test]
    fn a_file_from_a_newer_program_is_left_alone_and_not_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let newer = r#"{"layout": 3, "careful": false, "depth": 9, "unheard_of": true}"#;
        fs::write(dir.path().join("sample.json"), newer).unwrap();
        let mut part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(part.standing(), &Standing::Newer(3));
        let notes = part.notes();
        assert!(notes[0].contains("newer Warden (layout 3"), "{notes:?}");

        let refused = part.set(changed()).unwrap_err();
        assert!(
            matches!(
                refused,
                NotChanged::Newer {
                    found: 3,
                    known: 2,
                    ..
                }
            ),
            "{refused}"
        );
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(
            fs::read_to_string(dir.path().join("sample.json")).unwrap(),
            newer
        );
    }

    /// A part that can be as long as a test wants it, and whose state
    /// without a file has a name of its own.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Long {
        text: String,
    }

    impl Stored for Long {
        const FILE: &'static str = "long.json";
        const CALLED: &'static str = "the long ones";
        const LAYOUT: u32 = 1;
        const DEFAULTS: &'static str = "nothing is kept of them";
    }

    #[test]
    fn what_the_next_start_would_not_read_is_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let load = || Part::<Long>::load_with(dir.path(), Duration::ZERO, None);
        let mut part = load();
        // As long as a file may be, less what is around the text in it.
        let fits = Long {
            text: "x".repeat(MAX_BYTES as usize - 100),
        };
        part.set(fits.clone()).unwrap();
        let written = fs::metadata(dir.path().join("long.json")).unwrap().len();
        assert!(
            written <= MAX_BYTES && written > MAX_BYTES - 100,
            "{written}"
        );
        assert_eq!(load().get(), &fits);
        assert_eq!(load().standing(), &Standing::Sound);

        // One that is longer than a start reads. Written, it would be
        // put aside by the next start, and everything in it would be
        // gone: so it is refused now, and what is there stays.
        let too_long = Long {
            text: "x".repeat(MAX_BYTES as usize),
        };
        let refused = part.set(too_long).unwrap_err();
        assert!(matches!(refused, NotChanged::Write { .. }), "{refused}");
        let said = refused.to_string();
        let takes: u64 = said
            .strip_prefix("the long ones could not be written: that takes ")
            .and_then(|rest| rest.strip_suffix(" bytes, and a file of the state holds 1048576"))
            .and_then(|bytes| bytes.parse().ok())
            .unwrap_or_else(|| panic!("{said}"));
        assert!(takes > MAX_BYTES && takes < MAX_BYTES + 100, "{takes}");
        assert_eq!(part.get(), &fits);
        assert_eq!(load().get(), &fits);
        assert!(!dir.path().join("long.json.new").exists());
    }

    #[test]
    fn a_part_says_in_its_own_words_what_holds_without_its_file() {
        // A file of a newer layout, which is left alone.
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("long.json"),
            r#"{"layout": 2, "text": "x"}"#,
        )
        .unwrap();
        let part = Part::<Long>::load_with(dir.path(), Duration::ZERO, None);
        assert_eq!(
            part.notes(),
            [
                "the long ones were written by a newer Warden (layout 2, and this one reads \
                 1): nothing is kept of them, and the file long.json is left as it is"
            ]
        );
        // One that cannot be read: a folder where the file should be.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("long.json")).unwrap();
        let part = Part::<Long>::load_with(dir.path(), Duration::ZERO, None);
        let notes = part.notes();
        assert!(
            notes[0].starts_with("the long ones could not be read (")
                && notes[0].contains(
                    "): nothing is kept of them, the file long.json is left as it is, and \
                     nothing can be changed here"
                ),
            "{notes:?}"
        );
        // And a part that does not say has the defaults.
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.json"),
            r#"{"layout": 3, "careful": false, "depth": 9}"#,
        )
        .unwrap();
        assert!(
            load(dir.path()).notes()[0].contains("): the defaults are in use, and the file"),
            "{:?}",
            load(dir.path()).notes()
        );
    }

    #[test]
    fn a_file_that_cannot_be_read_is_left_where_it_is_and_the_part_is_not_changed() {
        // A folder where the file should be: it opens on some systems
        // and not on others, and reads on none. That stands in for a
        // file that a backup holds, or a disk that fails.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sample.json")).unwrap();
        let mut part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert!(
            matches!(part.standing(), Standing::Unreadable(_)),
            "{:?}",
            part.standing()
        );
        let notes = part.notes();
        assert!(notes[0].contains("could not be read"), "{notes:?}");
        assert!(notes[0].contains("left as it is"), "{notes:?}");

        let refused = part.set(changed()).unwrap_err();
        assert!(
            matches!(refused, NotChanged::Unreadable { .. }),
            "{refused}"
        );
        // Not put aside, and not written over.
        assert!(dir.path().join("sample.json").is_dir());
        assert!(!dir.path().join("sample.json.broken-1").exists());
    }

    /// A look that finds the file open to others, in Windows' words.
    fn open_to_others(_file: &Path) -> io::Result<Result<(), String>> {
        Ok(Err(
            "its access rights give S-1-5-32-545 the rights 0x1301bf".to_owned(),
        ))
    }

    #[test]
    fn a_file_that_somebody_else_could_have_written_is_put_aside_whatever_it_says() {
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        part.set(changed()).unwrap();
        let written = fs::read_to_string(dir.path().join("sample.json")).unwrap();

        // Looked at and passed, it is read.
        let passed = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&|_| Ok(Ok(()))));
        assert_eq!(passed.get(), &changed());
        assert!(passed.notes().is_empty());
        assert_eq!(passed.just_put_aside(), None);

        // Looked at and found open, it is not, well formed as it is.
        let part = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&open_to_others));
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(part.standing(), &Standing::Sound);
        assert_eq!(
            part.just_put_aside(),
            Some((
                "sample.json.broken-1",
                "it is not closed to the users of this computer: its access rights give \
                 S-1-5-32-545 the rights 0x1301bf"
            ))
        );
        assert!(part.notes()[0].contains("put aside as sample.json.broken-1"));
        assert_eq!(
            fs::read_to_string(dir.path().join("sample.json.broken-1")).unwrap(),
            written
        );
        // The next start finds no file, and says what the last one did
        // without having done it itself.
        let next = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&open_to_others));
        assert_eq!(next.just_put_aside(), None);
        assert_eq!(next.notes(), part.notes());
    }

    #[test]
    fn a_file_that_cannot_be_looked_at_is_left_where_it_is() {
        let dir = tempfile::tempdir().unwrap();
        load(dir.path()).set(changed()).unwrap();
        let tries = std::sync::atomic::AtomicU32::new(0);
        let fails = |_: &Path| -> io::Result<Result<(), String>> {
            tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(io::Error::other("held by another program"))
        };
        let mut part = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&fails));
        // Tried as often as a file that cannot be opened.
        assert_eq!(tries.load(std::sync::atomic::Ordering::SeqCst), TRIES);
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(
            part.standing(),
            &Standing::Unreadable("held by another program".to_owned())
        );
        assert!(matches!(
            part.set(Sample::default()),
            Err(NotChanged::Unreadable { .. })
        ));
        assert!(dir.path().join("sample.json").is_file());
        assert!(!dir.path().join("sample.json.broken-1").exists());
    }

    /// Takes the last number for files that are put aside, so that the
    /// next file of that name cannot be: what a file is like that the
    /// system refuses to have moved.
    fn nothing_more_can_be_put_aside(dir: &Path, name: &str) {
        fs::write(dir.join(format!("{name}{BROKEN}{}", u32::MAX)), "").unwrap();
    }

    #[test]
    fn a_file_that_is_no_part_is_put_aside_by_the_same_look() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("record.jsonl");
        let passes = |_: &Path| -> io::Result<Result<(), String>> { Ok(Ok(())) };
        let fails = |_: &Path| -> io::Result<Result<(), String>> { Err(io::Error::other("no")) };
        let look =
            |file: &Path, vet: &Vetting<'_>| put_aside_unless_closed(file, vet, Duration::ZERO);

        // No file: nothing to look at, and the look is not asked.
        assert_eq!(look(&file, &fails).unwrap(), Looked::Fine);

        fs::write(&file, "a line\n").unwrap();
        assert_eq!(look(&file, &passes).unwrap(), Looked::Fine);
        assert!(file.is_file());
        // A look that fails for a reason of the moment is an error, and
        // the file stays.
        assert!(look(&file, &fails).is_err());
        assert!(file.is_file());

        let Looked::PutAside { name, why } = look(&file, &open_to_others).unwrap() else {
            panic!("not put aside");
        };
        assert_eq!(name, "record.jsonl.broken-1");
        assert!(why.starts_with("it is not closed to the users of this computer: "));
        assert!(!file.exists());
        // A second one gets the next number, and both are named for
        // whoever removes the state.
        fs::write(&file, "another\n").unwrap();
        let refused = |_: &Path| -> io::Result<Result<(), String>> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        let Looked::PutAside { name, why } = look(&file, &refused).unwrap() else {
            panic!("not put aside");
        };
        assert_eq!(name, "record.jsonl.broken-2");
        assert!(
            why.starts_with("the service itself may not open it ("),
            "{why}"
        );
        fs::write(&file, "the one in use\n").unwrap();
        assert_eq!(
            with_those_put_aside(dir.path(), "record.jsonl"),
            [
                file.clone(),
                dir.path().join("record.jsonl.broken-1"),
                dir.path().join("record.jsonl.broken-2"),
            ]
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("record.jsonl.broken-1")).unwrap(),
            "a line\n"
        );

        // And one that cannot be moved is still there, and said to be
        // that.
        nothing_more_can_be_put_aside(dir.path(), "record.jsonl");
        let Looked::Stuck { why } = look(&file, &refused).unwrap() else {
            panic!("moved");
        };
        assert!(
            why.starts_with("the service itself may not open it (")
                && why.contains(", and the file could not be put aside: "),
            "{why}"
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "the one in use\n");
    }

    #[test]
    fn a_log_that_can_be_neither_used_nor_moved_is_replaced_and_data_is_not() {
        let refused = |_: &Path| -> io::Result<Result<(), String>> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        // A log: a new file takes its place, and says nothing of what
        // the old one held.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        fs::write(&path, "lines that nobody may read\n").unwrap();
        nothing_more_can_be_put_aside(dir.path(), "service.log");
        let (log, cleared) =
            open_lines(&path, 1024, false, Some(&refused), Duration::ZERO).unwrap();
        let [Cleared::Replaced { why }] = cleared.as_slice() else {
            panic!("{cleared:?}");
        };
        assert!(
            why.starts_with("the service itself may not open it (")
                && why.contains(", and the file could not be put aside: "),
            "{why}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        log.line("the first line of the new one");
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .ends_with(" the first line of the new one\n")
        );
        assert!(!dir.path().join("service.log.new").exists());

        // Lines of data: an error, with the whole reason, and the file
        // as it was.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.jsonl");
        fs::write(&path, "a line that nobody may read\n").unwrap();
        nothing_more_can_be_put_aside(dir.path(), "record.jsonl");
        let error = match open_lines(&path, 1024, true, Some(&refused), Duration::ZERO) {
            Err(error) => error,
            Ok(_) => panic!("opened"),
        };
        assert!(
            error
                .to_string()
                .starts_with("the service itself may not open it ("),
            "{error}"
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "a line that nobody may read\n"
        );
    }

    #[test]
    fn the_file_before_this_one_is_left_alone_if_it_cannot_be_moved() {
        // The file before the current one, of a log and of a file of
        // data, is not the service's and cannot be moved: because the
        // service is refused the look, or because the look finds it
        // open to others. It is left where it is and not read back,
        // though it could be here, and the current file is opened and
        // written.
        for (data, refused) in [(false, true), (true, true), (false, false), (true, false)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("lines");
            fs::write(&path, "current\n").unwrap();
            fs::write(dir.path().join("lines.1"), "before\n").unwrap();
            nothing_more_can_be_put_aside(dir.path(), "lines.1");
            let look = |file: &Path| -> io::Result<Result<(), String>> {
                if !file.ends_with("lines.1") {
                    Ok(Ok(()))
                } else if refused {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                } else {
                    open_to_others(file)
                }
            };
            let (lines, cleared) =
                open_lines(&path, 1024, data, Some(&look), Duration::ZERO).unwrap();
            let [Cleared::LeftAlone { name, why }] = cleared.as_slice() else {
                panic!("{cleared:?}");
            };
            assert_eq!(name, "lines.1");
            assert!(
                why.starts_with(if refused {
                    "the service itself may not open it ("
                } else {
                    "it is not closed to the users of this computer: "
                }) && why.contains(", and the file could not be put aside: "),
                "{why}"
            );
            if data {
                lines.entry("next").unwrap();
            } else {
                lines.line("next");
            }
            assert!(fs::read_to_string(&path).unwrap().starts_with("current\n"));
            assert_eq!(
                fs::read_to_string(dir.path().join("lines.1")).unwrap(),
                "before\n"
            );
            let read = lines.lines();
            assert_eq!(read.lines.len(), 2, "{read:?}");
            assert_eq!(read.lines[0], "current");
            assert_eq!(read.unread, [format!("lines.1: {why}")]);
        }
    }

    #[test]
    fn a_file_of_lines_that_cannot_be_opened_at_this_moment_is_tried_again() {
        use crate::log::held::Held;

        let passes = |_: &Path| -> io::Result<Result<(), String>> { Ok(Ok(())) };
        // Another program holds the file, and lets go a moment later.
        let held_for_a_moment = |path: &Path| {
            let holder = Held::at(path);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(150));
                drop(holder);
            })
        };

        // A log is tried a few times before the service gives up on
        // it, and is opened by one of the tries.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        let let_go = held_for_a_moment(&path);
        let (log, done) = open_lines(
            &path,
            1024,
            false,
            Some(&passes),
            Duration::from_millis(200),
        )
        .unwrap();
        let_go.join().unwrap();
        assert_eq!(done, []);
        log.line("a line");
        assert!(fs::read_to_string(&path).unwrap().ends_with(" a line\n"));
        // And is an error if it stays so.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        let holder = Held::at(&path);
        assert!(matches!(
            open_lines(&path, 1024, false, Some(&passes), Duration::ZERO),
            Err(NotOpened::Failed(_))
        ));

        // A file of data is opened without its file, at once, and
        // every line tries again. A line that cannot be written is
        // refused, and the first one after the other program has let
        // go is written.
        let (data, done) = open_lines(&path, 1024, true, Some(&passes), Duration::ZERO).unwrap();
        assert_eq!(done, []);
        assert!(data.not_opened().is_some());
        assert!(data.entry("a line").is_err());
        drop(holder);
        data.entry("the next line").unwrap();
        assert_eq!(data.not_opened(), None);
        assert_eq!(fs::read_to_string(&path).unwrap(), "the next line\n");
    }

    /// On Windows a file of the service's own can be marked read-only,
    /// by whoever looked after the folder last. It passes the look and
    /// cannot be written to. The mark is taken off, and the file is
    /// what it was: neither put aside nor replaced.
    #[cfg(windows)]
    #[test]
    fn a_file_of_lines_that_is_marked_read_only_is_opened_all_the_same() {
        let passes = |_: &Path| -> io::Result<Result<(), String>> { Ok(Ok(())) };
        for data in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("lines");
            fs::write(&path, "a line from before\n").unwrap();
            let mut marked = fs::metadata(&path).unwrap().permissions();
            marked.set_readonly(true);
            fs::set_permissions(&path, marked).unwrap();

            let (lines, cleared) =
                open_lines(&path, 1024, data, Some(&passes), Duration::ZERO).unwrap();
            assert_eq!(cleared, []);
            if data {
                lines.entry("a new line").unwrap();
            } else {
                lines.line("a new line");
            }
            let now = fs::read_to_string(&path).unwrap();
            assert!(
                now.starts_with("a line from before\n") && now.ends_with("a new line\n"),
                "{now}"
            );
            assert!(!fs::metadata(&path).unwrap().permissions().readonly());
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn a_part_whose_file_is_in_the_way_is_changed_by_putting_a_new_file_in_its_place() {
        // The file is not the service's to use, because the service is
        // refused the look or because the look finds it open to others,
        // and it cannot be moved away. The part does not replace it by
        // itself: the service has not read what it holds, and it may be
        // what somebody set. It says so, and the next change of the
        // part does.
        let refused = |_: &Path| -> io::Result<Result<(), String>> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        let passes = |_: &Path| -> io::Result<Result<(), String>> { Ok(Ok(())) };
        let looks: [(&Vetting<'_>, &str); 2] = [
            (&refused, "the service itself may not open it ("),
            (
                &open_to_others,
                "it is not closed to the users of this computer: ",
            ),
        ];
        for (look, begins) in looks {
            let dir = tempfile::tempdir().unwrap();
            load(dir.path()).set(changed()).unwrap();
            // What keeps the file from being moved here is itself a
            // file that was put aside, as far as the part can tell, so
            // the part has a second note, about that one.
            nothing_more_can_be_put_aside(dir.path(), "sample.json");
            let stand_in = format!("sample.json{BROKEN}{}", u32::MAX);
            let as_it_was = fs::read(dir.path().join("sample.json")).unwrap();
            let load_it = || Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(look));
            let mut part = load_it();
            assert_eq!(part.get(), &Sample::default());
            let Standing::InTheWay(reason) = part.standing().clone() else {
                panic!("{:?}", part.standing());
            };
            assert!(
                reason.starts_with(begins)
                    && reason.contains(", and the file could not be put aside: "),
                "{reason}"
            );
            // Nothing was put aside by this reading, and the file is as
            // it was.
            assert_eq!(part.just_put_aside(), None);
            assert_eq!(fs::read(dir.path().join("sample.json")).unwrap(), as_it_was);
            let notes = part.notes();
            assert_eq!(notes.len(), 2, "{notes:?}");
            assert_eq!(
                notes[0],
                format!(
                    "the file of the samples could not be used ({reason}): the defaults are \
                     in use. The next change that an administrator makes to the samples \
                     tries to put a new file in the place of sample.json, and what that file \
                     holds is then gone"
                )
            );
            assert!(notes[1].contains(&stand_in), "{notes:?}");
            // The same at the next start: the file is still there.
            assert_eq!(load_it().notes(), notes);

            // A change whose new file cannot even be made, on a disk
            // that takes no more, say, is a change that could not be
            // written. Removing the file that is in the way would not
            // help, and nobody is told to. A folder where the new file
            // is to be made stands in for the disk.
            fs::create_dir(dir.path().join("sample.json.new")).unwrap();
            let refused = part.set(changed()).unwrap_err();
            assert!(matches!(refused, NotChanged::Write { .. }), "{refused}");
            assert_eq!(part.get(), &Sample::default());
            assert!(matches!(part.standing(), Standing::InTheWay(_)));
            assert_eq!(fs::read(dir.path().join("sample.json")).unwrap(), as_it_was);
            fs::remove_dir(dir.path().join("sample.json.new")).unwrap();

            let done = part.set(Sample::default()).unwrap();
            assert_eq!(done.replaced, Some(reason));
            assert_eq!(done.seen_to, [stand_in]);
            assert_eq!(part.standing(), &Standing::Sound);
            assert!(part.notes().is_empty());
            // And a start that may look at the new file reads it.
            let again = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&passes));
            assert_eq!(again.get(), &Sample::default());
            assert_eq!(again.standing(), &Standing::Sound);
            assert!(again.notes().is_empty());
        }

        // A file in the way that the new file cannot take the place of
        // either: on Windows one that is marked read-only besides.
        // Here a folder with something in it is where the part's file
        // should be, which no file is put in the place of on any
        // system. The change is refused with what is to be done about
        // that, and changes nothing.
        let dir = tempfile::tempdir().unwrap();
        let in_the_way = dir.path().join("sample.json");
        fs::create_dir(&in_the_way).unwrap();
        fs::write(in_the_way.join("something"), "").unwrap();
        nothing_more_can_be_put_aside(dir.path(), "sample.json");
        let mut part = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&refused));
        let Standing::InTheWay(reason) = part.standing().clone() else {
            panic!("{:?}", part.standing());
        };
        let not_changed = part.set(changed()).unwrap_err();
        assert!(
            matches!(not_changed, NotChanged::InTheWay { .. }),
            "{not_changed}"
        );
        let said = not_changed.to_string();
        assert!(
            said.starts_with(&format!(
                "the samples were not changed: the file sample.json is one that the service \
                 can neither use nor replace ({reason}; and a new file could not be put in its \
                 place: "
            )) && said.ends_with(
                "An administrator has to remove that file, which may be marked read-only, and \
                 the defaults are in use until then"
            ),
            "{said}"
        );
        assert_eq!(part.get(), &Sample::default());
        assert!(matches!(part.standing(), Standing::InTheWay(_)));
        assert!(in_the_way.join("something").exists());
        // The new file that was not put in place is not left there.
        assert!(!dir.path().join("sample.json.new").exists());

        // If somebody removes the file that is in the way while the
        // service runs, the next change replaces nothing, and does not
        // say that it did.
        let dir = tempfile::tempdir().unwrap();
        load(dir.path()).set(changed()).unwrap();
        nothing_more_can_be_put_aside(dir.path(), "sample.json");
        let mut part = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&refused));
        assert!(matches!(part.standing(), Standing::InTheWay(_)));
        fs::remove_file(dir.path().join("sample.json")).unwrap();
        let done = part.set(changed()).unwrap();
        assert_eq!(done.replaced, None);
        assert_eq!(part.standing(), &Standing::Sound);
        assert_eq!(load(dir.path()).get(), &changed());

        // A part whose file was written by a newer program, one whose
        // file could not be looked at for a reason of the moment, and
        // one whose file is the service's own, is not what it should be
        // and cannot be moved, is not one that a change may replace:
        // each of those files may be what somebody set.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.json");
        fs::write(&file, format!("{{\"layout\": {}}}", Sample::LAYOUT + 1)).unwrap();
        let mut newer = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&passes));
        assert!(matches!(newer.standing(), Standing::Newer(_)));
        assert!(newer.set(changed()).is_err());

        let busy = |_: &Path| -> io::Result<Result<(), String>> { Err(io::Error::other("busy")) };
        let mut held = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&busy));
        assert!(matches!(held.standing(), Standing::Unreadable(_)));
        assert!(held.set(changed()).is_err());

        fs::write(&file, "not JSON").unwrap();
        nothing_more_can_be_put_aside(dir.path(), "sample.json");
        let mut broken = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&passes));
        assert!(matches!(broken.standing(), Standing::Unreadable(_)));
        assert!(broken.set(changed()).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "not JSON");
    }

    #[test]
    fn a_sentence_names_the_newest_files_that_were_put_aside_and_counts_the_older() {
        let names = |count: u32| -> Vec<String> {
            (1..=count)
                .map(|number| format!("f{BROKEN}{number}"))
                .collect()
        };
        assert_eq!(newest(&[]), (&[][..], 0));
        assert_eq!(newest(&names(3)), (&names(3)[..], 0));
        assert_eq!(newest(&names(10)).1, 0);
        let thirteen = names(13);
        let (named, older) = newest(&thirteen);
        assert_eq!(older, 3);
        assert_eq!(named.len(), NAMED);
        assert_eq!(named.first().unwrap(), &format!("f{BROKEN}4"));
        assert_eq!(named.last().unwrap(), &format!("f{BROKEN}13"));

        // In the note of a part with more files put aside than that.
        let dir = tempfile::tempdir().unwrap();
        for number in 1..=13 {
            fs::write(dir.path().join(format!("sample.json{BROKEN}{number}")), "").unwrap();
        }
        let part = load(dir.path());
        let notes = part.notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with(
                "a file of the samples that could not be used was put aside as \
                 sample.json.broken-4, sample.json.broken-5, "
            ) && notes[0].contains("sample.json.broken-13 and 3 older ones: what it held"),
            "{notes:?}"
        );
        assert!(!notes[0].contains("broken-3,"), "{notes:?}");
    }

    /// A file that is in the way under the new file's name is not what
    /// ends up as the part: that one is made new, with the access
    /// rights that a new file gets and not those that the other had.
    #[cfg(unix)]
    #[test]
    fn the_file_that_takes_the_parts_place_is_made_new() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        let in_the_way = dir.path().join("sample.json.new");
        fs::write(&in_the_way, "in the way").unwrap();
        // Rights that no new file gets by itself.
        fs::set_permissions(&in_the_way, fs::Permissions::from_mode(0o604)).unwrap();

        part.set(changed()).unwrap();
        assert!(!in_the_way.exists());
        let mode = fs::metadata(dir.path().join("sample.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o777, 0o604, "{mode:o}");
        assert_eq!(load(dir.path()).get(), &changed());
    }

    #[test]
    fn a_file_of_the_layout_before_is_read_and_what_it_set_holds() {
        // What an update has to do: the file was written by the program
        // before this one, and what somebody set there is still set.
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.json"),
            r#"{"layout": 1, "careful": false}"#,
        )
        .unwrap();
        let mut part = load(dir.path());
        assert_eq!(
            part.get(),
            &Sample {
                careful: false,
                depth: 5
            }
        );
        assert_eq!(part.standing(), &Standing::Sound);
        assert!(part.notes().is_empty());
        // The file is left as it is until something is set, and is of
        // this program's layout from then on.
        let text = fs::read_to_string(dir.path().join("sample.json")).unwrap();
        assert_eq!(text, r#"{"layout": 1, "careful": false}"#);
        part.set(changed()).unwrap();
        let text = fs::read_to_string(dir.path().join("sample.json")).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["layout"], 2);

        // A layout that the program has no way to read is not guessed
        // at: the file is put aside, and the note says so.
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.json"),
            r#"{"layout": 0, "careful": false, "depth": 1}"#,
        )
        .unwrap();
        let part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(
            part.just_put_aside(),
            Some((
                "sample.json.broken-1",
                "it has the layout 0, which this program has no way to read"
            ))
        );
    }

    #[test]
    fn a_file_that_the_service_is_refused_in_its_own_folder_is_put_aside_after_the_tries() {
        // In a folder that users are kept out of, the look at a file is
        // refused, as Windows refuses the system a file whose rights
        // leave the system out. That is not a file that is busy.
        let dir = tempfile::tempdir().unwrap();
        load(dir.path()).set(changed()).unwrap();
        let tries = std::sync::atomic::AtomicU32::new(0);
        let refused = |_: &Path| -> io::Result<Result<(), String>> {
            tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        let mut part = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&refused));
        assert_eq!(tries.load(std::sync::atomic::Ordering::SeqCst), TRIES);
        assert_eq!(part.get(), &Sample::default());
        // Put aside, so the part can be set again, and it says why.
        assert_eq!(part.standing(), &Standing::Sound);
        let (name, what) = part.just_put_aside().unwrap();
        assert_eq!(name, "sample.json.broken-1");
        assert!(
            what.starts_with("the service itself may not open it (")
                && what.ends_with("so it is not a file that the service made"),
            "{what}"
        );
        assert!(dir.path().join("sample.json.broken-1").is_file());
        let done = part.set(changed()).unwrap();
        assert_eq!(done.seen_to, ["sample.json.broken-1"]);
        assert_eq!(done.not_through, None);

        // Without a look, in a folder that is the user's own, a file
        // that cannot be opened is left where it is, as before.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sample.json")).unwrap();
        let part = load(dir.path());
        assert!(matches!(part.standing(), Standing::Unreadable(_)));
    }

    #[test]
    fn a_file_of_lines_is_opened_after_the_look_and_what_does_not_pass_is_put_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.jsonl");
        fs::write(&path, "an old line\n").unwrap();
        fs::write(dir.path().join("record.jsonl.1"), "an older line\n").unwrap();

        // No look: opened as it is found.
        let (lines, aside) = open_lines(&path, 1024, true, None, Duration::ZERO).unwrap();
        assert_eq!(aside, []);
        assert_eq!(lines.lines().lines, ["an older line", "an old line"]);
        drop(lines);

        // A look that passes both: the same.
        let passes = |_: &Path| -> io::Result<Result<(), String>> { Ok(Ok(())) };
        let (lines, aside) = open_lines(&path, 1024, true, Some(&passes), Duration::ZERO).unwrap();
        assert_eq!(aside, []);
        assert_eq!(lines.lines().lines.len(), 2);
        drop(lines);

        // A look that finds the file before this one open to others,
        // and is refused the file itself: both are put aside, each with
        // its reason, and a new file is begun.
        let look = |file: &Path| -> io::Result<Result<(), String>> {
            if file.ends_with("record.jsonl.1") {
                open_to_others(file)
            } else {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
        };
        let (lines, cleared) = open_lines(&path, 1024, true, Some(&look), Duration::ZERO).unwrap();
        let [
            Cleared::PutAside { name, why },
            Cleared::PutAside {
                name: before,
                why: why_before,
            },
        ] = cleared.as_slice()
        else {
            panic!("{cleared:?}");
        };
        assert_eq!(
            (name.as_str(), before.as_str()),
            ("record.jsonl.broken-1", "record.jsonl.1.broken-1")
        );
        assert!(why_before.starts_with("it is not closed to the users"));
        assert!(why.starts_with("the service itself may not open it"));
        assert_eq!(lines.lines(), crate::log::Lines::default());
        lines.entry("a new line").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "a new line\n");
        assert_eq!(
            fs::read_to_string(dir.path().join("record.jsonl.broken-1")).unwrap(),
            "an old line\n"
        );
    }

    #[test]
    fn a_change_that_cannot_be_written_is_refused_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        part.set(changed()).unwrap();
        let before = fs::read(dir.path().join("sample.json")).unwrap();
        // A folder where the new file is to be made, which the part can
        // neither remove as a file nor write: it stands in for a disk
        // that takes no more.
        fs::create_dir(dir.path().join("sample.json.new")).unwrap();

        let refused = part.set(Sample::default()).unwrap_err();
        assert!(matches!(refused, NotChanged::Write { .. }), "{refused}");
        assert!(
            refused
                .to_string()
                .starts_with("the samples could not be written: "),
            "{refused}"
        );
        // Neither what the part is now nor what is on the disk.
        assert_eq!(part.get(), &changed());
        assert_eq!(fs::read(dir.path().join("sample.json")).unwrap(), before);
        // And the part can be set as soon as the way is clear.
        fs::remove_dir(dir.path().join("sample.json.new")).unwrap();
        part.set(Sample::default()).unwrap();
        assert_eq!(load(dir.path()).get(), &Sample::default());
    }

    #[test]
    fn a_file_that_is_too_large_is_not_what_the_service_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let large = vec![b' '; (MAX_BYTES + 1) as usize];
        fs::write(dir.path().join("sample.json"), &large).unwrap();
        let part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert!(part.notes()[0].contains("sample.json.broken-1"));
    }

    #[test]
    fn a_new_file_that_was_left_half_written_changes_nothing() {
        // What a power cut in the middle of a change leaves: the old
        // file whole, and a new one beside it that is not.
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        part.set(changed()).unwrap();
        fs::write(dir.path().join("sample.json.new"), r#"{"layout": 2, "care"#).unwrap();

        let mut again = load(dir.path());
        assert_eq!(again.get(), &changed());
        assert!(again.notes().is_empty());
        // And the next change takes its place.
        again.set(Sample::default()).unwrap();
        assert!(!dir.path().join("sample.json.new").exists());
        assert_eq!(load(dir.path()).get(), &Sample::default());
    }
}
