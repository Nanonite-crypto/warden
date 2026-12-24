//! The folders that scans through the service leave out.
//!
//! An administrator names a folder, and from then on no scan through
//! the service reads what is in it, whoever asks and by whatever path
//! the scan comes there. This module is the list of those folders, as
//! it is kept, and everything that is decided about one of them. What
//! the system is asked for that is in [`places`](crate::places), and
//! how a scan leaves a folder out is the engine's:
//! [`warden_engine::places`].
//!
//! # An entry means one folder
//!
//! An entry holds the place where the folder really was when it was
//! named, which the system said of the open folder, and three things
//! by which that folder is known again: the number that it has for as
//! long as it is that folder, who owns it, and a mark that the file
//! system keeps with it. All of them are needed.
//!
//! The place is what a scan compares. But a place is only where
//! something is: a folder that an administrator named a year ago can be
//! gone, and whoever may make a folder at that place could make one
//! there now and have it left out. So before every scan, each entry's
//! place is opened once, and the entry counts only if the folder there
//! has the entry's number, its owner and its mark. Then the scan leaves
//! out the place that this very folder has at that moment, which also
//! covers a folder whose name was written in other letters since.
//!
//! The number alone would not do. A file system may give the number of
//! a folder that is gone to a new one: on NTFS, the number is where the
//! folder's record lies and a count, 16 bits wide, of how often that
//! place was given up, so it comes round. A review of this code
//! steered which number a new folder gets, at some 900 folders made
//! and removed in a second. Nor would the owner do with it. A folder
//! that belongs to the administrators can lie where a user may move it
//! and write into it, because a program with an administrator's rights
//! made it there. And a folder that belongs to the very user who wants
//! something left out needs no such trick: that user can write into it
//! as it is, and the entry says so.
//!
//! So a folder that is named is given a mark if it has none, and the
//! entry keeps it: see [`System::mark_of`]. The file system makes the
//! mark up, and sets one that a caller chose only for a caller that
//! holds the right to restore files, which the programs of an
//! administrator can have. Giving a folder its mark is the one thing
//! that the service ever writes to a folder of the list.
//!
//! A mark cannot be made up, and it can be carried. Whoever may write
//! to the folder can take its mark off, and Windows itself moves a
//! mark from one file to another for whoever may write to both: that
//! is how a shortcut still finds a file that was moved to another
//! drive. So the mark settles it against somebody who never could
//! write into the folder that was named, and not against somebody who
//! could: such a user can keep the mark, and put the number, the owner
//! and the mark on another folder once the first one is gone.
//!
//! # An entry ends with its folder
//!
//! That is why an entry does not wait for its folder to come back. If
//! a look finds that the folder is gone from a volume that is there,
//! or that something else is at its place, the entry is over, and the
//! service takes it out of the list: [`List::without_the_ended`]. A
//! folder that is put there later is another folder, whatever it is
//! made to look like, because no entry is left that it could count
//! for. The looks are the one before every scan, the one when a scan
//! has ended, and one when the service has started: that one is taken
//! beside the callers and not before them, so that a disk which is
//! slow to answer does not hold up the start. Reading the list or the
//! status takes nothing out: it says what the next scan will do.
//!
//! Only an answer ends an entry. A drive that is not there may have
//! the folder on it still, and a folder that could not be opened or
//! asked may be the one that was named: such an entry rests, nothing
//! is left out for it, and it counts again when the folder is seen to
//! be the same. And only the volume that the folder was named on can
//! give the answer. The name of a volume can stand for a drive and not
//! for what is in it, as that of a card reader, so an answer that
//! would end an entry is held against the volume that is there: a
//! folder's number begins with its volume's own. On another volume
//! the entry rests like one whose drive is away. That holds for a
//! volume that was made anew under its old name as well, whose
//! entries then stay until somebody takes them back.
//!
//! What this costs: an entry does not outlive a folder that a program
//! replaces with a new one, nor one that is moved away at the moment a
//! scan starts and back a moment later. The record of changes has what
//! an administrator needs to name the folder again. And what it leaves
//! open: the time between a folder going and the next look. A folder
//! with the number, the owner and the mark of the one that was named,
//! put there within that time, counts as the one that was named.
//!
//! This is the one change of the list that no administrator makes. It
//! is made for whatever scan sees it, a user's too. It only ever leads
//! to more being scanned, and nobody can bring it about without having
//! changed the folder, or one above it, first.
//!
//! A folder on a file system that gives its folders no such number, or
//! that keeps no mark for them, cannot be left out at all, because it
//! could not be told from another that is put in its place.
//!
//! # What an entry says about itself
//!
//! Leaving a folder out is safe only as far as nobody but an
//! administrator can put a file into it. That is not the service's to
//! decide, so it takes every folder that it is given, and says what it
//! sees, when the folder is named and every time the list is read:
//!
//! - **Who else can write into the folder itself**, asked of the folder
//!   as it is at that moment.
//! - **What was found below it.** When a folder is named, the folders
//!   below it are looked at, up to a number of them and for a few
//!   seconds, for the first one that somebody else can write into: a
//!   folder like the one that holds the users' own folders is closed
//!   itself and open one step further down. What that look found is
//!   kept with the entry, with how far it got. It is not done again
//!   when the list is read, and an entry never says that nobody can
//!   write below it: it says what was found in what was looked at.
//! - **What it is**: a whole drive, the folder of the system itself or
//!   one that holds it or lies in it, the folder that holds the users'
//!   folders, a drive that can be taken out.
//!
//! There is no look at the folders above it. Whoever can put another
//! folder in its place, or in the place of one above it, gets a folder
//! that is scanned: that is what the number, the owner and the mark are
//! for.
//!
//! # The file
//!
//! `exclusions.json`, a part of the state like the settings: see
//! [`state`](crate::state). A file that cannot be used means that no
//! folder is left out, never that more is: an entry that lacks its
//! volume or its names makes the whole file one that is not what it
//! should be, because an entry without names would be a whole volume.

use std::collections::VecDeque;
use std::fs::File;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use warden_engine::text::printable;
use warden_ipc::{Exclusion, Stands};

use crate::history::shortened;
use crate::places::{Named, NotOpened, Place, System};
use crate::state::Stored;

/// Most folders in the list. Whoever needs more names a folder that
/// holds several of them, and is told what that means.
pub const MAX_FOLDERS: usize = 64;

/// Most bytes that the place of a folder takes, written out.
pub const PLACE_BYTES: usize = 2000;

/// Most bytes of the path by which a folder is named.
pub const WRITTEN_BYTES: usize = 2000;

/// How many folders below a folder are looked at when it is named, for
/// one that somebody else can write into.
pub const LOOK_BELOW: u64 = 2000;

/// How long that look takes at most.
const LOOK_TIME: Duration = Duration::from_secs(3);

/// How many bytes of a path are shown in an answer or kept in a line
/// of the record. A longer one loses its middle and says so.
pub const SHOWN_BYTES: usize = 600;

/// How many characters of a sentence about an entry are sent.
const SAID_CHARS: usize = 400;

/// How many sentences about who can write into a folder are sent. The
/// system gives fewer; what a stand-in for it gives beyond that is
/// counted.
const MAX_WRITERS: usize = 8;

/// How many sentences about one entry are sent. More than there can
/// be: what a folder is takes four at most, who can write into it one
/// more than [`MAX_WRITERS`], and what was below it and what it lies
/// in one each. So nothing is cut, and if a later sentence is added
/// without a look at this, the ones about what the folder is are the
/// first and stay.
const MAX_NOTES: usize = 16;

/// How many numbers of the list one sentence names.
const NAMED_NUMBERS: usize = 5;

/// What the folder of the system itself is called in a sentence.
const SYSTEMS_FOLDER: &str = if cfg!(windows) {
    "the folder of Windows itself"
} else {
    "the folder of the system itself"
};

/// One folder that scans leave out, as the file has it.
///
/// Every field has to be there. A field with a default would turn an
/// entry that lost its names into the top of its volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Folder {
    /// The number by which it is taken back.
    pub id: u64,
    /// The volume it was on when it was named, as the system names one.
    pub volume: String,
    /// The names that led to it from the top of that volume, each as it
    /// was written on the disk.
    pub names: Vec<String>,
    /// The number that the folder itself has: see
    /// [`System::number_of`].
    pub number: String,
    /// Who owned the folder when it was named, in the form that the
    /// system writes a user or group in: see [`System::owner_of`].
    pub owner: String,
    /// The mark that the folder carried when it was named, which it
    /// was given then if it had none: see [`System::mark_of`].
    pub mark: String,
    /// The path by which it was named.
    #[serde(rename = "as")]
    pub written: String,
    /// When it was named, in UTC.
    pub at: String,
    /// Who named it, in the form the system writes a user in.
    pub by: String,
    /// What the look below it found at that moment.
    pub below: Below,
}

impl Folder {
    /// Where the folder was when it was named.
    #[must_use]
    pub fn place(&self) -> Place {
        Place {
            volume: self.volume.clone(),
            names: self.names.clone(),
        }
    }

    /// Whether this entry and `other` are for the same folder: the
    /// same number, the same owner and the same mark.
    fn is_the_folder_of(&self, other: &Self) -> bool {
        self.number == other.number && self.owner == other.owner && self.mark == other.mark
    }
}

/// What the look below a folder found when the folder was named.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Below {
    /// How many folders below it were looked at.
    pub looked_at: u64,
    /// Whether those were all the folders below it. Not, if the look
    /// came to its bound, could not list a folder, or stopped at what
    /// it found.
    pub all: bool,
    /// The first folder that somebody else could write into, if one was
    /// found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<OpenBelow>,
}

/// A folder below one that is left out, into which somebody other than
/// an administrator could write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenBelow {
    /// Where it is, from the folder that is left out. A long path is
    /// cut and says so.
    pub folder: String,
    /// Who could write into it, as a sentence.
    pub who: String,
}

/// The list, as it is kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Unchecked")]
pub struct List {
    /// The number that the next folder gets, unless that is zero: the
    /// first folder is number one.
    next: u64,
    folders: Vec<Folder>,
}

/// The list as it is read from its file, before anybody has looked at
/// what it says.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unchecked {
    next: u64,
    folders: Vec<Folder>,
}

/// Whether `name` can be one name on the way to a folder.
pub(crate) fn is_a_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(|character| std::path::is_separator(character) || character == '\0')
}

impl TryFrom<Unchecked> for List {
    type Error = String;

    /// A list that somebody wrote by hand, or that a disk damaged, is
    /// taken only if every entry is one that the service could have
    /// written. What is wrong makes the file unusable, and then no
    /// folder is left out.
    fn try_from(read: Unchecked) -> Result<Self, String> {
        // The service comes to that number after more folders than
        // anybody names, so a file that has it was written by hand. The
        // number after it does not exist, and the next folder would
        // need it.
        if read.next == u64::MAX {
            return Err(
                "the next number that it would give out is the last that there is".to_owned(),
            );
        }
        if read.folders.len() > MAX_FOLDERS {
            return Err(format!(
                "it has {} folders, and the list takes {MAX_FOLDERS}",
                read.folders.len()
            ));
        }
        for (index, folder) in read.folders.iter().enumerate() {
            let wrong =
                |what: &str| Err(format!("the folder with the number {} {what}", folder.id));
            if folder.id == 0 || folder.id >= read.next {
                return wrong("has a number that the list has not given out");
            }
            if read.folders[..index]
                .iter()
                .any(|before| before.id == folder.id || before.is_the_folder_of(folder))
            {
                return wrong("is in the list twice");
            }
            if folder.volume.is_empty() || folder.volume.contains('\0') {
                return wrong("names no volume");
            }
            if !folder.names.iter().all(|name| is_a_name(name)) {
                return wrong("has a name on its way that is no name of a file");
            }
            if folder.place().bytes() > PLACE_BYTES {
                return wrong("has a place that is longer than the list takes");
            }
            if folder.number.is_empty() || folder.number.len() > 200 {
                return wrong("has no number of its own");
            }
            if folder.owner.is_empty() || folder.owner.len() > 200 {
                return wrong("names no owner");
            }
            if folder.mark.is_empty() || folder.mark.len() > 200 {
                return wrong("has no mark");
            }
            if folder.written.len() > WRITTEN_BYTES || folder.at.len() > 64 || folder.by.len() > 512
            {
                return wrong("has a field that is longer than the list takes");
            }
            if folder
                .below
                .open
                .as_ref()
                .is_some_and(|open| open.folder.len() > 2 * SHOWN_BYTES || open.who.len() > 2000)
            {
                return wrong("has a field that is longer than the list takes");
            }
        }
        Ok(Self {
            next: read.next,
            folders: read.folders,
        })
    }
}

impl Stored for List {
    const FILE: &'static str = "exclusions.json";
    const CALLED: &'static str = "the exclusions";
    const LAYOUT: u32 = 1;
    const DEFAULTS: &'static str = "no folder is left out";
}

impl List {
    /// The folders, in the order in which they were named.
    #[must_use]
    pub fn folders(&self) -> &[Folder] {
        &self.folders
    }

    /// The list with one folder more, and the number that the folder
    /// got. A number is not given out twice for as long as the file of
    /// the list lasts.
    ///
    /// # Errors
    ///
    /// If the folder is in the list already, with the number it has
    /// there, or if the list is full.
    pub fn with(
        &self,
        found: Found,
        written: &str,
        at: &str,
        by: &str,
    ) -> Result<(Self, u64), NotAdded> {
        // The same folder is the same number, the same owner and the
        // same mark. A folder that changed hands since it was named, or
        // whose mark somebody took off, can be named again, and its old
        // entry rests until somebody takes it back.
        if let Some(there) = self.folders.iter().find(|folder| {
            folder.number == found.number
                && folder.owner == found.owner
                && folder.mark == found.mark
        }) {
            return Err(NotAdded::Twice(there.id));
        }
        if self.folders.len() >= MAX_FOLDERS {
            return Err(NotAdded::Full);
        }
        let id = self.next.max(1);
        let mut after = self.clone();
        after.folders.push(Folder {
            id,
            volume: found.place.volume,
            names: found.place.names,
            number: found.number,
            owner: found.owner,
            mark: found.mark,
            written: written.to_owned(),
            at: at.to_owned(),
            by: by.to_owned(),
            below: found.below,
        });
        after.next = id + 1;
        Ok((after, id))
    }

    /// The list without the entries that a look found to be over, and
    /// those entries with why. `looked_at` is the list as it was when
    /// the folders were looked at, and `over` is what that look found:
    /// see [`Held::over`].
    ///
    /// The look is done without the lock on the state, so the list may
    /// have changed since. Only an entry that is still, field for
    /// field, the one that was looked at is taken out: one that was
    /// taken back and named anew in between is another entry, even
    /// under the same number, and stays.
    #[must_use]
    pub fn without_the_ended(
        &self,
        looked_at: &[Folder],
        over: &[(u64, String)],
    ) -> (Self, Vec<(Folder, String)>) {
        let mut after = self.clone();
        let mut ended = Vec::new();
        for (id, why) in over {
            let Some(seen) = looked_at.iter().find(|folder| folder.id == *id) else {
                continue;
            };
            if let Some(at) = after.folders.iter().position(|folder| folder == seen) {
                ended.push((after.folders.remove(at), why.clone()));
            }
        }
        (after, ended)
    }

    /// The list without the folder that has the number `id`, and that
    /// folder. `None` if no folder has it.
    #[must_use]
    pub fn without(&self, id: u64) -> Option<(Self, Folder)> {
        let at = self.folders.iter().position(|folder| folder.id == id)?;
        let mut after = self.clone();
        let folder = after.folders.remove(at);
        Some((after, folder))
    }
}

/// Why a folder was not added to the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAdded {
    /// It is in the list, under this number.
    Twice(u64),
    /// The list has as many folders as it takes.
    Full,
}

/// A folder that somebody wants left out, as far as the system was
/// asked about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Where it really is.
    pub place: Place,
    /// Its own number.
    pub number: String,
    /// Who owns it.
    pub owner: String,
    /// The mark that it carries, which it was given for this if it
    /// had none.
    pub mark: String,
    /// What the look below it found.
    pub below: Below,
}

/// Looks at a folder that is to be left out. `asked` is the folder as
/// it was opened by the path that the caller wrote, with the caller's
/// rights. Everything from there on is asked with the service's own,
/// of what the place leads to.
///
/// # Errors
///
/// Why the folder cannot be left out, as the end of a sentence that
/// begins with the folder.
pub fn find(system: &dyn System, asked: &File, look_below: u64) -> Result<Found, String> {
    match asked.metadata() {
        Ok(about) if about.is_dir() => {}
        Ok(_) => {
            return Err("only a folder can be left out, and this is a file".to_owned());
        }
        Err(error) => return Err(format!("the system does not say what it is: {error}")),
    }
    let place = system.place_of(asked).map_err(|error| {
        format!(
            "the system does not say where it really is ({error}), and nothing is left out \
             for its path alone"
        )
    })?;
    if place.bytes() > PLACE_BYTES {
        return Err(format!(
            "the place where it really is takes {} bytes to write, and the list takes a place \
             of at most {PLACE_BYTES}",
            place.bytes()
        ));
    }
    // From here on with the service's own rights, as before every scan:
    // a folder that the service cannot open by its place is one that it
    // could never leave out.
    let open = system.open(&place).map_err(|not_opened| match not_opened {
        NotOpened::NotThere => "it is not there any more".to_owned(),
        NotOpened::NoVolume => "the drive that it is on is not there any more".to_owned(),
        NotOpened::NoFolder(what) => format!("there is {what} at its place now"),
        NotOpened::Failed(error) => format!(
            "the service itself cannot open it ({error}), so it could not tell before a scan \
             whether the folder is still the same"
        ),
    })?;
    let number = system.number_of(&open).map_err(|error| {
        format!("{error}, so another folder that is put in its place could not be told from it")
    })?;
    // The folder that the caller's path led to and the one at its place
    // are the same folder, unless one was put there between the two
    // openings. Where the first one says its number too, that is seen.
    if system
        .number_of(asked)
        .is_ok_and(|of_the_first| of_the_first != number)
    {
        return Err(
            "what is at its place changed while it was looked at; nothing was added".to_owned(),
        );
    }
    let owner = system.owner_of(&open).map_err(|error| {
        format!(
            "the system does not say who owns it ({error}), and a folder is known by that, \
             its number and its mark"
        )
    })?;
    // The last thing that can refuse it, because it is the one thing
    // that writes: a folder that has no mark is given one here, and
    // only a folder that got this far. If the list turns out to be
    // full a moment later, the mark stays on a folder that was not
    // taken: a mark alone means nothing to a scan.
    let without_one = "without a mark, a folder that is made to look like it could not be told \
                       from it";
    let mark = match system.mark_of(&open, true) {
        Ok(Some(mark)) => mark,
        Ok(None) => return Err(format!("the system gave it no mark, and {without_one}")),
        Err(error) => return Err(format!("{error}, and {without_one}")),
    };
    let below = look_below_it(system, &place, look_below, Instant::now() + LOOK_TIME);
    Ok(Found {
        place,
        number,
        owner,
        mark,
        below,
    })
}

/// Looks at the folders below `place`, the nearest first, for one that
/// somebody other than an administrator can write into, and stops at
/// the first, at `most` folders, or at `until`.
fn look_below_it(system: &dyn System, place: &Place, most: u64, until: Instant) -> Below {
    let mut below = Below {
        looked_at: 0,
        all: true,
        open: None,
    };
    // The folders that are still to be listed, with the names that lead
    // to each from the folder at the top. Level by level: what is near
    // the top is looked at before the bound is reached.
    let mut to_list = VecDeque::from([(place.clone(), Vec::<String>::new())]);
    // The bound is on what was tried. What counts as looked at is a
    // folder that was opened and asked.
    let mut tried = 0;
    while let Some((at, names)) = to_list.pop_front() {
        let Ok(listed) = system.folders_in(&at) else {
            below.all = false;
            continue;
        };
        if listed.without_a_place > 0 {
            below.all = false;
        }
        for name in listed.folders {
            if tried >= most || Instant::now() >= until {
                below.all = false;
                return below;
            }
            tried += 1;
            let inner = at.of(&name);
            let mut to_it = names.clone();
            to_it.push(name);
            let others = system
                .open(&inner)
                .map_err(|_| ())
                .and_then(|open| system.others_who_can_write(&open).map_err(|_| ()));
            match others {
                Ok(others) if others.is_empty() => {
                    below.looked_at += 1;
                    to_list.push_back((inner, to_it));
                }
                Ok(others) => {
                    below.looked_at += 1;
                    below.all = false;
                    below.open = Some(OpenBelow {
                        folder: shortened(&to_it.join(std::path::MAIN_SEPARATOR_STR), SHOWN_BYTES),
                        who: printable(&others[0], SAID_CHARS),
                    });
                    return below;
                }
                // A folder that could not be opened or asked was not
                // looked at, and what is below it was not either.
                Err(()) => below.all = false,
            }
        }
    }
    below
}

/// How the folder of an entry is at this moment.
enum Now {
    /// It is there and is the folder that was named: where it is, and
    /// the folder, open.
    Same(Place, File),
    /// Nothing is at its place.
    NotThere,
    /// The volume that its place is on is not there.
    NoVolume,
    /// Another volume is there, under the name of the one that the
    /// folder was named on: another card in a card reader, or a volume
    /// that was made anew. What is or is not at the place on that one
    /// says nothing about the folder.
    OtherVolume,
    /// Something else is at its place: what, in a few words.
    Other(&'static str),
    /// The service could not find out, with why.
    Unknown(String),
}

impl Now {
    /// Why the entry is over, if it is: the folder that was named is
    /// not at its place, on a volume that is there, or what is there
    /// was asked and is not that folder. As the end of a sentence that
    /// begins with when it was seen.
    ///
    /// Only an answer counts. A drive that is away may have the folder
    /// on it still, and a folder that could not be opened or asked may
    /// be the one that was named: such an entry rests, and may count
    /// again.
    fn over(&self) -> Option<String> {
        match self {
            Self::NotThere => Some("no folder was at its place".to_owned()),
            Self::Other(what) => Some(format!("there was {what} at its place")),
            Self::Same(..) | Self::NoVolume | Self::OtherVolume | Self::Unknown(_) => None,
        }
    }
}

/// How the folder of an entry is at this moment.
///
/// An answer that would end the entry is held against the volume
/// first. The name of a volume can stand for a drive and not for what
/// is in it, and then "nothing is at its place" and "another folder is
/// at its place" are about whatever medium is in the drive now. Only
/// the volume that the folder was named on can say that the folder is
/// gone. Which volume that is, the entry knows: a folder's number
/// begins with its volume's own.
///
/// The volume is asked after the look, so the medium can have been
/// changed between the two: then "it is the volume" would confirm an
/// answer that was given about another one. So the place is looked at
/// once more after the volume has said yes, and what that look finds
/// is the answer. The look, the volume, the look: to end an entry
/// wrongly, a medium would have to be changed twice by hand within
/// that moment.
fn now(system: &dyn System, folder: &Folder) -> Now {
    let first = seen(system, folder);
    if first.over().is_none() {
        return first;
    }
    match system.is_the_volume_of(&folder.place(), &folder.number) {
        Ok(true) => seen(system, folder),
        Ok(false) => Now::OtherVolume,
        Err(error) => Now::Unknown(format!(
            "the system does not say whether the volume at its place is the one that it was \
             named on: {error}"
        )),
    }
}

/// What a look at the entry's place finds, before the volume is asked
/// about: see [`now`].
fn seen(system: &dyn System, folder: &Folder) -> Now {
    let open = match system.open(&folder.place()) {
        Ok(open) => open,
        Err(NotOpened::NotThere) => return Now::NotThere,
        Err(NotOpened::NoVolume) => return Now::NoVolume,
        Err(NotOpened::NoFolder(what)) => return Now::Other(what),
        Err(NotOpened::Failed(error)) => return Now::Unknown(error.to_string()),
    };
    match system.number_of(&open) {
        Ok(number) if number == folder.number => {}
        Ok(_) => return Now::Other("another folder"),
        Err(error) => return Now::Unknown(error.to_string()),
    }
    // The same number and another owner: a folder that somebody made
    // when the number came round again, or one that changed hands.
    // Either way it is not the folder that was vouched for.
    match system.owner_of(&open) {
        Ok(owner) if owner == folder.owner => {}
        Ok(_) => return Now::Other("a folder with another owner"),
        Err(error) => {
            return Now::Unknown(format!("the system does not say who owns it: {error}"));
        }
    }
    // The same number and the same owner, and not the mark: a folder
    // that was made to have both, or the folder that was named after
    // somebody who may write to it took its mark off. It is only asked
    // for here, never given one: that is done when a folder is named.
    match system.mark_of(&open, false) {
        Ok(Some(mark)) if mark == folder.mark => {}
        Ok(Some(_)) => return Now::Other("a folder with another mark than the one that was named"),
        Ok(None) => {
            return Now::Other("a folder without the mark that the one that was named carries");
        }
        Err(error) => {
            return Now::Unknown(format!(
                "the system does not say which mark it carries: {error}"
            ));
        }
    }
    // Where this very folder is now. Its names can be written in other
    // letters than when it was named, and it is still the same folder.
    match system.place_of(&open) {
        Ok(place) => Now::Same(place, open),
        Err(error) => Now::Unknown(format!("the system does not say where it is: {error}")),
    }
}

/// How the list stands at one moment: what a scan that starts then
/// leaves out, and what is to be known about that.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Held {
    /// The folders that count, each by its number in the list and with
    /// where that folder is at this moment: of every entry whose folder
    /// is there and is the one that was named.
    pub folders: Vec<(u64, Place)>,
    /// How many entries do not count: their folder is not there, is
    /// not the one that was named, or could not be looked at.
    pub resting: usize,
    /// Of those, the entries that are over, by their numbers in the
    /// list and with why: the folder that was named is gone from a
    /// volume that is there, or something else is at its place. Such
    /// an entry never counts again, and is to be taken out of the
    /// list: see [`List::without_the_ended`].
    pub over: Vec<(u64, String)>,
    /// Of the folders that count, into how many somebody other than an
    /// administrator can write at this moment. One that could not be
    /// looked at for that is counted with them.
    pub open: usize,
}

impl Held {
    /// The places that are left out.
    #[must_use]
    pub fn places(&self) -> Vec<Place> {
        self.folders
            .iter()
            .map(|(_, place)| place.clone())
            .collect()
    }

    /// The numbers of the folders that count here and not in `later`,
    /// or that are at another place there.
    #[must_use]
    pub fn not_as_in(&self, later: &Self) -> Vec<u64> {
        self.folders
            .iter()
            .filter(|folder| !later.folders.contains(folder))
            .map(|(id, _)| *id)
            .collect()
    }
}

/// Looks at every folder of the list once: see [`Held`].
#[must_use]
pub fn held(system: &dyn System, folders: &[Folder]) -> Held {
    let mut held = Held::default();
    for folder in folders {
        match now(system, folder) {
            Now::Same(place, open) => {
                if system.open_to_others(&open).unwrap_or(true) {
                    held.open += 1;
                }
                held.folders.push((folder.id, place));
            }
            other => {
                held.resting += 1;
                if let Some(why) = other.over() {
                    held.over.push((folder.id, why));
                }
            }
        }
    }
    held
}

/// A path or a place as an answer shows it: safe to print, and without
/// its middle if it is long.
#[must_use]
pub fn shown(text: &str) -> String {
    printable(&shortened(text, SHOWN_BYTES), SHOWN_BYTES)
}

/// How many bytes of a path a line of the record keeps: two of them
/// have to fit one line with what is around them, however their
/// characters are written there.
const RECORDED_BYTES: usize = 300;

/// A path or a place as a line of the record of changes has it.
#[must_use]
pub fn in_the_record(text: &str) -> String {
    printable(&shortened(text, RECORDED_BYTES), RECORDED_BYTES)
}

/// The list as a caller that may read it is told of it: every entry
/// with how its folder stands at this moment and what is to be known
/// about it.
#[must_use]
pub fn listed(system: &dyn System, folders: &[Folder]) -> Vec<Exclusion> {
    let looked: Vec<Now> = folders.iter().map(|folder| now(system, folder)).collect();
    let named = system.named();
    folders
        .iter()
        .zip(&looked)
        .map(|(folder, at)| {
            // The entries that leave this one's folder out already.
            let inside_of: Vec<u64> = match at {
                Now::Same(place, _) => folders
                    .iter()
                    .zip(&looked)
                    .filter(|(other, _)| other.id != folder.id)
                    .filter_map(|(other, of_other)| match of_other {
                        Now::Same(outer, _) if place.is_in(outer) => Some(other.id),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            entry(system, folder, at, &named, &inside_of)
        })
        .collect()
}

/// One folder as a caller is told of it, looked at by itself: for a
/// folder that is no longer in the list.
#[must_use]
pub fn one(system: &dyn System, folder: &Folder) -> Exclusion {
    entry(system, folder, &now(system, folder), &system.named(), &[])
}

fn entry(
    system: &dyn System,
    folder: &Folder,
    at: &Now,
    named: &[(Named, Place)],
    inside_of: &[u64],
) -> Exclusion {
    let mut notes = Vec::new();
    let (stands, place) = match at {
        Now::Same(place, open) => {
            // What it is comes first. That a whole drive is left out,
            // or the system itself, is the most that can be said about
            // an entry, and must not be what a long answer loses.
            notes.extend(what_it_is(system, place, named));
            match system.others_who_can_write(open) {
                Ok(mut others) => {
                    let more = others.len().saturating_sub(MAX_WRITERS);
                    others.truncate(MAX_WRITERS);
                    notes.extend(others);
                    if more > 0 {
                        notes.push(format!(
                            "{more} more {} said about who can write into it, and not shown",
                            if more == 1 { "thing is" } else { "things are" }
                        ));
                    }
                }
                Err(error) => notes.push(format!(
                    "who else can write into it could not be looked at: {error}"
                )),
            }
            notes.push(what_was_below(&folder.below));
            notes.extend(lies_in(inside_of));
            (Stands::LeftOut, place.clone())
        }
        Now::NotThere => {
            notes.push(
                "no folder is at its place: nothing is left out for this entry, and the next \
                 scan takes it out of the list. A folder that is made there is another folder: \
                 name it, if it is to be left out"
                    .to_owned(),
            );
            (Stands::NotThere, folder.place())
        }
        Now::NoVolume => {
            notes.push(
                "the drive that it is on is not there: nothing is left out for this entry \
                 while that is so, and the entry stays for when the drive is back"
                    .to_owned(),
            );
            (Stands::NotThere, folder.place())
        }
        Now::OtherVolume => {
            notes.push(
                "another volume is where the one was that it is on: another card or disk in \
                 the drive, or a volume that was made anew. Nothing is left out for this \
                 entry while that is so, and the entry stays for when its volume is back. \
                 Take it back if that volume will not be"
                    .to_owned(),
            );
            (Stands::NotThere, folder.place())
        }
        Now::Other(what) => {
            notes.push(format!(
                "there is {what} at its place now, which is scanned. The next scan takes this \
                 entry out of the list: name the folder that is to be left out, if one is"
            ));
            (Stands::AnotherFolder, folder.place())
        }
        Now::Unknown(why) => {
            notes.push(format!(
                "the service could not look at the folder ({why}): nothing is left out for \
                 this entry while that is so, and the entry stays"
            ));
            (Stands::NotLookedAt, folder.place())
        }
    };
    notes.truncate(MAX_NOTES);
    Exclusion {
        id: folder.id,
        written: shown(&folder.written),
        place: shown(&system.written(&place)),
        at: printable(&folder.at, 64),
        by: printable(&folder.by, 200),
        stands,
        notes: notes
            .iter()
            .map(|note| printable(note, SAID_CHARS))
            .collect(),
    }
}

/// Folders of the list by their numbers, as a sentence names them:
/// "number 3", "numbers 3 and 5", and no more than a few of many.
/// Empty for none.
#[must_use]
pub fn numbered(numbers: &[u64]) -> String {
    let written = |numbers: &[u64]| {
        numbers
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    match numbers {
        [] => String::new(),
        [one] => format!("number {one}"),
        [first @ .., last] if numbers.len() <= NAMED_NUMBERS => {
            format!("numbers {} and {last}", written(first))
        }
        _ => format!(
            "numbers {} and {} more",
            written(&numbers[..NAMED_NUMBERS]),
            numbers.len() - NAMED_NUMBERS
        ),
    }
}

/// That a folder lies in others of the list, as one sentence however
/// many they are.
fn lies_in(numbers: &[u64]) -> Option<String> {
    (!numbers.is_empty()).then(|| {
        format!(
            "it lies in {} of this list, which {} it out already",
            numbered(numbers),
            if numbers.len() == 1 {
                "leaves"
            } else {
                "leave"
            }
        )
    })
}

/// What the look below a folder found, as a sentence. It never says
/// that nobody can write below the folder: it says what was found in
/// what was looked at, and when.
fn what_was_below(below: &Below) -> String {
    let counted = |count: u64| {
        if count == 1 {
            "1 folder".to_owned()
        } else {
            format!("{count} folders")
        }
    };
    match &below.open {
        Some(open) => format!(
            "when it was named, a folder below it was open to others: in {}, {}",
            open.folder, open.who
        ),
        None if below.looked_at == 0 && below.all => {
            "when it was named, there was no folder below it".to_owned()
        }
        // Not "none was found" among folders that nobody looked at.
        None if below.looked_at == 0 => {
            "when it was named, the folders below it were not looked at".to_owned()
        }
        None => format!(
            "when it was named, {} below it {} looked at, and none was found that others can \
             write into{}",
            counted(below.looked_at),
            if below.looked_at == 1 { "was" } else { "were" },
            if below.all {
                ""
            } else {
                "; not everything below it was looked at"
            }
        ),
    }
}

/// What is to be said about a place for what it is.
fn what_it_is(system: &dyn System, place: &Place, named: &[(Named, Place)]) -> Vec<String> {
    let mut said = Vec::new();
    if place.names.is_empty() {
        said.push(
            "it is a whole drive: nothing on that drive is scanned through the service".to_owned(),
        );
    }
    for (which, of) in named {
        match which {
            Named::System if place == of => said.push(format!(
                "it is {SYSTEMS_FOLDER}: nothing of the system is scanned through the service"
            )),
            Named::System if of.is_in(place) => said.push(format!(
                "it holds {SYSTEMS_FOLDER}: nothing of the system is scanned through the \
                 service"
            )),
            Named::System if place.is_in(of) => said.push(format!(
                "it lies in {SYSTEMS_FOLDER}, where some folders are open to every user"
            )),
            Named::Users if of.is_in(place) => said.push(
                "it holds the folders of this computer's users, and each of them can write \
                 into their own"
                    .to_owned(),
            ),
            _ => {}
        }
    }
    if system.can_be_taken_out(place) {
        said.push(
            "it is on a drive that can be taken out: a drive that is made to look like it \
             would be left out as well"
                .to_owned(),
        );
    }
    said
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    fn folder(id: u64, names: &[&str]) -> Folder {
        Folder {
            id,
            volume: "volume 1".to_owned(),
            names: names.iter().map(|&name| name.to_owned()).collect(),
            number: format!("number-{id}"),
            owner: "uid 0".to_owned(),
            mark: format!("mark-{id}"),
            written: format!("/{}", names.join("/")),
            at: "2026-12-23T01:00:00Z".to_owned(),
            by: "uid 0".to_owned(),
            below: Below {
                looked_at: 3,
                all: true,
                open: None,
            },
        }
    }

    fn found(names: &[&str], number: &str) -> Found {
        Found {
            place: Place {
                volume: "volume 1".to_owned(),
                names: names.iter().map(|&name| name.to_owned()).collect(),
            },
            number: number.to_owned(),
            owner: "uid 0".to_owned(),
            mark: "a mark".to_owned(),
            below: Below::default(),
        }
    }

    #[test]
    fn a_folder_gets_a_number_that_is_not_given_out_again() {
        let empty = List::default();
        assert!(empty.folders().is_empty());
        let (one, first) = empty
            .with(found(&["games"], "a"), "/games", "then", "uid 0")
            .unwrap();
        assert_eq!(first, 1);
        let (two, second) = one
            .with(found(&["mods"], "b"), "/mods", "then", "uid 0")
            .unwrap();
        assert_eq!(second, 2);
        assert_eq!(two.folders().len(), 2);
        assert_eq!(two.folders()[0].names, ["games"]);
        assert_eq!(two.folders()[0].written, "/games");
        // Taken back, and another named: its number is a new one.
        let (after, taken_back) = two.without(2).unwrap();
        assert_eq!(taken_back.names, ["mods"]);
        assert_eq!(after.folders().len(), 1);
        assert!(after.without(2).is_none());
        assert!(after.without(0).is_none());
        let (again, third) = after
            .with(found(&["mods"], "c"), "/mods", "later", "uid 0")
            .unwrap();
        assert_eq!(third, 3);
        assert_eq!(
            again
                .folders()
                .iter()
                .map(|folder| folder.id)
                .collect::<Vec<_>>(),
            [1, 3]
        );
    }

    #[test]
    fn a_folder_is_in_the_list_once_and_the_list_has_an_end() {
        let mut list = List::default();
        for index in 0..MAX_FOLDERS {
            let name = format!("f{index}");
            (list, _) = list
                .with(found(&[&name], &name), "/x", "then", "uid 0")
                .unwrap();
        }
        assert_eq!(list.folders().len(), MAX_FOLDERS);
        // The same folder again, whatever it is called by now: by its
        // number.
        assert_eq!(
            list.with(found(&["renamed"], "f7"), "/renamed", "then", "uid 0")
                .unwrap_err(),
            NotAdded::Twice(8)
        );
        // And one more than it takes.
        assert_eq!(
            list.with(found(&["new"], "new"), "/new", "then", "uid 0")
                .unwrap_err(),
            NotAdded::Full
        );
    }

    #[test]
    fn the_same_folder_is_the_same_number_owner_and_mark() {
        let (list, _) = List::default()
            .with(found(&["games"], "a"), "/games", "then", "uid 0")
            .unwrap();
        // A folder that has the number and belongs to somebody else, or
        // that carries another mark, is not the one in the list: it is
        // taken, and the entry that was there rests.
        let changed_hands = Found {
            owner: "uid 1000".to_owned(),
            ..found(&["games"], "a")
        };
        let marked_anew = Found {
            mark: "another mark".to_owned(),
            ..found(&["games"], "a")
        };
        let same = found(&["elsewhere"], "a");
        assert_eq!(
            list.with(same, "/elsewhere", "then", "uid 0").unwrap_err(),
            NotAdded::Twice(1)
        );
        let (list, second) = list
            .with(changed_hands, "/games", "later", "uid 0")
            .unwrap();
        let (list, third) = list.with(marked_anew, "/games", "later", "uid 0").unwrap();
        assert_eq!((second, third), (2, 3));
        assert_eq!(list.folders()[2].mark, "another mark");
        // And such a list is one that the service wrote: it is read
        // back.
        let written = serde_json::to_value(&list).unwrap();
        assert_eq!(serde_json::from_value::<List>(written).unwrap(), list);
    }

    #[test]
    fn only_an_entry_that_is_still_the_one_that_was_looked_at_is_taken_out() {
        let looked_at = vec![
            folder(1, &["games"]),
            folder(2, &["mods"]),
            folder(3, &["maps"]),
        ];
        let list = |folders: &[Folder]| List {
            next: 10,
            folders: folders.to_vec(),
        };
        let over = |ids: &[u64]| -> Vec<(u64, String)> {
            ids.iter().map(|id| (*id, format!("why {id}"))).collect()
        };
        // Nothing is over: the list is as it was.
        let (after, ended) = list(&looked_at).without_the_ended(&looked_at, &[]);
        assert_eq!(after, list(&looked_at));
        assert!(ended.is_empty());
        // Two are over, and the list is as it was looked at: both go,
        // each with why, and the third stays.
        let (after, ended) = list(&looked_at).without_the_ended(&looked_at, &over(&[1, 3]));
        assert_eq!(after.folders(), &looked_at[1..2]);
        assert_eq!(after.next, 10);
        assert_eq!(
            ended,
            [
                (looked_at[0].clone(), "why 1".to_owned()),
                (looked_at[2].clone(), "why 3".to_owned())
            ]
        );
        // Between the look and now, one of them was taken back: it is
        // not there to be taken out, and that is no error.
        let (after, ended) = list(&looked_at[1..]).without_the_ended(&looked_at, &over(&[1, 3]));
        assert_eq!(after.folders(), &looked_at[1..2]);
        assert_eq!(ended.len(), 1);
        // And one was taken back and named anew, which makes another
        // entry of it: with another number, as it always is while the
        // file of the list lasts, or with the same one after the list
        // was begun anew. Either way the entry that is there now is not
        // the one that was looked at, and it stays.
        let named_anew = Folder {
            mark: "another mark".to_owned(),
            ..folder(1, &["games"])
        };
        let renumbered = Folder {
            id: 7,
            ..folder(1, &["games"])
        };
        for now in [named_anew, renumbered] {
            let current = list(&[now.clone(), looked_at[1].clone()]);
            let (after, ended) = current.without_the_ended(&looked_at, &over(&[1]));
            assert_eq!(after, current, "{now:?}");
            assert!(ended.is_empty());
        }
        // A number that the look did not have is nobody's.
        let (after, ended) = list(&looked_at).without_the_ended(&looked_at, &over(&[9]));
        assert_eq!(after, list(&looked_at));
        assert!(ended.is_empty());
    }

    #[test]
    fn folders_of_the_list_are_named_by_their_numbers_in_one_sentence() {
        assert_eq!(numbered(&[]), "");
        assert_eq!(numbered(&[3]), "number 3");
        assert_eq!(numbered(&[3, 5]), "numbers 3 and 5");
        assert_eq!(numbered(&[1, 2, 3, 4, 5]), "numbers 1, 2, 3, 4 and 5");
        assert_eq!(
            numbered(&[1, 2, 3, 4, 5, 6]),
            "numbers 1, 2, 3, 4, 5 and 1 more"
        );
        assert_eq!(
            numbered(&(1..=64).collect::<Vec<u64>>()),
            "numbers 1, 2, 3, 4, 5 and 59 more"
        );
        assert_eq!(lies_in(&[]), None);
        assert_eq!(
            lies_in(&[7]).unwrap(),
            "it lies in number 7 of this list, which leaves it out already"
        );
        assert_eq!(
            lies_in(&[7, 9]).unwrap(),
            "it lies in numbers 7 and 9 of this list, which leave it out already"
        );
    }

    #[test]
    fn what_counted_when_a_scan_started_is_compared_with_what_counts_when_it_ends() {
        let at = |names: &[&str]| Place {
            volume: "volume 1".to_owned(),
            names: names.iter().map(|&name| name.to_owned()).collect(),
        };
        let before = Held {
            folders: vec![(1, at(&["games"])), (2, at(&["mods"])), (5, at(&["maps"]))],
            resting: 1,
            open: 0,
            over: Vec::new(),
        };
        assert_eq!(
            before.places(),
            [at(&["games"]), at(&["mods"]), at(&["maps"])]
        );
        assert_eq!(before.not_as_in(&before), [0_u64; 0]);
        // One is gone, one is the same folder at another place, and one
        // that rested counts now: the first two are what changed.
        let after = Held {
            folders: vec![(2, at(&["Mods"])), (5, at(&["maps"])), (7, at(&["new"]))],
            resting: 1,
            open: 0,
            over: vec![(1, "no folder was at its place".to_owned())],
        };
        assert_eq!(before.not_as_in(&after), [1, 2]);
        assert_eq!(before.not_as_in(&Held::default()), [1, 2, 5]);
    }

    #[test]
    fn the_list_is_written_with_every_field_and_read_back_as_it_was() {
        let list = List {
            next: 4,
            folders: vec![folder(1, &["games"]), {
                let mut inner = folder(3, &["users", "a", "Mods"]);
                inner.below = Below {
                    looked_at: 12,
                    all: false,
                    open: Some(OpenBelow {
                        folder: "maps".to_owned(),
                        who: "every user of this computer can put files into it".to_owned(),
                    }),
                };
                inner
            }],
        };
        let written = serde_json::to_value(&list).unwrap();
        assert_eq!(
            written,
            json!({
                "next": 4,
                "folders": [
                    {
                        "id": 1, "volume": "volume 1", "names": ["games"],
                        "number": "number-1", "owner": "uid 0", "mark": "mark-1",
                        "as": "/games",
                        "at": "2026-12-23T01:00:00Z", "by": "uid 0",
                        "below": {"looked_at": 3, "all": true}
                    },
                    {
                        "id": 3, "volume": "volume 1", "names": ["users", "a", "Mods"],
                        "number": "number-3", "owner": "uid 0", "mark": "mark-3",
                        "as": "/users/a/Mods",
                        "at": "2026-12-23T01:00:00Z", "by": "uid 0",
                        "below": {
                            "looked_at": 12, "all": false,
                            "open": {
                                "folder": "maps",
                                "who": "every user of this computer can put files into it"
                            }
                        }
                    }
                ]
            })
        );
        assert_eq!(serde_json::from_value::<List>(written).unwrap(), list);
    }

    #[test]
    fn a_list_that_the_service_could_not_have_written_is_not_read() {
        let good = json!({
            "id": 1, "volume": "volume 1", "names": ["games"], "number": "n", "owner": "uid 0",
            "mark": "m", "as": "/games", "at": "then", "by": "uid 0",
            "below": {"looked_at": 0, "all": true}
        });
        let list = |folders: serde_json::Value, next: u64| {
            serde_json::from_value::<List>(json!({"next": next, "folders": folders}))
        };
        assert_eq!(list(json!([good]), 2).unwrap().folders().len(), 1);
        let without = |field: &str| {
            let mut entry = good.clone();
            entry.as_object_mut().unwrap().remove(field);
            entry
        };
        let with = |field: &str, value: serde_json::Value| {
            let mut entry = good.clone();
            entry[field] = value;
            entry
        };
        // Every field has to be there: an entry without its names would
        // be the whole volume, and one without its number, its owner or
        // its mark would be more folders than the one that was named.
        for field in [
            "id", "volume", "names", "number", "owner", "mark", "as", "at", "by", "below",
        ] {
            assert!(list(json!([without(field)]), 2).is_err(), "without {field}");
        }
        // And nothing that the service does not write.
        assert!(list(json!([with("everything", json!(true))]), 2).is_err());
        assert!(
            serde_json::from_value::<List>(json!({"next": 2, "folders": [good], "more": 1}))
                .is_err()
        );
        assert!(serde_json::from_value::<List>(json!({"folders": []})).is_err());
        for (wrong, why) in [
            (
                with("id", json!(0)),
                "a number that the list has not given out",
            ),
            (
                with("id", json!(2)),
                "a number that the list has not given out",
            ),
            (with("volume", json!("")), "names no volume"),
            (with("names", json!(["games", ""])), "no name of a file"),
            (with("names", json!([".."])), "no name of a file"),
            (with("names", json!(["a/b"])), "no name of a file"),
            (with("names", json!(["a\u{0}b"])), "no name of a file"),
            (
                with("names", json!(["x".repeat(PLACE_BYTES)])),
                "longer than the list takes",
            ),
            (with("number", json!("")), "no number of its own"),
            (with("owner", json!("")), "names no owner"),
            (with("mark", json!("")), "has no mark"),
            (
                with("as", json!("x".repeat(WRITTEN_BYTES + 1))),
                "longer than the list takes",
            ),
        ] {
            let error = list(json!([wrong]), 2).unwrap_err().to_string();
            assert!(error.contains(why), "{error}");
        }
        // The last number that there is has none after it for the
        // next folder. The one before it is a number like any other,
        // and the folder that is named then gets it.
        let error = list(json!([good]), u64::MAX).unwrap_err().to_string();
        assert!(error.contains("the last that there is"), "{error}");
        assert_eq!(
            list(json!([good]), u64::MAX - 1).unwrap().folders().len(),
            1
        );
        // The same folder twice, by its number in the list or by its
        // own.
        let second = with("id", json!(2));
        assert!(
            list(json!([good, second]), 3)
                .unwrap_err()
                .to_string()
                .contains("twice")
        );
        assert!(
            list(json!([good, good]), 3)
                .unwrap_err()
                .to_string()
                .contains("twice")
        );
        // The same number and owner with another mark is another
        // folder to the list, as it is with another owner.
        let mut marked_anew = with("id", json!(2));
        marked_anew["mark"] = json!("m2");
        assert_eq!(
            list(json!([good, marked_anew]), 3).unwrap().folders().len(),
            2
        );
        // More folders than the list takes.
        let many: Vec<serde_json::Value> = (1..=MAX_FOLDERS as u64 + 1)
            .map(|id| {
                let mut entry = with("id", json!(id));
                entry["number"] = json!(format!("n{id}"));
                entry
            })
            .collect();
        assert!(
            list(json!(many), 100)
                .unwrap_err()
                .to_string()
                .contains("the list takes 64")
        );
    }

    /// A system of which only what a sentence about a place needs is
    /// asked, and who can write into a folder.
    #[derive(Default)]
    struct OnlyDrives {
        taken_out: bool,
        writers: Vec<String>,
    }

    impl crate::places::Places for OnlyDrives {
        fn place_of(&self, _open: &File) -> std::io::Result<Place> {
            unreachable!("not asked here")
        }

        fn names_of(&self, _open: &File) -> std::io::Result<u64> {
            unreachable!("not asked here")
        }
    }

    impl crate::places::Tree for OnlyDrives {
        fn folder(
            &self,
            _folder: &File,
            _name: &std::ffi::OsStr,
        ) -> Result<File, crate::places::Unopened> {
            unreachable!("not asked here")
        }

        fn listing(&self) -> Box<dyn crate::places::Listing> {
            unreachable!("not asked here")
        }

        fn file(
            &self,
            _folder: &File,
            _name: &std::ffi::OsStr,
        ) -> Result<File, crate::places::Unopened> {
            unreachable!("not asked here")
        }
    }

    impl System for OnlyDrives {
        fn open(&self, _place: &Place) -> Result<File, NotOpened> {
            unreachable!("not asked here")
        }

        fn open_to_list(&self, _place: &Place) -> Result<File, NotOpened> {
            unreachable!("not asked here")
        }

        fn open_the_way(&self, _place: &Place) -> Result<Vec<File>, NotOpened> {
            unreachable!("not asked here")
        }

        fn content_is_elsewhere(&self, _open: &File) -> std::io::Result<bool> {
            unreachable!("not asked here")
        }

        fn start(
            &self,
            _path: &std::path::Path,
        ) -> Result<crate::places::Started, crate::places::NotStarted> {
            unreachable!("not asked here")
        }

        fn owner_of(&self, _open: &File) -> std::io::Result<String> {
            unreachable!("not asked here")
        }

        fn number_of(&self, _open: &File) -> std::io::Result<String> {
            unreachable!("not asked here")
        }

        fn is_the_volume_of(&self, _place: &Place, _number: &str) -> std::io::Result<bool> {
            unreachable!("not asked here")
        }

        fn mark_of(&self, _open: &File, _make: bool) -> std::io::Result<Option<String>> {
            unreachable!("not asked here")
        }

        fn others_who_can_write(&self, _open: &File) -> std::io::Result<Vec<String>> {
            Ok(self.writers.clone())
        }

        fn folders_in(&self, _place: &Place) -> std::io::Result<crate::places::Listed> {
            unreachable!("not asked here")
        }

        fn can_be_taken_out(&self, _place: &Place) -> bool {
            self.taken_out
        }

        fn named(&self) -> Vec<(Named, Place)> {
            Vec::new()
        }

        fn written(&self, place: &Place) -> String {
            place.names.join("/")
        }
    }

    #[test]
    fn a_whole_drive_and_the_folders_that_have_a_name_are_said_by_what_they_are() {
        let place = |names: &[&str]| Place {
            volume: "volume 1".to_owned(),
            names: names.iter().map(|&name| name.to_owned()).collect(),
        };
        let fixed = OnlyDrives::default();
        let named = [
            (Named::System, place(&["Windows"])),
            (Named::Users, place(&["Users"])),
        ];
        let said = |at: &Place| what_it_is(&fixed, at, &named);
        // The top of a volume is all of it, with everything that has a
        // name on it.
        assert_eq!(
            said(&place(&[])),
            [
                "it is a whole drive: nothing on that drive is scanned through the service"
                    .to_owned(),
                format!(
                    "it holds {SYSTEMS_FOLDER}: nothing of the system is scanned through the \
                     service"
                ),
                "it holds the folders of this computer's users, and each of them can write \
                 into their own"
                    .to_owned()
            ]
        );
        assert_eq!(
            said(&place(&["Windows"])),
            [format!(
                "it is {SYSTEMS_FOLDER}: nothing of the system is scanned through the service"
            )]
        );
        assert_eq!(
            said(&place(&["Windows", "Temp"])),
            [format!(
                "it lies in {SYSTEMS_FOLDER}, where some folders are open to every user"
            )]
        );
        assert_eq!(
            said(&place(&["Users"])),
            [
                "it holds the folders of this computer's users, and each of them can write into \
              their own"
            ]
        );
        // One user's own folder holds nobody else's, and a folder that
        // only begins like one with a name is another folder. Neither
        // is a folder on another volume with the same names.
        assert_eq!(said(&place(&["Users", "a"])), [""; 0]);
        assert_eq!(said(&place(&["Windows.old"])), [""; 0]);
        assert_eq!(said(&place(&["Games"])), [""; 0]);
        let elsewhere = Place {
            volume: "volume 2".to_owned(),
            names: vec!["Windows".to_owned()],
        };
        assert_eq!(said(&elsewhere), [""; 0]);
        // A drive that can be taken out is said of whatever is on it.
        let taken_out = OnlyDrives {
            taken_out: true,
            ..OnlyDrives::default()
        };
        assert_eq!(
            what_it_is(&taken_out, &place(&["Games"]), &named),
            [
                "it is on a drive that can be taken out: a drive that is made to look like it \
              would be left out as well"
            ]
        );
    }

    #[test]
    fn what_a_folder_is_is_said_first_and_nothing_that_is_said_of_it_is_cut() {
        let place = |names: &[&str]| Place {
            volume: "volume 1".to_owned(),
            names: names.iter().map(|&name| name.to_owned()).collect(),
        };
        let named = [
            (Named::System, place(&["Windows"])),
            (Named::Users, place(&["Users"])),
        ];
        let can_write = |count: usize| -> Vec<String> {
            (1..=count)
                .map(|number| format!("user {number} can put files into it"))
                .collect()
        };
        // The most that there is to say about one folder: a whole drive
        // that can be taken out, with the system and the users' folders
        // on it, into which six others can write, with a folder below
        // it that was open, and inside three others of the list.
        let mut kept = folder(4, &[]);
        kept.below = Below {
            looked_at: 2,
            all: false,
            open: Some(OpenBelow {
                folder: "Users".to_owned(),
                who: "every user of this computer can put files into it".to_owned(),
            }),
        };
        let said = |writers: usize| {
            let system = OnlyDrives {
                taken_out: true,
                writers: can_write(writers),
            };
            let at = Now::Same(place(&[]), tempfile::tempfile().unwrap());
            entry(&system, &kept, &at, &named, &[1, 2, 3]).notes
        };
        let what_it_is = [
            "it is a whole drive: nothing on that drive is scanned through the service".to_owned(),
            format!(
                "it holds {SYSTEMS_FOLDER}: nothing of the system is scanned through the service"
            ),
            "it holds the folders of this computer's users, and each of them can write into \
             their own"
                .to_owned(),
            "it is on a drive that can be taken out: a drive that is made to look like it would \
             be left out as well"
                .to_owned(),
        ];
        let after = [
            "when it was named, a folder below it was open to others: in Users, every user of \
             this computer can put files into it"
                .to_owned(),
            "it lies in numbers 1, 2 and 3 of this list, which leave it out already".to_owned(),
        ];
        // All of it is said, and what the folder is comes first.
        assert_eq!(
            said(6),
            [&what_it_is[..], &can_write(6), &after[..]].concat()
        );
        // As many sentences about who can write as are sent at most.
        assert_eq!(
            said(MAX_WRITERS),
            [&what_it_is[..], &can_write(MAX_WRITERS), &after[..]].concat()
        );
        // A system that says more than that: the first of them, and how
        // many more there were. Nothing else gives way for them.
        for (more, counted) in [
            (
                1,
                "1 more thing is said about who can write into it, and not shown",
            ),
            (
                12,
                "12 more things are said about who can write into it, and not shown",
            ),
        ] {
            let all = said(MAX_WRITERS + more);
            assert_eq!(
                all,
                [
                    &what_it_is[..],
                    &can_write(MAX_WRITERS),
                    &[counted.to_owned()],
                    &after[..]
                ]
                .concat()
            );
            assert!(all.len() <= MAX_NOTES);
        }
    }

    #[test]
    fn what_was_found_below_is_said_as_what_was_looked_at() {
        let below = |looked_at: u64, all: bool| Below {
            looked_at,
            all,
            open: None,
        };
        assert_eq!(
            what_was_below(&below(0, true)),
            "when it was named, there was no folder below it"
        );
        assert_eq!(
            what_was_below(&below(1, true)),
            "when it was named, 1 folder below it was looked at, and none was found that \
             others can write into"
        );
        assert_eq!(
            what_was_below(&below(2000, false)),
            "when it was named, 2000 folders below it were looked at, and none was found that \
             others can write into; not everything below it was looked at"
        );
        // Nothing was looked at, and there may be folders: not "none was
        // found".
        assert_eq!(
            what_was_below(&below(0, false)),
            "when it was named, the folders below it were not looked at"
        );
        assert_eq!(
            what_was_below(&Below {
                looked_at: 7,
                all: false,
                open: Some(OpenBelow {
                    folder: "a/b".to_owned(),
                    who: "every user of this computer can put files into it".to_owned()
                })
            }),
            "when it was named, a folder below it was open to others: in a/b, every user of \
             this computer can put files into it"
        );
    }
}
