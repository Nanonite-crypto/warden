//! The quarantine that the service keeps for the whole computer.
//!
//! A user's own quarantine is a folder of that user's, and
//! `warden quarantine` works on it with the user's rights. This one
//! belongs to the service: it lies in the folder of the service's
//! state, where the users of the computer are kept out, and callers ask
//! the service to put a file into it.
//!
//! # The rule
//!
//! A file leaves its place, and comes back to one, with the rights of
//! whoever asked, through something that is opened once. And the
//! service's own rights change nothing outside the service's own
//! folder, and open no file there.
//!
//! - The file is opened *as the caller*, for reading and for deleting
//!   in the same opening. Whether a caller "could delete" a file is
//!   then the system's answer to the caller, and nothing that the
//!   service works out from an access list.
//! - Everything after that is asked of what is open: where the file
//!   really is, who signed it, its content and what is kept with it,
//!   its removal. No path is read a second time.
//! - A file comes back into a folder that is opened *as the caller*
//!   too, from the top of its volume down, each folder from the one
//!   above it and no link gone through. The file is made by its one
//!   name from the folder that is held, and gets its final name in
//!   that same folder: where a file can be put is then the system's
//!   answer to the caller as well, and a folder that somebody swapped
//!   for a link since the taking ends the way.
//! - That holds for an administrator too. The service's own rights
//!   open no file for the quarantine, and make none.
//!
//! # What is here
//!
//! - [`Takes`] and [`Held`] are what the service asks of the system
//!   for a taking: the opening, and the file that is held. The
//!   system's side takes the caller's rights on for every opening
//!   that it makes, and for nothing else.
//! - [`Returns`], [`HeldFolder`] and [`Made`] are what it asks for the
//!   way back: the folder that a file goes into, held open with the
//!   folders above it, and the file that is made in it. [`back`] is
//!   what the service hands the quarantine's crate to put a file back
//!   with, and what it keeps about where.
//! - [`removal`] is how a held file is removed on Windows, where there
//!   are two ways and the choice between them is the service's.
//! - [`guards`] are the looks at a file before it goes: a file that
//!   the computer may not start without stays.
//! - [`Store`] is the quarantine itself as the service keeps it: who
//!   asked for which entry, who may see which, and how much it may
//!   hold. The layout on the disk is the one of every quarantine, by
//!   the crate that keeps one, opened so that what was cut off is
//!   settled inside the folder only.
//!
//! # Who sees what, and who takes what out
//!
//! A caller is told of the entries that it asked for itself, without
//! an administrator's rights. A caller with them is told of every
//! entry. Asked about an entry by its identifier, the service answers
//! a caller who may not know of it as it answers for an identifier
//! that no entry has: in the code, the words and the counts.
//!
//! Putting a file back and removing an entry for good are for those
//! who administer the store, whoever asked for the entry: putting
//! back is the strongest request there is, a file in a place of the
//! caller's choosing with what was kept with it. A caller that does
//! not administer is told so before any entry is looked up, in the
//! same words whatever it named. An entry that one request takes out
//! is held for that request: see [`Leaving`].
//!
//! # How much it may hold
//!
//! What a user puts in, the user cannot take out, so without limits
//! one user could fill the store for good: see [`Limits`]. A request
//! holds its room from before the copy until it has ended, so the
//! limits hold when two requests come at once, and the store is not
//! held closed while one of them copies.

pub mod back;
pub mod guards;
pub mod removal;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use warden_engine::Rights;
use warden_engine::places::Place;
use warden_engine::text::printable;
use warden_ipc::{ErrorCode, Identity, Quarantined};
use warden_quarantine::{
    BackTo, CUT_OFF, CutOff, Entry, EntryInfo, Handed, KeptWith, Outcome, PUT_BACK_CUT_OFF,
    PutBack, PutBackCutOff, PutsBack, Quarantine, QuarantineError,
};

pub use removal::Removed;

/// How much of a path or a name is shown in what a caller is told.
const SHOWN_CHARS: usize = 300;

/// The folder of the store, in the folder of the service's state.
pub const FOLDER: &str = "quarantine";

/// The kind of record that the service keeps with an entry: see
/// [`Asked`].
pub const ASKED: &str = "asked";

/// The layout of an [`Asked`] that this program writes.
pub const ASKED_LAYOUT: u32 = 1;

/// What an entry takes on the disk beyond its content, at most: its
/// record, and the records that are kept with it. A request holds this
/// much room on top of the file's size. The record has the mark of a
/// file from the internet and its access rights in it, written as hex,
/// and each can be tens of thousands of bytes.
const BESIDE_THE_CONTENT: u64 = 512 * 1024;

/// How long the service waits where the system has a call wait for
/// another program.
///
/// A program can hold a file in a way that has the system ask it
/// before the file is removed or given another name under it. An
/// opening can be told not to wait for such a program, and every
/// opening that the service makes for a caller is. Removing a file and
/// naming one through what is held cannot be told so: the system asks
/// the program, and waits for its answer with no limit of its own. The
/// service gives such a call up after this long. Nothing was done by
/// it then, and whoever asked is told that the file is in use.
pub const PATIENCE_WITH_A_HOLDER: Duration = Duration::from_secs(3);

/// What is said of a call that was given up because a program that
/// holds the file did not let go: words that go after a colon, or
/// after "because".
#[must_use]
pub fn not_let_go() -> String {
    format!(
        "another program holds it and did not let go of it when the system asked it to: the \
         service waits {} seconds for that, and no longer",
        PATIENCE_WITH_A_HOLDER.as_secs()
    )
}

/// What is said of a file that was made for a putting back and did
/// not go when it was thrown away: whether it was emptied, and why it
/// is still there. Words that go after "a file was left there:".
pub(crate) fn not_discarded(emptied: io::Result<()>, not_removed: &io::Error) -> io::Error {
    io::Error::new(
        not_removed.kind(),
        match emptied {
            Ok(()) => format!("it was emptied, and it could not be removed ({not_removed})"),
            Err(not_emptied) => format!(
                "it has what was written of the content: it could neither be emptied \
                 ({not_emptied}) nor removed ({not_removed})"
            ),
        },
    )
}

/// Why a file was not opened to be taken.
#[derive(Debug)]
pub enum NotHeld {
    /// Nothing has that name, or the folder that it would be in is not
    /// there.
    NotThere,
    /// A link has the name. It was not gone through, and nothing that
    /// it leads to was spoken to.
    Link,
    /// Something has the name that is no file: what, in a word or two
    /// that go after "it is".
    Other(&'static str),
    /// The system does not let this caller open the file for reading
    /// and for deleting.
    NotAllowed(io::Error),
    /// Another program holds the file so that it cannot be opened like
    /// this.
    InUse(io::Error),
    /// The file lies on a medium that can only be read.
    ReadOnlyMedium,
    /// The file is on another computer.
    OnAnotherComputer,
    /// The file's content is not on this disk: a cloud service keeps
    /// it, and reading the file would fetch it.
    Elsewhere,
    /// The caller's rights could not be taken on for the opening.
    Rights(io::Error),
    /// It could not be opened, or not asked what it is.
    Failed(io::Error),
}

/// Why a file that was held did not go. It is where it was.
#[derive(Debug)]
pub struct NotGone {
    /// Whether a program keeps it: a refusal that ends with that
    /// program.
    pub in_use: bool,
    /// Why, in words that go after "could not be removed, so it was
    /// not quarantined:".
    pub why: String,
}

/// What the service asks the system for when it takes a file.
///
/// An implementation is shared between everything that asks.
pub trait Takes: Send + Sync {
    /// Opens the file at `path` to be taken: a full path, in the form
    /// in which every name is taken as it is written. What has exactly
    /// that name is opened, once, for reading and for deleting, so
    /// that nobody else can write to it meanwhile. A link at the end
    /// is not gone through; links on the way are, because the path is
    /// the caller's. The opening does not wait for a program that
    /// holds the file.
    ///
    /// `rights` are the caller's, where the service has more than its
    /// callers. The system takes them on for every opening that it
    /// makes for this file, here and through what it returns, and lays
    /// them down after each: nothing else is done with them on.
    ///
    /// # Errors
    ///
    /// Why nothing is held. Nothing was changed.
    fn open(&self, path: &Path, rights: Option<Arc<dyn Rights>>) -> Result<Box<dyn Held>, NotHeld>;
}

/// A file that is open to be taken. Everything that the service does
/// with the file, it does through this.
pub trait Held: Send {
    /// The open file: its content is read through it, and it is what
    /// is asked where the file really is and who signed it.
    fn file(&self) -> &File;

    /// What the quarantine keeps with a file besides its content, each
    /// asked of the open file, and what the file's file system did not
    /// have to keep, a sentence each.
    ///
    /// # Errors
    ///
    /// If the system does not say what the open file is. An error of
    /// the kind [`io::ErrorKind::ResourceBusy`] says that another
    /// program holds a part of the file that was to be read, such as
    /// the stream beside its content: that is a file in use, and
    /// nothing that failed.
    fn kept_with(&self) -> io::Result<(KeptWith, Vec<String>)>;

    /// The other names that lead to the file's content, written for a
    /// person, as far as the system names them from the open file.
    /// Asked for a caller with an administrator's rights only: such a
    /// name can lie in a folder that a user may not read.
    ///
    /// # Errors
    ///
    /// If the system does not name them.
    fn other_names(&self) -> io::Result<Vec<String>>;

    /// Removes the file from its place, through what is held. The file
    /// is gone at the latest when this is dropped, and it is not gone
    /// from anywhere else: a file with more names keeps the others.
    ///
    /// A program that holds the file so that the system asks it first
    /// is waited for no longer than [`PATIENCE_WITH_A_HOLDER`].
    ///
    /// # Errors
    ///
    /// Why the file did not go. It is where it was.
    fn remove(&self) -> Result<Removed, NotGone>;
}

/// The system that the program runs on, as the service asks it when it
/// takes a file.
#[must_use]
pub fn of_this_computer() -> Arc<dyn Takes> {
    crate::places::takes()
}

/// Why the folder that a file is to come back to was not opened.
/// Nothing was changed.
#[derive(Debug)]
pub enum NoWay {
    /// The volume that the place is on is not there.
    NoVolume,
    /// A folder of the way is not there: which, by its name. Without
    /// a name, the folder that was asked for by a path.
    NotThere(String),
    /// A link is where a folder of the way should be: which, by its
    /// name. It was not gone through, and nothing that it leads to was
    /// spoken to.
    Link(String),
    /// Something that is no folder is where a folder of the way
    /// should be: which, by its name. Without a name, what was asked
    /// for by a path.
    NoFolder(String),
    /// The system does not let this caller into a folder of the way.
    NotAllowed(io::Error),
    /// Another program holds a folder of the way back, and that is
    /// not waited for.
    Held,
    /// The folder is on another computer.
    OnAnotherComputer,
    /// The folder lies on a medium that can only be read.
    ReadOnlyMedium,
    /// The caller's rights could not be taken on for an opening.
    Rights(io::Error),
    /// A folder could not be opened, or not asked what it is.
    Failed(io::Error),
}

/// What an entry's mark of a putting back that was cut off says: see
/// [`Store::back_mark`].
#[derive(Debug)]
pub enum BackMark {
    /// The entry has none.
    None,
    /// Where the file was going, and under which name it was written.
    Says(PutBackCutOff),
    /// The entry has one, and it cannot be read: why. Something may
    /// lie where the file was going, and nothing says where that is.
    Unreadable(String),
}

/// What has a name in a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// Nothing.
    Nothing,
    /// A file, and nothing that stands for something else: of so many
    /// bytes.
    File(u64),
    /// Something else: what, in a word or two that go after "there
    /// is".
    Other(&'static str),
}

/// Why a file was not made in a folder, or did not get its name
/// there.
#[derive(Debug)]
pub enum NotMade {
    /// Something has the name.
    Taken,
    /// The system does not let this caller do it there.
    NotAllowed(io::Error),
    /// The caller's rights could not be taken on for it.
    Rights(io::Error),
    /// Another program holds the file, or the file whose place it was
    /// to take, and did not let go when the system asked it to: the
    /// naming was given up after [`PATIENCE_WITH_A_HOLDER`], and
    /// nothing was changed by it.
    Held,
    /// A program has the file open whose place it was to take, and the
    /// system puts nothing in the place of a file that is open. With
    /// the programs that the system names as having that file, by the
    /// numbers that it gives them, if it named any.
    InUse(Vec<u32>),
    /// The system refused to put it in the place of the file that has
    /// the name, with the one answer that it has for a caller whose
    /// rights do not reach that file and for a file that a program
    /// uses, and nothing told the two apart.
    NotAllowedOrInUse(io::Error),
    /// The caller may not remove the file whose place it was to take:
    /// the system said so of that file itself, when it was asked for
    /// it to be removed. With the programs that the system names as
    /// having that file open, if any: they would stand in the way as
    /// well, and ending them would not be enough.
    MayNotReplace(io::Error, Vec<u32>),
    /// It failed otherwise.
    Failed(io::Error),
}

/// What the service asks the system for when it puts a file back.
///
/// An implementation is shared between everything that asks.
pub trait Returns: Send + Sync {
    /// Where the folder at `path` really is: for a file that is to
    /// come back to a place that its caller names. `path` is a full
    /// path, in the form in which every name is taken as it is
    /// written, and it is the caller's: links on the way are gone
    /// through, with the caller's `rights` on, and nothing is opened
    /// from what is found but by [`open`](Self::open), which goes
    /// through none.
    ///
    /// # Errors
    ///
    /// Why the folder was not found. A folder that is not there is
    /// named by the path that was asked for.
    fn folder_of(&self, path: &Path, rights: Option<Arc<dyn Rights>>) -> Result<Place, NoWay>;

    /// Opens the folder at `place` for a file to be put into it: the
    /// top of its volume by the volume's own name, and every folder
    /// below it by its one name from the folder above, as what it is.
    /// A link where a folder should be is not gone through, and
    /// nothing that it leads to is spoken to. Every folder of the way
    /// stays open for as long as what is returned lives, so that none
    /// of them can be given another name or be replaced meanwhile.
    ///
    /// `rights` are the caller's, where the service has more than its
    /// callers. The system takes them on for every opening by a name
    /// that it makes on this way, here and through what it returns,
    /// and lays them down after each: nothing else is done with them
    /// on.
    ///
    /// # Errors
    ///
    /// Why no folder is held.
    fn open(
        &self,
        place: &Place,
        rights: Option<Arc<dyn Rights>>,
    ) -> Result<Box<dyn HeldFolder>, NoWay>;

    /// What has `name` in the folder at `place` at this moment, found
    /// by the way that [`open`](Self::open) goes, and with nothing
    /// asked of the folder but to be told about it: for a look that
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// Why the folder was not reached, or what is in it not looked
    /// at.
    fn look(&self, place: &Place, name: &str, rights: Option<Arc<dyn Rights>>)
    -> Result<At, NoWay>;
}

/// A folder that is held open for a file to come back into it.
pub trait HeldFolder: Send {
    /// Where the folder really is, as the system says of what is
    /// open.
    ///
    /// # Errors
    ///
    /// If the system does not say.
    fn place(&self) -> io::Result<Place>;

    /// What has `name` in the folder, looked at as what it is: a link
    /// is a link, and is not gone through.
    ///
    /// # Errors
    ///
    /// If it could not be looked at.
    fn at(&self, name: &str) -> io::Result<At>;

    /// Makes a file in the folder under `name`, which nothing may
    /// have, to be written to. `info` is the record of the file that
    /// it is going to be: what a file has to be made with comes from
    /// it, and what it is to have before any content is written into
    /// it. On Windows that is the mark of a file from the internet and
    /// the access rights that the entry holds: a file is made with the
    /// rights that its folder hands down, and what a power cut leaves
    /// of it is not to lie there under those.
    ///
    /// # Errors
    ///
    /// Why no file was made. Nothing is left of one.
    fn make(&self, name: &str, info: &EntryInfo) -> Result<Box<dyn Made>, NotMade>;

    /// Removes what has `name` in the folder if it is a file, and says
    /// whether it did: for what an earlier putting back left there
    /// under its name of the moment. A link is not gone through, and
    /// nothing but a file is removed. A program that holds the file is
    /// not waited for longer than [`PATIENCE_WITH_A_HOLDER`].
    ///
    /// # Errors
    ///
    /// If a file is there and did not go.
    fn remove_file(&self, name: &str) -> io::Result<bool>;
}

/// A file that was made in a held folder and has not got its name
/// yet. Everything that the service does with it, it does through
/// this.
pub trait Made: Send {
    /// Where the content goes.
    fn content(&mut self) -> &mut dyn io::Write;

    /// The content is all there: has it written out, and gives the
    /// file its timestamps. Returns what could not be put back, a
    /// sentence each, of this and of what the file got when it was
    /// made.
    ///
    /// # Errors
    ///
    /// If the content could not be written out in full.
    fn dress(&mut self, info: &EntryInfo) -> io::Result<Vec<String>>;

    /// Gives the file `name`, in the folder that it was made in.
    /// With `replace` it takes the place of a file that has the name;
    /// without, nothing may have it. It never takes the place of
    /// anything but a file. A program that holds either file is not
    /// waited for longer than [`PATIENCE_WITH_A_HOLDER`]. And it
    /// takes the place of no file that a program has open: where the
    /// system refuses that with its word for missing rights, it is
    /// asked who has the file, and whether the caller may remove it.
    /// The answer is [`NotMade::MayNotReplace`] if the caller may
    /// not, [`NotMade::InUse`] if a program has the file open, and
    /// [`NotMade::NotAllowedOrInUse`] if nothing tells the two apart.
    ///
    /// # Errors
    ///
    /// Why it did not get the name. It still has the one that it was
    /// made under.
    fn name(&mut self, name: &str, replace: bool) -> Result<(), NotMade>;

    /// Gives the file what it gets when it has its name, on Windows
    /// the read-only mark and its access rights once more, and has
    /// the system write the file and its name through to the disk.
    /// Returns what could not be put back, a sentence each: what is
    /// said here of the access rights is what the file has.
    ///
    /// # Errors
    ///
    /// If the disk did not take the name. The file is there all the
    /// same; whoever asks decides what follows from that.
    fn seal(&mut self, info: &EntryInfo) -> (Vec<String>, io::Result<()>);

    /// Removes the file again, under whatever name it has by now,
    /// and empties it first: a file that does not go is left without
    /// the content that was written into it. It was made with the
    /// access rights that its folder hands down, which can let more
    /// people read it than the original did.
    ///
    /// # Errors
    ///
    /// If it did not go: in words that say whether it was emptied,
    /// and that go after "a file was left there:".
    fn discard(&mut self) -> io::Result<()>;
}

/// The system that the program runs on, as the service asks it when it
/// puts a file back.
#[must_use]
pub fn returns_of_this_computer() -> Arc<dyn Returns> {
    crate::places::returns()
}

/// Removes the store in `folder` if it holds nothing: no entry, no
/// record, and nothing that was begun. Says whether the folder is gone
/// then; a folder that is not there is gone.
///
/// This is for whoever takes the service off a computer. A store that
/// holds entries stays where it is, whatever else is removed: what is
/// in it are people's files, and nothing but a request to remove an
/// entry removes one.
///
/// # Errors
///
/// If the folder could not be looked at, or what the store itself
/// keeps there could not be removed.
pub fn remove_if_empty(folder: &Path) -> io::Result<bool> {
    const PARTS: [&str; 4] = ["items", "attached", "journal", "tmp"];
    const OWN: [&str; 2] = ["lock", "through-handles"];
    let nothing_in = |part: &Path| -> io::Result<bool> {
        match std::fs::read_dir(part) {
            Ok(mut names) => Ok(names.next().is_none()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error),
        }
    };
    if !folder.try_exists()? {
        return Ok(true);
    }
    for part in PARTS {
        if !nothing_in(&folder.join(part))? {
            return Ok(false);
        }
    }
    // And nothing else: a file that the store does not know is not the
    // store's to remove.
    for name in std::fs::read_dir(folder)? {
        let name = name?.file_name();
        if !PARTS.iter().chain(&OWN).any(|known| name == *known) {
            return Ok(false);
        }
    }
    let gone = |removed: io::Result<()>| match removed {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    };
    for part in PARTS {
        gone(std::fs::remove_dir(folder.join(part)))?;
    }
    for file in OWN {
        gone(std::fs::remove_file(folder.join(file)))?;
    }
    gone(std::fs::remove_dir(folder))?;
    Ok(true)
}

/// How much room a disk has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// How many bytes are free, for a program without special rights.
    pub free: u64,
    /// How many bytes the disk holds in all.
    pub total: u64,
}

/// What says how much room the disk of a folder has.
pub trait Measures: Send + Sync {
    /// The room of the disk that `folder` is on.
    ///
    /// # Errors
    ///
    /// If the system does not say.
    fn room_of(&self, folder: &Path) -> io::Result<Room>;
}

/// The disk itself, asked by the system's own means.
#[derive(Debug, Clone, Copy, Default)]
pub struct OfTheDisk;

impl Measures for OfTheDisk {
    fn room_of(&self, folder: &Path) -> io::Result<Room> {
        crate::places::room_of(folder)
    }
}

/// How much the store may hold. The numbers are a judgment, and that
/// there are some is the point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The store never takes its disk below this many free bytes.
    pub keep_free_bytes: u64,
    /// Nor below this many hundredths of the disk, whichever is more.
    pub keep_free_hundredths: u64,
    /// What users' requests put in is at most this many hundredths of
    /// the disk together.
    pub users_hundredths: u64,
    /// One user has at most this many entries.
    pub entries_of_one_user: usize,
    /// One file is at most this large, in bytes: no scan reads a
    /// larger one.
    pub one_file_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            keep_free_bytes: 2_000_000_000,
            keep_free_hundredths: 5,
            users_hundredths: 10,
            entries_of_one_user: 1000,
            one_file_bytes: 4 * 1024 * 1024 * 1024,
        }
    }
}

/// A request that the store does not take, with the code that the
/// caller is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// What kind of refusal, for a program.
    pub code: ErrorCode,
    /// Why, for a person.
    pub why: String,
}

/// Who asked for an entry, with which rights, and where the file
/// really was: the record that the service keeps with every entry,
/// under the kind [`ASKED`], as JSON.
///
/// The entry's own record says where the file was too, written for a
/// person. This has the place as the system gave it, a volume and
/// names, which is what a way back goes by: a path with a drive letter
/// means what the letter means on the day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asked {
    /// The layout of this record.
    pub layout: u32,
    /// Who asked, in the form the system writes a user in.
    pub user: String,
    /// Whether the caller had an administrator's rights, and had them
    /// switched on.
    pub administrator: bool,
    /// Whether the request was one of somebody who administers the
    /// store: at a service for all users of a computer that is a
    /// caller with an administrator's rights, and at a service in a
    /// terminal it is every caller, who is its owner. Such an entry is
    /// shown to those who administer and to nobody else: also not to
    /// the same user's programs without the rights.
    pub administers: bool,
    /// The path by which the caller named the file.
    pub named: String,
    /// Where the file really was, as the system said of the open
    /// file.
    pub place: Place,
    /// The same, written for a person.
    pub written: String,
    /// How many other names led to the content when it was taken.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub other_names: u64,
    /// What else is to be known, a sentence each: what the file's file
    /// system did not have to keep, for one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

// The signature is serde's: it calls this with a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(count: &u64) -> bool {
    *count == 0
}

/// What the ledger knows of one entry, or of one request that is on
/// its way.
#[derive(Debug, Clone)]
struct Row {
    /// Who asked.
    user: String,
    /// Whether with the rights of somebody who administers the store.
    administers: bool,
    /// The size of the file.
    size: u64,
    /// When it was taken, in milliseconds since the Unix epoch.
    taken_ms: u64,
    /// Whether the entry has a mark: its taking or a putting back of
    /// it was cut off. Marks are made when the store is opened and go
    /// with their entry, so this is what it was then.
    marked: bool,
}

/// Which entries the store has and whose they are, and what the
/// requests that are on their way hold.
#[derive(Debug, Default)]
struct Ledger {
    /// The entries that are whole, by their identifiers.
    rows: BTreeMap<String, Row>,
    /// The entry files that cannot be used, by the identifiers that
    /// their names give them. Nobody's to see as entries, and an
    /// administrator's to remove.
    damaged: BTreeSet<String>,
    /// What each request on its way holds, by its ticket.
    held: BTreeMap<u64, Row>,
    /// The next ticket.
    next: u64,
    /// The entries that a request is putting back or removing at this
    /// moment.
    leaving: BTreeSet<String>,
}

/// Room in the store that a request holds, from before its copy until
/// it has ended. Dropped, it gives the room back, on every way out.
#[derive(Debug)]
pub struct Reserved<'a> {
    store: &'a Store,
    ticket: u64,
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        self.store.ledger().held.remove(&self.ticket);
    }
}

/// Why no entry was found for what a caller named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoEntry {
    /// No entry that is this caller's to know of begins so.
    NotFound,
    /// More than one does: so many.
    Ambiguous(usize),
    /// The entry is there and cannot be read: why.
    Unreadable(String),
    /// Another request is putting the entry back or removing it at
    /// this moment.
    Leaving,
}

/// An entry that a request puts back or removes, from before the
/// request looks at it until it has ended: no second request begins on
/// the same entry meanwhile. Dropped, it lets the entry go, on every
/// way out.
#[derive(Debug)]
pub struct Leaving<'a> {
    store: &'a Store,
    id: String,
    damaged: bool,
}

impl Leaving<'_> {
    /// The entry's identifier, in full.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether it is an entry file that cannot be used: one that can
    /// be removed, and from which nothing can be put back.
    #[must_use]
    pub fn is_damaged(&self) -> bool {
        self.damaged
    }
}

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        self.store.ledger().leaving.remove(&self.id);
    }
}

/// What the store has about an entry that is to leave it.
#[derive(Debug, Clone)]
pub struct About {
    /// The entry's own record.
    pub info: EntryInfo,
    /// The service's record of who asked and where the file really
    /// was, or why there is none that can be read.
    pub asked: Result<Asked, String>,
    /// The number that the record gives for its layout, if it gives
    /// one that this program does not write: a later Warden wrote the
    /// record then, whether the rest of it can be read here or not.
    pub later_layout: Option<u64>,
    /// The mark of a taking that was cut off, if the entry has one.
    pub cut_off: Option<CutOff>,
    /// The mark of a putting back that was cut off, if it has one.
    pub back_cut_off: Option<PutBackCutOff>,
}

/// The quarantine as the service keeps it.
pub struct Store {
    quarantine: Quarantine,
    folder: PathBuf,
    limits: Limits,
    measures: Mutex<Arc<dyn Measures>>,
    ledger: Mutex<Ledger>,
    /// What an administrator is told about the store itself, found
    /// when it was opened: entry files that cannot be read, entries
    /// without the service's record. Each with the identifier of the
    /// entry that it is about, if it is about one: it goes when that
    /// entry does.
    found: Mutex<Vec<(Option<String>, String)>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("folder", &self.folder)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// When `ms` milliseconds after the Unix epoch was, in UTC, as text.
fn at(ms: u64) -> String {
    i128::from(ms)
        .checked_mul(1_000_000)
        .and_then(|nanos| OffsetDateTime::from_unix_timestamp_nanos(nanos).ok())
        .and_then(|when| when.format(&Rfc3339).ok())
        .unwrap_or_else(|| format!("{ms} ms after 1970"))
}

/// The marks that an entry can have: what was cut off, by the end of
/// the service or of the power.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marks {
    /// Its taking, after the copy was safe.
    pub cut_off: bool,
    /// A putting back of it: where the file was going, and the name
    /// that it had there while it was written.
    pub back_cut_off: Option<PutBackCutOff>,
}

/// An entry as a caller is told of it: what its own record says, and
/// what the service's record of who asked says. `administers` is
/// whether the caller is one who is told who asked and where the file
/// really was; nobody else is told either, nor where a file was being
/// put back to.
#[must_use]
pub fn as_told(
    info: EntryInfo,
    asked: Option<&Asked>,
    marks: &Marks,
    administers: bool,
) -> Quarantined {
    let mut notes = asked.map(|asked| asked.notes.clone()).unwrap_or_default();
    let cut_off = marks.cut_off;
    if cut_off {
        notes.push(
            "the taking was cut off after the copy was safe: the file may still be at its \
             place, which the service does not go and look at"
                .to_owned(),
        );
    }
    match &marks.back_cut_off {
        Some(mark) if administers => notes.push(format!(
            "a putting back was cut off: the file may be back at \"{}\", or lie in that \
             folder under the name \"{}\", whole or not; the entry is whole",
            printable(&mark.path, SHOWN_CHARS),
            printable(&mark.moment, SHOWN_CHARS)
        )),
        // Where to is an administrator's word, and can name a folder
        // that is not this caller's to know of.
        Some(_) => notes.push(
            "a putting back by an administrator was cut off: the file may be back where it \
             was put, and the entry is whole"
                .to_owned(),
        ),
        None => {}
    }
    Quarantined {
        entry: info.id,
        path: asked.map_or_else(|| info.original_path.clone(), |asked| asked.named.clone()),
        taken: at(info.quarantined_unix_ms),
        size: info.size,
        sha256: info.sha256,
        note: info.reason.note,
        cut_off,
        back_cut_off: marks.back_cut_off.is_some(),
        other_names: asked.map_or(0, |asked| asked.other_names),
        asked_by: asked.filter(|_| administers).map(|asked| Identity {
            user: asked.user.clone(),
            administrator: asked.administrator,
        }),
        place: administers.then(|| asked.map_or(info.original_path, |asked| asked.written.clone())),
        notes,
    }
}

impl Store {
    /// Opens the store in `folder`, making it if it is not there, and
    /// settles what an earlier run left unfinished, inside the folder
    /// only. Returns the store and what is to be said in the service's
    /// log about what was found, a line each.
    ///
    /// The folder's lock is held for as long as the store lives, and a
    /// folder that another program holds is not waited for.
    ///
    /// # Errors
    ///
    /// Why the store cannot be used, in a sentence.
    pub fn open(
        folder: &Path,
        limits: Limits,
        measures: Arc<dyn Measures>,
    ) -> Result<(Self, Vec<String>), String> {
        let (quarantine, recovered) =
            Quarantine::open_keeping_to_itself(folder).map_err(|error| error.to_string())?;
        let mut said: Vec<String> = recovered
            .iter()
            .map(|settled| match &settled.outcome {
                Outcome::Marked => format!(
                    "{settled}. An administrator can look, and remove the file or the entry"
                ),
                _ => settled.to_string(),
            })
            .collect();
        let listing = quarantine.list().map_err(|error| error.to_string())?;
        let mut ledger = Ledger::default();
        let mut found: Vec<(Option<String>, String)> = Vec::new();
        for damaged in &listing.damaged {
            let name = damaged
                .file
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            // An administrator can remove it, by the identifier that
            // its name gives it.
            let id = damaged
                .file
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .filter(|stem| is_an_identifier(stem) && stem.len() == 16);
            let what = match &id {
                Some(id) => format!(
                    "the entry file {name} cannot be used: {}; it can be removed as entry {id}",
                    damaged.problem
                ),
                None => format!("the entry file {name} cannot be used: {}", damaged.problem),
            };
            found.push((id.clone(), what));
            ledger.damaged.extend(id);
        }
        // The marks of what was cut off: made by the opening above, or
        // by an earlier one.
        let mut marked = BTreeSet::new();
        for kind in [CUT_OFF, PUT_BACK_CUT_OFF] {
            marked.extend(
                quarantine
                    .attached_ids(kind)
                    .map_err(|error| error.to_string())?,
            );
        }
        for entry in &listing.entries {
            let id = &entry.info.id;
            let asked = match quarantine.attached(id, ASKED) {
                Ok(Some(record)) => serde_json::from_slice::<Asked>(&record)
                    .map_err(|error| format!("its record of who asked cannot be read ({error})")),
                Ok(None) => Err("it has no record of who asked".to_owned()),
                Err(error) => Err(format!("its record of who asked cannot be read ({error})")),
            };
            let row = match asked {
                Ok(asked) => Row {
                    user: asked.user,
                    administers: asked.administers,
                    size: entry.info.size,
                    taken_ms: entry.info.quarantined_unix_ms,
                    marked: marked.contains(id),
                },
                // Nobody's, so the administrators': no user is shown
                // an entry that is not known to be that user's.
                Err(why) => {
                    found.push((
                        Some(id.clone()),
                        format!("entry {id}: {why}; it is shown to administrators only"),
                    ));
                    Row {
                        user: String::new(),
                        administers: true,
                        size: entry.info.size,
                        taken_ms: entry.info.quarantined_unix_ms,
                        marked: marked.contains(id),
                    }
                }
            };
            ledger.rows.insert(id.clone(), row);
        }
        said.extend(found.iter().map(|(_, what)| what.clone()));
        if !ledger.rows.is_empty() {
            let entries = ledger.rows.len();
            said.push(format!(
                "the quarantine has {entries} {}",
                if entries == 1 { "entry" } else { "entries" }
            ));
        }
        Ok((
            Self {
                quarantine,
                folder: folder.to_path_buf(),
                limits,
                measures: Mutex::new(measures),
                ledger: Mutex::new(ledger),
                found: Mutex::new(found),
            },
            said,
        ))
    }

    /// Has the store ask `measures` how much room its disk has, from
    /// now on: for a test that has to say what no real disk says on
    /// demand.
    pub fn measure_with(&self, measures: Arc<dyn Measures>) {
        *self.measures.lock().unwrap_or_else(PoisonError::into_inner) = measures;
    }

    /// The limits that the store holds requests to.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.limits
    }

    fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn found(&self) -> MutexGuard<'_, Vec<(Option<String>, String)>> {
        self.found.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many entries the store has, of everybody's.
    #[must_use]
    pub fn entries_in_all(&self) -> usize {
        self.ledger().rows.len()
    }

    /// Holds room for a file of `size` bytes that `who` asks to have
    /// taken, if the limits leave it. `administers` says whether the
    /// request is one of somebody who administers the store: such a
    /// request is held to the room that is kept free and to the
    /// largest file, and to nothing else.
    ///
    /// # Errors
    ///
    /// Which limit the request would go over, or that the disk did not
    /// say how much room it has.
    pub fn reserve(
        &self,
        who: &Identity,
        administers: bool,
        size: u64,
    ) -> Result<Reserved<'_>, Refusal> {
        let limits = self.limits;
        if size > limits.one_file_bytes {
            return Err(Refusal {
                code: ErrorCode::TooLarge,
                why: format!(
                    "it has {size} bytes, and the largest file that is taken has {}: no scan \
                     reads a larger one",
                    limits.one_file_bytes
                ),
            });
        }
        // Asked before the lock on the ledger is taken: a disk can take
        // its time.
        let measures = Arc::clone(&self.measures.lock().unwrap_or_else(PoisonError::into_inner));
        let room = measures.room_of(&self.folder).map_err(|error| Refusal {
            code: ErrorCode::Unavailable,
            why: format!(
                "how much room the disk of the quarantine has could not be told ({error}), so \
                 nothing is taken"
            ),
        })?;
        let keep = limits
            .keep_free_bytes
            .max(room.total / 100 * limits.keep_free_hundredths);
        let needed = size.saturating_add(BESIDE_THE_CONTENT);

        let mut ledger = self.ledger();
        let held_by_all: u64 = ledger
            .held
            .values()
            .map(|held| held.size.saturating_add(BESIDE_THE_CONTENT))
            .fold(0, u64::saturating_add);
        if room.free < keep.saturating_add(held_by_all).saturating_add(needed) {
            return Err(Refusal {
                code: ErrorCode::NoRoom,
                why: format!(
                    "taking it would leave the disk that the quarantine is on with less than \
                     the {keep} bytes that are kept free: {} are free, and the file has {size}",
                    room.free
                ),
            });
        }
        if !administers {
            let of_this_user = |row: &&Row| !row.administers && row.user == who.user;
            let entries = ledger.rows.values().filter(of_this_user).count()
                + ledger.held.values().filter(of_this_user).count();
            if entries >= limits.entries_of_one_user {
                return Err(Refusal {
                    code: ErrorCode::OverALimit,
                    why: format!(
                        "this user has {entries} entries in the quarantine, which is as many \
                         as one user's requests may put in; an administrator can remove \
                         entries",
                    ),
                });
            }
            let of_users: u64 = ledger
                .rows
                .values()
                .chain(ledger.held.values())
                .filter(|row| !row.administers)
                .map(|row| row.size)
                .fold(0, u64::saturating_add);
            let share = room.total / 100 * limits.users_hundredths;
            if of_users.saturating_add(size) > share {
                // How much is in there is the sum of what every user
                // put in, and no user's to be told: the answer says
                // that the share does not have the room, and no number
                // but the file's own.
                return Err(Refusal {
                    code: ErrorCode::OverALimit,
                    why: format!(
                        "the share of the quarantine's disk that users' requests may fill \
                         together does not have the room for this file of {size} bytes; an \
                         administrator can remove entries"
                    ),
                });
            }
        }
        let ticket = ledger.next;
        ledger.next += 1;
        ledger.held.insert(
            ticket,
            Row {
                user: who.user.clone(),
                administers,
                size,
                taken_ms: 0,
                marked: false,
            },
        );
        Ok(Reserved {
            store: self,
            ticket,
        })
    }

    /// Takes the file that is `handed` over into the store, in the
    /// room that `reserved` holds, and has `remove` remove it when the
    /// entry is on the disk: see
    /// [`Quarantine::add_handed`](warden_quarantine::Quarantine::add_handed).
    /// The store is not held closed meanwhile.
    ///
    /// # Errors
    ///
    /// As that function's. Nothing is in the store then, and the room
    /// is given back.
    pub fn take(
        &self,
        reserved: Reserved<'_>,
        handed: Handed<'_>,
        remove: &mut dyn FnMut(&EntryInfo) -> Result<(), String>,
    ) -> Result<Entry, QuarantineError> {
        let entry = self.quarantine.add_handed(handed, remove)?;
        let mut ledger = self.ledger();
        // The room that was held becomes the entry's, in one step: no
        // other request sees the store without either.
        if let Some(mut row) = ledger.held.remove(&reserved.ticket) {
            row.size = entry.info.size;
            row.taken_ms = entry.info.quarantined_unix_ms;
            ledger.rows.insert(entry.info.id.clone(), row);
        }
        Ok(entry)
    }

    /// Whether an entry with this row is `who`'s to know of.
    fn sees(row: &Row, who: &Identity, administers: bool) -> bool {
        administers || (!row.administers && row.user == who.user)
    }

    /// The entry `id` as `who` is told of it. Read from the disk.
    fn shown(&self, id: &str, administers: bool) -> Result<Quarantined, String> {
        let entry = self
            .quarantine
            .entry(id)
            .map_err(|error| error.to_string())?;
        let asked = self
            .quarantine
            .attached(id, ASKED)
            .map_err(|error| error.to_string())?
            .and_then(|record| serde_json::from_slice::<Asked>(&record).ok());
        let marks = self.marks_of(id).map_err(|error| error.to_string())?;
        Ok(as_told(entry.info, asked.as_ref(), &marks, administers))
    }

    /// The mark of a putting back that was cut off, of the entry `id`,
    /// read by itself: for a putting back and for a removal, after
    /// which the mark is gone with the entry. Whatever else of the
    /// entry can or cannot be read, an entry file that cannot be used
    /// among it, this says whether something may lie at a place.
    #[must_use]
    pub fn back_mark(&self, id: &str) -> BackMark {
        match self.quarantine.attached(id, PUT_BACK_CUT_OFF) {
            Ok(None) => BackMark::None,
            Ok(Some(record)) => match serde_json::from_slice(&record) {
                Ok(mark) => BackMark::Says(mark),
                Err(error) => BackMark::Unreadable(error.to_string()),
            },
            Err(error) => BackMark::Unreadable(error.to_string()),
        }
    }

    /// The marks of the entry `id`. A mark of a putting back that
    /// cannot be read is still a mark, of a place that is not known.
    fn marks_of(&self, id: &str) -> Result<Marks, QuarantineError> {
        let cut_off = self.quarantine.attached(id, CUT_OFF)?.is_some();
        let back_cut_off = self
            .quarantine
            .attached(id, PUT_BACK_CUT_OFF)?
            .map(|record| {
                serde_json::from_slice(&record).unwrap_or_else(|_| PutBackCutOff {
                    path: "a place that the mark does not say".to_owned(),
                    moment: "a name that the mark does not say".to_owned(),
                    place: String::new(),
                })
            });
        Ok(Marks {
            cut_off,
            back_cut_off,
        })
    }

    /// The entries that are `who`'s to know of, the oldest first, and
    /// what is to be known about the store, a sentence each, as far as
    /// it is this caller's to know. Nothing of any other entry is in
    /// either, and no count of them.
    #[must_use]
    pub fn entries(&self, who: &Identity, administers: bool) -> (Vec<Quarantined>, Vec<String>) {
        let mut visible: Vec<(u64, String)> = {
            let ledger = self.ledger();
            ledger
                .rows
                .iter()
                .filter(|(_, row)| Self::sees(row, who, administers))
                .map(|(id, row)| (row.taken_ms, id.clone()))
                .collect()
        };
        visible.sort();
        let mut notes = if administers {
            self.found().iter().map(|(_, what)| what.clone()).collect()
        } else {
            Vec::new()
        };
        let mut entries = Vec::with_capacity(visible.len());
        for (_, id) in visible {
            match self.shown(&id, administers) {
                Ok(entry) => entries.push(entry),
                Err(why) => notes.push(format!("entry {id} cannot be shown: {why}")),
            }
        }
        (entries, notes)
    }

    /// The one entry among those that are `who`'s to know of whose
    /// identifier begins with `named`.
    ///
    /// # Errors
    ///
    /// If none does, or more than one. An entry that is somebody
    /// else's is none: the answer is the one for an identifier that no
    /// entry has, and the count is of this caller's entries.
    pub fn entry(
        &self,
        who: &Identity,
        administers: bool,
        named: &str,
    ) -> Result<Quarantined, NoEntry> {
        if !is_an_identifier(named) {
            return Err(NoEntry::NotFound);
        }
        let fitting: Vec<String> = {
            let ledger = self.ledger();
            ledger
                .rows
                .range(named.to_owned()..)
                .take_while(|(id, _)| id.starts_with(named))
                .filter(|(_, row)| Self::sees(row, who, administers))
                .map(|(id, _)| id.clone())
                .collect()
        };
        match fitting.as_slice() {
            [] => Err(NoEntry::NotFound),
            [id] => self.shown(id, administers).map_err(NoEntry::Unreadable),
            several => Err(NoEntry::Ambiguous(several.len())),
        }
    }

    /// How many entries are `who`'s to know of, and how many of them
    /// have a mark: a taking or a putting back of theirs was cut off,
    /// and the file may be where the mark says.
    #[must_use]
    pub fn counts(&self, who: &Identity, administers: bool) -> (u64, u64) {
        let ledger = self.ledger();
        let mut entries = 0;
        let mut marked = 0;
        for row in ledger
            .rows
            .values()
            .filter(|row| Self::sees(row, who, administers))
        {
            entries += 1;
            marked += u64::from(row.marked);
        }
        (entries, marked)
    }

    /// Holds the one entry whose identifier begins with `named` for a
    /// request that puts it back or removes it: a request of somebody
    /// who administers the store, to whom every entry is one to know
    /// of. An entry file that cannot be used is held by its identifier
    /// in full, to be removed.
    ///
    /// # Errors
    ///
    /// If no entry begins so, if more than one does, or if another
    /// request holds the entry.
    pub fn leaving(&self, named: &str) -> Result<Leaving<'_>, NoEntry> {
        if !is_an_identifier(named) {
            return Err(NoEntry::NotFound);
        }
        let mut ledger = self.ledger();
        let fitting: Vec<String> = ledger
            .rows
            .range(named.to_owned()..)
            .take_while(|(id, _)| id.starts_with(named))
            .map(|(id, _)| id.clone())
            .collect();
        let (id, damaged) = match fitting.as_slice() {
            [id] => (id.clone(), false),
            [] if ledger.damaged.contains(named) => (named.to_owned(), true),
            [] => return Err(NoEntry::NotFound),
            several => return Err(NoEntry::Ambiguous(several.len())),
        };
        if !ledger.leaving.insert(id.clone()) {
            return Err(NoEntry::Leaving);
        }
        Ok(Leaving {
            store: self,
            id,
            damaged,
        })
    }

    /// What the store has about the entry `id`, an identifier in
    /// full. Read from the disk.
    ///
    /// # Errors
    ///
    /// If the entry cannot be read: an entry file that cannot be used
    /// says why here.
    pub fn about(&self, id: &str) -> Result<About, String> {
        let entry = self
            .quarantine
            .entry(id)
            .map_err(|error| error.to_string())?;
        let said = |error: QuarantineError| error.to_string();
        let mut later_layout = None;
        let asked = match self.quarantine.attached(id, ASKED) {
            Ok(Some(record)) => {
                // The number of the layout is read by itself: a record
                // of a later layout may not be readable as this one.
                later_layout = serde_json::from_slice::<serde_json::Value>(&record)
                    .ok()
                    .and_then(|record| record.get("layout")?.as_u64())
                    .filter(|layout| *layout != u64::from(ASKED_LAYOUT));
                serde_json::from_slice::<Asked>(&record)
                    .map_err(|error| format!("its record of who asked cannot be read ({error})"))
            }
            Ok(None) => Err("it has no record of who asked".to_owned()),
            Err(error) => Err(format!("its record of who asked cannot be read ({error})")),
        };
        // A mark that cannot be read is no mark: it says where a file
        // may lie, and nothing is done because of it.
        let cut_off = self
            .quarantine
            .attached(id, CUT_OFF)
            .map_err(said)?
            .and_then(|record| serde_json::from_slice(&record).ok());
        let back_cut_off = self
            .quarantine
            .attached(id, PUT_BACK_CUT_OFF)
            .map_err(said)?
            .and_then(|record| serde_json::from_slice(&record).ok());
        Ok(About {
            info: entry.info,
            asked,
            later_layout,
            cut_off,
            back_cut_off,
        })
    }

    /// Has the file of the entry that `leaving` holds put back by the
    /// hand of `put`, and the entry removed: see
    /// [`Quarantine::restore_handed`]. The store is not held closed
    /// meanwhile.
    ///
    /// # Errors
    ///
    /// As that function's. The entry is still in the store then.
    pub fn put_back(
        &self,
        leaving: Leaving<'_>,
        to: &BackTo<'_>,
        put: &mut dyn PutsBack,
    ) -> Result<PutBack, QuarantineError> {
        let back = self.quarantine.restore_handed(leaving.id(), to, put)?;
        // The file is back. The entry is gone too, unless a note says
        // that it could not be removed: asked of the store, and not
        // read out of the words of a note.
        if matches!(
            self.quarantine.entry(leaving.id()),
            Err(QuarantineError::NotFound(_))
        ) {
            self.forget(leaving.id());
        }
        Ok(back)
    }

    /// Removes the entry that `leaving` holds, for good. Returns its
    /// record, if it had one that could be read.
    ///
    /// # Errors
    ///
    /// If the entry file could not be removed.
    pub fn remove(&self, leaving: Leaving<'_>) -> Result<Option<EntryInfo>, QuarantineError> {
        let info = self.quarantine.delete(leaving.id())?;
        self.forget(leaving.id());
        Ok(info)
    }

    /// Takes an entry that is gone from the disk out of what the store
    /// remembers: its row, with the room that it had, and what was
    /// found about it at the opening.
    fn forget(&self, id: &str) {
        {
            let mut ledger = self.ledger();
            ledger.rows.remove(id);
            ledger.damaged.remove(id);
        }
        self.found()
            .retain(|(about, _)| about.as_deref() != Some(id));
    }
}

/// Whether `named` can be an entry's identifier or the beginning of
/// one: up to sixteen hexadecimal digits, in lowercase.
fn is_an_identifier(named: &str) -> bool {
    !named.is_empty()
        && named.len() <= 16
        && named
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A disk with room for anything.
    struct Roomy;

    impl Measures for Roomy {
        fn room_of(&self, _folder: &Path) -> io::Result<Room> {
            Ok(Room {
                free: 1 << 39,
                total: 1 << 40,
            })
        }
    }

    /// A store in `folder`, and the identifier of an entry that
    /// `user` asked for.
    fn store_with_an_entry(folder: &Path, user: &str) -> (Store, String) {
        let (store, _) = Store::open(folder, Limits::default(), Arc::new(Roomy)).unwrap();
        let who = Identity {
            user: user.to_owned(),
            administrator: false,
        };
        let asked = Asked {
            layout: ASKED_LAYOUT,
            user: user.to_owned(),
            administrator: false,
            administers: false,
            named: "/somewhere/x".to_owned(),
            place: Place {
                volume: "a volume".to_owned(),
                names: vec!["somewhere".to_owned(), "x".to_owned()],
            },
            written: "/somewhere/x".to_owned(),
            other_names: 0,
            notes: Vec::new(),
        };
        let mut content: &[u8] = b"the content of a file";
        let reserved = store.reserve(&who, false, 21).unwrap();
        let entry = store
            .take(
                reserved,
                Handed {
                    content: &mut content,
                    path: PathBuf::from("/somewhere/x"),
                    times: warden_quarantine::Times::default(),
                    unix: None,
                    windows: None,
                    reason: warden_quarantine::Reason::default(),
                    looked_at: None,
                    at_most: None,
                    records: vec![(ASKED.to_owned(), serde_json::to_vec(&asked).unwrap())],
                },
                &mut |_| Ok(()),
            )
            .unwrap();
        (store, entry.info.id)
    }

    #[test]
    fn an_entry_that_leaves_is_held_by_one_request_at_a_time() {
        let scratch = tempfile::tempdir().unwrap();
        let (store, id) = store_with_an_entry(scratch.path(), "alice");
        let alice = Identity {
            user: "alice".to_owned(),
            administrator: false,
        };
        assert_eq!(store.counts(&alice, false), (1, 0));

        // By the beginning of its identifier, and held once.
        let held = store.leaving(&id[..5]).unwrap();
        assert_eq!(held.id(), id);
        assert!(!held.is_damaged());
        assert!(matches!(store.leaving(&id), Err(NoEntry::Leaving)));
        assert!(matches!(store.leaving(&id[..5]), Err(NoEntry::Leaving)));
        // It is still an entry to be told of meanwhile.
        assert_eq!(store.entry(&alice, false, &id).unwrap().entry, id);
        // What is no identifier, and one that no entry has.
        for named in ["", "xyz", "0123456789abcdef0", "ABCDEF"] {
            assert!(
                matches!(store.leaving(named), Err(NoEntry::NotFound)),
                "{named}"
            );
        }
        let other = if id.starts_with('0') { "1" } else { "0" };
        assert!(matches!(store.leaving(other), Err(NoEntry::NotFound)));

        // Let go, on any way out, it can be held again.
        drop(held);
        let held = store.leaving(&id).unwrap();
        // What is known of it, read from the disk.
        let about = store.about(held.id()).unwrap();
        assert_eq!(about.info.id, id);
        assert_eq!(about.asked.unwrap().user, "alice");
        assert_eq!(about.later_layout, None);
        assert!(about.cut_off.is_none() && about.back_cut_off.is_none());
        // Removed, it is gone from the disk and from the count, and
        // its room is given back.
        let removed = store.remove(held).unwrap().unwrap();
        assert_eq!(removed.id, id);
        assert_eq!(store.counts(&alice, false), (0, 0));
        assert_eq!(store.entries_in_all(), 0);
        assert!(matches!(store.leaving(&id), Err(NoEntry::NotFound)));
    }

    #[test]
    fn a_time_is_written_in_utc() {
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(1_798_275_600_123), "2026-12-26T09:00:00.123Z");
    }

    #[test]
    fn the_record_of_who_asked_is_read_back_as_it_was_written_and_takes_what_came_later() {
        let asked = Asked {
            layout: ASKED_LAYOUT,
            user: "S-1-5-21-1-2-3-1001".to_owned(),
            administrator: false,
            administers: false,
            named: "C:\\Users\\me\\x.exe".to_owned(),
            place: Place {
                volume: "\\\\?\\Volume{0}".to_owned(),
                names: vec!["Users".to_owned(), "me".to_owned(), "x.exe".to_owned()],
            },
            written: "C:\\Users\\me\\x.exe".to_owned(),
            other_names: 0,
            notes: Vec::new(),
        };
        let written = serde_json::to_string(&asked).unwrap();
        assert!(!written.contains("other_names"), "{written}");
        assert_eq!(serde_json::from_str::<Asked>(&written).unwrap(), asked);
        // A record of a later layout, with a field that this program
        // does not know, is still read: who asked is what counts.
        let later = written.replacen('{', "{\"what_started_it\":[],", 1);
        assert_eq!(serde_json::from_str::<Asked>(&later).unwrap(), asked);
    }
}
