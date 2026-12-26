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
//! A file leaves its place with the rights of whoever asked, through
//! something that is opened once. And the service's own rights change
//! nothing outside the service's own folder, and open no file there.
//!
//! - The file is opened *as the caller*, for reading and for deleting
//!   in the same opening. Whether a caller "could delete" a file is
//!   then the system's answer to the caller, and nothing that the
//!   service works out from an access list.
//! - Everything after that is asked of what is open: where the file
//!   really is, who signed it, its content and what is kept with it,
//!   its removal. No path is read a second time.
//! - That holds for an administrator too. The service's own rights
//!   open no file for the quarantine.
//!
//! # What is here
//!
//! - [`Takes`] and [`Held`] are what the service asks of the system
//!   for that: the opening, and the file that is held. The system's
//!   side takes the caller's rights on for every opening that it
//!   makes, and for nothing else.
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
//! # Who sees what
//!
//! A caller is told of the entries that it asked for itself, without
//! an administrator's rights. A caller with them is told of every
//! entry. Asked about an entry by its identifier, the service answers
//! a caller who may not know of it as it answers for an identifier
//! that no entry has: in the code, the words and the counts.
//!
//! # How much it may hold
//!
//! What a user puts in, the user cannot take out, so without limits
//! one user could fill the store for good: see [`Limits`]. A request
//! holds its room from before the copy until it has ended, so the
//! limits hold when two requests come at once, and the store is not
//! held closed while one of them copies.

pub mod guards;
pub mod removal;

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use warden_engine::Rights;
use warden_engine::places::Place;
use warden_ipc::{ErrorCode, Identity, Quarantined};
use warden_quarantine::{
    CUT_OFF, Entry, EntryInfo, Handed, KeptWith, Outcome, Quarantine, QuarantineError,
};

pub use removal::Removed;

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
}

/// Which entries the store has and whose they are, and what the
/// requests that are on their way hold.
#[derive(Debug, Default)]
struct Ledger {
    /// The entries that are whole, by their identifiers.
    rows: BTreeMap<String, Row>,
    /// What each request on its way holds, by its ticket.
    held: BTreeMap<u64, Row>,
    /// The next ticket.
    next: u64,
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
    /// without the service's record.
    found: Vec<String>,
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

/// An entry as a caller is told of it: what its own record says, and
/// what the service's record of who asked says. `administers` is
/// whether the caller is one who is told who asked and where the file
/// really was; nobody else is told either.
#[must_use]
pub fn as_told(
    info: EntryInfo,
    asked: Option<&Asked>,
    cut_off: bool,
    administers: bool,
) -> Quarantined {
    let mut notes = asked.map(|asked| asked.notes.clone()).unwrap_or_default();
    if cut_off {
        notes.push(
            "the taking was cut off after the copy was safe: the file may still be at its \
             place, which the service does not go and look at"
                .to_owned(),
        );
    }
    Quarantined {
        entry: info.id,
        path: asked.map_or_else(|| info.original_path.clone(), |asked| asked.named.clone()),
        taken: at(info.quarantined_unix_ms),
        size: info.size,
        sha256: info.sha256,
        note: info.reason.note,
        cut_off,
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
        let mut found = Vec::new();
        for damaged in &listing.damaged {
            found.push(format!(
                "the entry file {} cannot be used: {}",
                damaged
                    .file
                    .file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
                damaged.problem
            ));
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
                },
                // Nobody's, so the administrators': no user is shown
                // an entry that is not known to be that user's.
                Err(why) => {
                    found.push(format!(
                        "entry {id}: {why}; it is shown to administrators only"
                    ));
                    Row {
                        user: String::new(),
                        administers: true,
                        size: entry.info.size,
                        taken_ms: entry.info.quarantined_unix_ms,
                    }
                }
            };
            ledger.rows.insert(id.clone(), row);
        }
        said.extend(found.iter().cloned());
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
                found,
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
        let cut_off = self
            .quarantine
            .attached(id, CUT_OFF)
            .map_err(|error| error.to_string())?
            .is_some();
        Ok(as_told(entry.info, asked.as_ref(), cut_off, administers))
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
            self.found.clone()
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
        let an_identifier = !named.is_empty()
            && named.len() <= 16
            && named
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !an_identifier {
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
