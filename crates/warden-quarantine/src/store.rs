//! The quarantine: a folder of entries, and what can be done with them.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::format::{self, EXTENSION, Problem};
use crate::guard::{AddOptions, Guard, Verdict};
use crate::info::{CIPHER, Cipher, EntryInfo, ExactPath, Reason, Times, UnixMeta, WindowsMeta};
use crate::journal::{self, Note, NotedPath, create_new_private, sync_dir};
use crate::{hex, meta};

/// Why something could not be done with the quarantine.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QuarantineError {
    /// The file system said no.
    #[error("{context}: {source}")]
    Io {
        /// What was being done.
        context: String,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// Only regular files can be quarantined.
    #[error("{path} is {what}, and only a regular file can be quarantined")]
    NotAFile {
        /// What was to be quarantined.
        path: String,
        /// What it is instead.
        what: &'static str,
    },
    /// The file was replaced or written to while it was being quarantined.
    #[error("{path} changed while it was being quarantined, so it was left where it is")]
    Changed {
        /// The file.
        path: String,
    },
    /// The quarantine's guard said that the file should stay, see
    /// [`Guard`].
    #[error("{path} was left where it is: {why}")]
    Guarded {
        /// The file.
        path: String,
        /// What the guard said.
        why: String,
    },
    /// No entry has this identifier.
    #[error("there is no quarantine entry {0}")]
    NotFound(String),
    /// More than one entry starts with these characters.
    #[error("{count} quarantine entries start with {prefix}; give more of the identifier")]
    Ambiguous {
        /// What was given.
        prefix: String,
        /// How many entries it fits.
        count: usize,
    },
    /// The entry file cannot be used.
    #[error("the quarantine entry {file} cannot be used: {problem}")]
    Damaged {
        /// The entry file.
        file: String,
        /// What is wrong with it.
        #[source]
        problem: Problem,
    },
    /// Something is already where the file would be restored to.
    #[error("{path} exists already; restore to another place, or ask to overwrite it")]
    TargetExists {
        /// Where the file would go.
        path: String,
    },
    /// The folder the file would be restored into is not there.
    #[error("the folder {path} does not exist; make it, or restore to another place")]
    NoTargetFolder {
        /// The folder.
        path: String,
    },
    /// The entry's record does not say where the file was in a way this
    /// system understands.
    #[error(
        "entry {0} does not say where the file was in a form this system can use; say where to put it"
    )]
    NoTarget(String),
    /// A record cannot be kept under this name, see
    /// [`Quarantine::attach`].
    #[error("{0} cannot name a record in the quarantine")]
    BadRecordName(String),
    /// A record is larger than the quarantine keeps, see
    /// [`Quarantine::attach`].
    #[error(
        "a record of {bytes} bytes is more than the {limit} bytes the quarantine keeps with an entry"
    )]
    RecordTooLarge {
        /// Size of the record.
        bytes: u64,
        /// The most that is kept.
        limit: u64,
    },
    /// The folder is a quarantine that takes and returns files through
    /// handles, see [`Quarantine::open_keeping_to_itself`]. It is not
    /// opened by a program that works by paths.
    #[error(
        "the quarantine in {dir} is kept by a program that takes and returns files through handles, and is not used by a path"
    )]
    KeptThroughHandles {
        /// The folder.
        dir: String,
    },
    /// Another program has the folder open as its quarantine: said by
    /// [`Quarantine::open_keeping_to_itself`], which does not wait.
    #[error("the quarantine in {dir} is held by another program at this moment")]
    HeldByAnother {
        /// The folder.
        dir: String,
    },
    /// Whoever was to put a file back for the quarantine said no, see
    /// [`Quarantine::restore_handed`]. The entry is still there.
    #[error("{path} was not put back: {why}")]
    NotPutBack {
        /// Where the file was to go.
        path: String,
        /// Why not, as whoever was to put it back said it.
        why: String,
    },
    /// A file was put back by [`Quarantine::restore_handed`], and its
    /// disk did not take its name for good. The file is there, and the
    /// entry is too.
    #[error(
        "{path} is back, but that could not be written through to its disk ({why}), so its \
         quarantine entry was kept"
    )]
    BackAndKept {
        /// Where the file is.
        path: String,
        /// Why its name may not last, as whoever put it back said it.
        why: String,
    },
    /// The file that was handed over open could not be removed, so it was
    /// not quarantined, see [`Quarantine::add_handed`].
    #[error("{path} could not be removed, so it was not quarantined: {why}")]
    NotRemoved {
        /// The file.
        path: String,
        /// What whoever was to remove it said.
        why: String,
    },
    /// The file that was handed over open has more content than was to be
    /// taken, see [`Handed::at_most`].
    #[error("{path} has more than the {limit} bytes that are taken of one file")]
    TooLarge {
        /// The file.
        path: String,
        /// The most that is taken.
        limit: u64,
    },
    /// The operation was stopped on purpose, see
    /// [`Quarantine::interrupt_after`].
    #[error("stopped after the step {0:?}, as a test asked for")]
    Interrupted(Step),
}

fn failed(context: impl Into<String>) -> impl FnOnce(io::Error) -> QuarantineError {
    let context = context.into();
    move |source| QuarantineError::Io { context, source }
}

/// The points at which an operation can be cut off, in the order they are
/// reached. See [`Quarantine::interrupt_after`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// The note of what is about to be done is on disk.
    Noted,
    /// Quarantining: the copy is written, under a temporary name.
    EntryWritten,
    /// Quarantining: the copy has its final name. From here on the file is
    /// safe in the quarantine, and the original is still at its place.
    EntryCommitted,
    /// Quarantining: the original is gone. Only the note is left to remove.
    OriginalRemoved,
    /// Restoring: the file is written, under a temporary name.
    RestoreWritten,
    /// Restoring: the file has its name back. The entry is still there,
    /// and on Windows the file does not have its read-only bit and its
    /// access rights yet.
    RestoreCommitted,
    /// Restoring: the entry is gone. Only the note is left to remove.
    EntryRemoved,
}

/// One quarantined file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The record of the file.
    pub info: EntryInfo,
    /// The entry file that holds it.
    pub file: PathBuf,
}

/// An entry file that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Damaged {
    /// The entry file.
    pub file: PathBuf,
    /// What is wrong with it.
    pub problem: String,
}

/// Everything in the quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// The entries, oldest first.
    pub entries: Vec<Entry>,
    /// Entry files that cannot be read, by name.
    pub damaged: Vec<Damaged>,
}

/// How to restore.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreOptions {
    /// Where to put the file. Its original place if not given.
    pub to: Option<PathBuf>,
    /// Replace a file that is already there.
    pub overwrite: bool,
}

/// A file that was put back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// The record of the file. Its entry is gone.
    pub info: EntryInfo,
    /// Where the file is now.
    pub path: PathBuf,
    /// What could not be put back the way it was, one sentence each. The
    /// content is never among it: a file whose content cannot be verified
    /// is not restored at all.
    pub notes: Vec<String>,
}

/// Which operation was cut off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// A file was being moved into the quarantine.
    Quarantine,
    /// An entry was being put back.
    Restore,
}

/// What became of an operation that was cut off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The file was already safe at its destination, so the rest was done.
    Finished,
    /// The file was not yet at its destination, so it stays where it came
    /// from and what had been started was cleared away.
    Undone,
    /// It could neither be finished nor undone without a risk to a file.
    /// Nothing was removed.
    LeftAlone(String),
    /// The copy was safe in the quarantine, and whether the file is still
    /// at its place was not looked at: the quarantine keeps to its own
    /// folder. The entry is kept, with a record of the kind [`CUT_OFF`]
    /// that says so and names the place.
    Marked,
}

/// The kind of record that a quarantine attaches to an entry itself, when
/// it settles an operation that was cut off without looking outside its
/// own folder. The record is a [`CutOff`], as JSON.
pub const CUT_OFF: &str = "cut-off";

/// What is known of an entry whose taking was cut off after the copy was
/// safe: the file may still be at its place, or may be gone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CutOff {
    /// Where the file was, as the note of the operation had it.
    pub path: String,
}

/// The kind of record that a quarantine attaches to an entry whose
/// putting back by [`Quarantine::restore_handed`] was cut off. The
/// record is a [`PutBackCutOff`], as JSON.
pub const PUT_BACK_CUT_OFF: &str = "put-back-cut-off";

/// What is known of an entry whose putting back was cut off: a file may
/// lie at the place under its name, whole, or in the folder of the
/// place under the name that it was written under, whole or not. The
/// entry is still there either way.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PutBackCutOff {
    /// Where the file was being put, as whoever put it back said it.
    pub path: String,
    /// The name that the file had in the folder of that place while it
    /// was written.
    pub moment: String,
    /// What whoever put it back kept about the place in a form of its
    /// own: see [`BackTo::place`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub place: String,
}

/// Where a file is put back to by [`Quarantine::restore_handed`], as
/// whoever puts it back says it. The quarantine goes to no place: it
/// keeps these words, in its note of the operation and in the record
/// of one that was cut off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackTo<'a> {
    /// The path of the file, for what is said and kept.
    pub path: &'a str,
    /// The name that the file has in the folder of that place until
    /// it is complete: one that nobody could know beforehand, see
    /// [`name_of_the_moment`].
    pub moment: &'a str,
    /// What whoever puts the file back keeps about the place in a
    /// form of its own, to find it again without the path: a path
    /// means what its names mean on the day. The quarantine does not
    /// read it. Empty if there is nothing of the kind.
    pub place: &'a str,
}

/// A name for a file while it is written into a folder, before it has
/// its own: one that nobody can know beforehand, so that nothing can
/// be put under it to wait for the file.
///
/// # Errors
///
/// If the system gives no random bytes.
pub fn name_of_the_moment() -> io::Result<String> {
    Ok(format!("{OF_THE_MOMENT}{}", hex::encode(&random::<16>()?)))
}

/// What every [`name_of_the_moment`] begins with.
const OF_THE_MOMENT: &str = ".warden-restore-";

/// Whether `name` is one that [`name_of_the_moment`] makes. Whoever
/// removes what a putting back left behind goes by a name that has
/// lain in a file since, and removes nothing that has another kind of
/// name.
#[must_use]
pub fn is_a_name_of_the_moment(name: &str) -> bool {
    name.strip_prefix(OF_THE_MOMENT).is_some_and(|random| {
        random.len() == 32
            && random
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// Why a file that was written is not back as [`PutsBack::finish`] was
/// to leave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotFinished {
    /// The file is not back, and nothing is left of it: why.
    NotBack(String),
    /// The file is back under its name, and its disk did not take the
    /// name for good: why. The entry is to stay, since the entry goes
    /// from another disk, and two disks keep no order between them.
    NotThrough(String),
}

/// What puts a file back for the quarantine: somebody who holds the
/// folder that the file goes into, open, and makes the file by what
/// they hold. The quarantine asks nothing by a name, and goes to no
/// place outside its own folder.
///
/// The calls come in this order, each at most once: `make`, then
/// `content` for as long as there is content, then `finish` if all of
/// it was written and is what the entry's record says, or `give_up` if
/// not.
pub trait PutsBack {
    /// Makes the file, empty, under the name of the moment that the
    /// quarantine has noted. Nothing may have that name.
    ///
    /// # Errors
    ///
    /// Why it was not made. Nothing is left of it then.
    fn make(&mut self, info: &EntryInfo) -> Result<(), String>;

    /// Where the content goes: the file that was made.
    fn content(&mut self) -> &mut dyn Write;

    /// The content is written. Gives the file what was kept with it
    /// and its name, and has the name written through to the file's
    /// disk: the entry goes from the quarantine's disk after this, and
    /// two disks keep no order between them.
    ///
    /// Returns what could not be put back, a sentence each.
    ///
    /// # Errors
    ///
    /// Why the file is not back as it was to be: see [`NotFinished`].
    /// The entry stays in each case.
    fn finish(&mut self, info: &EntryInfo) -> Result<Vec<String>, NotFinished>;

    /// The content could not be written, or is not what the record
    /// says: nothing of the file is to be left.
    fn give_up(&mut self);
}

/// A file that was put back by [`Quarantine::restore_handed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutBack {
    /// The record of the file.
    pub info: EntryInfo,
    /// What could not be put back, a sentence each.
    pub notes: Vec<String>,
}

/// A file that is handed to the quarantine open, with what an entry
/// keeps about a file. Whoever hands it over has asked the open file
/// for all of it, and the quarantine asks nothing by a name.
pub struct Handed<'a> {
    /// The content, from its first byte.
    pub content: &'a mut dyn Read,
    /// Where the file lay, as it is to be said and kept.
    pub path: PathBuf,
    /// The file's timestamps.
    pub times: Times,
    /// Owner and permission bits, for a file from a Unix system.
    pub unix: Option<UnixMeta>,
    /// Attributes, access rights and origin mark, for a file from
    /// Windows.
    pub windows: Option<WindowsMeta>,
    /// Why the file is quarantined.
    pub reason: Reason,
    /// SHA-256 of the content that a guard looked at, if one read the
    /// file. The file is then taken only if this is what gets copied.
    pub looked_at: Option<[u8; 32]>,
    /// The most bytes that are taken of one file. A content that goes on
    /// after them is refused, and nothing is left of the copy.
    pub at_most: Option<u64>,
    /// Records to keep with the entry, each under its kind as
    /// [`Quarantine::attach`] would. They are on the disk before the
    /// entry has its name, so that an entry is never there without
    /// them.
    pub records: Vec<(String, Vec<u8>)>,
}

impl fmt::Debug for Handed<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Handed")
            .field("path", &self.path)
            .field("at_most", &self.at_most)
            .finish_non_exhaustive()
    }
}

/// An operation that an earlier run did not finish, and what was done
/// about it when the quarantine was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    /// What was going on.
    pub operation: Operation,
    /// The entry it was about.
    pub id: String,
    /// The file it was about.
    pub path: String,
    /// What was done about it.
    pub outcome: Outcome,
}

impl fmt::Display for Recovered {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { id, path, .. } = self;
        match (self.operation, &self.outcome) {
            (Operation::Quarantine, Outcome::Finished) => write!(
                formatter,
                "Quarantining {path} had been cut off after the copy was safe. It was finished: the file is in quarantine as {id}"
            ),
            (Operation::Quarantine, Outcome::Undone) => write!(
                formatter,
                "Quarantining {path} had been cut off before the copy was complete. It was undone: the file is where it was"
            ),
            (Operation::Quarantine, Outcome::LeftAlone(why)) => write!(
                formatter,
                "Quarantining {path} had been cut off, and nothing more was done: {why}"
            ),
            (Operation::Restore, Outcome::Finished) => write!(
                formatter,
                "Restoring {path} had been cut off after the file was back. It was finished: entry {id} is gone from the quarantine"
            ),
            (Operation::Restore, Outcome::Undone) => write!(
                formatter,
                "Restoring {path} had been cut off before the file was back. It was undone: entry {id} is still in quarantine"
            ),
            (Operation::Restore, Outcome::LeftAlone(why)) => write!(
                formatter,
                "Restoring {path} had been cut off, and nothing more was done: {why}"
            ),
            (Operation::Quarantine, Outcome::Marked) => write!(
                formatter,
                "Quarantining {path} had been cut off after the copy was safe. The file is in quarantine as {id}, and it may also still be at its place: that was not looked at"
            ),
            (Operation::Restore, Outcome::Marked) => write!(
                formatter,
                "Restoring {path} had been cut off. Entry {id} is still in quarantine, and what may lie at the place was not looked at"
            ),
        }
    }
}

/// How a file on disk compares with what an entry holds.
enum Compared {
    Absent,
    Same,
    Different,
    Unreadable(io::Error),
}

/// A quarantine folder, open and locked.
///
/// Only one program has a quarantine open at a time: opening waits until
/// the others are done. That is what lets [`Quarantine::open`] treat every
/// note in the journal as left behind by a run that died, and never as the
/// work of one that is still going.
#[derive(Debug)]
pub struct Quarantine {
    dir: PathBuf,
    items: PathBuf,
    journal: PathBuf,
    tmp: PathBuf,
    /// Records that belong to entries, see [`Quarantine::attach`].
    attached: PathBuf,
    /// Held for as long as this value lives.
    _lock: File,
    interrupt_after: Option<Step>,
    /// Whether writing a name through to the disk fails, as a disk can
    /// have it fail: see [`Quarantine::fail_to_write_names_through`].
    names_are_not_written_through: bool,
    /// Asked about every file before it is taken, if there is one.
    guard: Option<Box<dyn Guard>>,
    /// Whether what was cut off is settled inside this folder only, see
    /// [`Quarantine::open_keeping_to_itself`].
    keeps_to_itself: bool,
}

/// The file whose presence says that a quarantine keeps to itself.
const KEEPS_TO_ITSELF: &str = "through-handles";

impl Quarantine {
    /// Opens the quarantine in `dir`, making the folder if it is not there,
    /// and deals with whatever an earlier run left unfinished.
    ///
    /// # Errors
    ///
    /// Fails if the folder cannot be made, locked or read.
    pub fn open(dir: impl Into<PathBuf>) -> Result<(Self, Vec<Recovered>), QuarantineError> {
        Self::open_as(dir.into(), false)
    }

    /// Opens a quarantine that keeps to its own folder: what an earlier
    /// run left unfinished is settled inside the folder, and nothing
    /// outside of it is looked at, written or removed.
    ///
    /// That is the quarantine of a program which takes files through
    /// [`add_handed`](Self::add_handed), with rights that are not the
    /// ones it opens its folder with. Going to where a file was and
    /// finishing there what was cut off would be done with the wrong
    /// rights, by a name that may mean something else by now. So a
    /// copy that had not got its name is removed, and an entry whose
    /// file may or may not be gone from its place is kept and marked:
    /// [`Outcome::Marked`].
    ///
    /// The folder is marked as such a quarantine, and [`open`](Self::open)
    /// refuses it from then on, before it waits for the lock: a program
    /// that works by paths does not settle anything in here.
    ///
    /// # Errors
    ///
    /// Fails if the folder cannot be made, marked, locked or read.
    pub fn open_keeping_to_itself(
        dir: impl Into<PathBuf>,
    ) -> Result<(Self, Vec<Recovered>), QuarantineError> {
        Self::open_as(dir.into(), true)
    }

    fn open_as(
        dir: PathBuf,
        keeps_to_itself: bool,
    ) -> Result<(Self, Vec<Recovered>), QuarantineError> {
        // In full, so that what is printed later says where things are
        // whatever folder the program was started in.
        let dir = std::path::absolute(&dir)
            .map_err(failed(format!("cannot tell where {} is", dir.display())))?;
        let mark = dir.join(KEEPS_TO_ITSELF);
        if !keeps_to_itself && mark.exists() {
            return Err(QuarantineError::KeptThroughHandles {
                dir: dir.display().to_string(),
            });
        }
        let items = dir.join("items");
        let journal = dir.join("journal");
        let tmp = dir.join("tmp");
        let attached = dir.join("attached");
        for folder in [&dir, &items, &journal, &tmp, &attached] {
            make_private_dir(folder).map_err(failed(format!(
                "cannot make the folder {}",
                folder.display()
            )))?;
        }
        let mut lock = File::options();
        lock.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            lock.mode(0o600);
        }
        let cannot_lock = || format!("cannot lock the quarantine in {}", dir.display());
        let lock = lock.open(dir.join("lock")).map_err(failed(cannot_lock()))?;
        if keeps_to_itself {
            // A program that keeps a quarantine for others is the only
            // one that opens its folder, and holds it for as long as it
            // runs. If another has it, waiting would be waiting for
            // that program's end.
            match lock.try_lock() {
                Ok(()) => {}
                Err(fs::TryLockError::WouldBlock) => {
                    return Err(QuarantineError::HeldByAnother {
                        dir: dir.display().to_string(),
                    });
                }
                Err(fs::TryLockError::Error(error)) => {
                    return Err(failed(cannot_lock())(error));
                }
            }
        } else {
            lock.lock().map_err(failed(cannot_lock()))?;
        }
        // Once more with the lock held: whoever keeps the folder through
        // handles may have marked it while this program waited.
        if !keeps_to_itself && mark.exists() {
            return Err(QuarantineError::KeptThroughHandles {
                dir: dir.display().to_string(),
            });
        }
        if keeps_to_itself && !mark.exists() {
            // With the lock held, and before anything is settled: from
            // here on no program that works by paths opens this folder.
            create_new_private(&mark)
                .and_then(|mut file| {
                    file.write_all(
                        b"This quarantine takes and returns files through handles.\n\
                          It is not to be opened by a program that works by paths.\n",
                    )?;
                    file.sync_all()
                })
                .map_err(failed(format!(
                    "cannot mark the quarantine in {}",
                    dir.display()
                )))?;
            sync_dir(&dir);
        }

        let quarantine = Self {
            dir,
            items,
            journal,
            tmp,
            attached,
            _lock: lock,
            interrupt_after: None,
            names_are_not_written_through: false,
            guard: None,
            keeps_to_itself,
        };
        let recovered = quarantine.recover().map_err(failed(format!(
            "cannot read the journal of the quarantine in {}",
            quarantine.dir.display()
        )))?;
        Ok((quarantine, recovered))
    }

    /// The folder this quarantine lives in.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Gives the quarantine a guard. From here on [`add`](Self::add) asks
    /// it about every file and leaves the file where it is if the guard
    /// says so.
    pub fn set_guard(&mut self, guard: Box<dyn Guard>) {
        self.guard = Some(guard);
    }

    /// Makes the next operation stop right after `step`, and leave
    /// everything the way a program that died at that point would: nothing
    /// is cleaned up, and the note stays in the journal.
    ///
    /// This exists for tests. It is how "the machine went down in the
    /// middle" is tried without taking a machine down: stop here, drop the
    /// quarantine, open it again, and look at what recovery made of it.
    #[doc(hidden)]
    pub fn interrupt_after(&mut self, step: Step) {
        self.interrupt_after = Some(step);
    }

    fn reached(&self, step: Step) -> Result<(), QuarantineError> {
        if self.interrupt_after == Some(step) {
            Err(QuarantineError::Interrupted(step))
        } else {
            Ok(())
        }
    }

    /// Makes every attempt to write a file's new name through to its
    /// disk fail from now on, as it fails when a disk does.
    ///
    /// This exists for tests: what depends on a name being on the disk
    /// must not happen when the disk did not take it, and no test can
    /// have a real disk refuse.
    #[doc(hidden)]
    pub fn fail_to_write_names_through(&mut self) {
        self.names_are_not_written_through = true;
    }

    /// [`journal::name_written_through`], or the failure that a test
    /// asked for.
    fn written_through(&self, named: &Path, open: Option<&File>) -> io::Result<()> {
        if self.names_are_not_written_through {
            return Err(io::Error::other(
                "the disk did not take it (a test has it refuse)",
            ));
        }
        journal::name_written_through(named, open)
    }

    fn entry_path(&self, id: &str) -> PathBuf {
        self.items.join(format!("{id}.{EXTENSION}"))
    }

    fn partial_path(&self, id: &str) -> PathBuf {
        self.tmp.join(format!("{id}.partial"))
    }

    /// An identifier that no entry has yet: sixteen random hexadecimal
    /// digits.
    fn new_id(&self) -> io::Result<String> {
        loop {
            let id = hex::encode(&random::<8>()?);
            if !self.entry_path(&id).exists() && !journal::path_for(&self.journal, &id).exists() {
                return Ok(id);
            }
        }
    }

    /// Moves a file into the quarantine.
    ///
    /// When this returns, the file is no longer at its place, and its
    /// content, timestamps and permissions are in an entry. If it fails,
    /// the file is where it was and nothing is left in the quarantine.
    ///
    /// # Errors
    ///
    /// Fails if `path` is not a regular file, cannot be read or cannot be
    /// removed, if it changes while it is being read, if the quarantine's
    /// guard says the file should stay, or if the quarantine cannot be
    /// written to.
    pub fn add(&self, path: &Path, reason: Reason) -> Result<Entry, QuarantineError> {
        self.add_with(path, reason, &AddOptions::default())
    }

    /// Moves a file into the quarantine, as [`add`](Self::add) does, with
    /// a say in how. This is the way past a [`Guard`]:
    /// [`AddOptions::overrule_guard`] takes a file that the guard would
    /// leave.
    ///
    /// # Errors
    ///
    /// The same as [`add`](Self::add).
    pub fn add_with(
        &self,
        path: &Path,
        reason: Reason,
        options: &AddOptions,
    ) -> Result<Entry, QuarantineError> {
        self.by_paths()?;
        // The file that has exactly this name. On Windows that takes the
        // form of a path in which a name is not read as something else: a
        // file is not taken in place of another because the two are named
        // alike.
        let path = warden_path::exact(path)
            .map_err(failed(format!("cannot tell where {} is", path.display())))?;
        // What is said and kept about where the file was: the ordinary way
        // of writing its path, wherever that names the same file.
        let named = warden_path::shown(&path).into_owned();
        let shown = named.display().to_string();

        // Without following a link: what gets quarantined is what has this
        // name, not what it points to.
        let listed =
            fs::symlink_metadata(&path).map_err(failed(format!("cannot look at {shown}")))?;
        if !listed.file_type().is_file() {
            return Err(QuarantineError::NotAFile {
                path: shown,
                what: kind_of(&listed),
            });
        }
        let mut source = File::open(&path).map_err(failed(format!("cannot open {shown}")))?;
        let opened = source
            .metadata()
            .map_err(failed(format!("cannot look at {shown}")))?;
        if !opened.is_file() || !same_file(&listed, &opened) {
            return Err(QuarantineError::Changed { path: shown });
        }
        let captured = meta::capture(&source, &opened, &path);

        // The guard looks before anything is written, so that a file that
        // stays leaves no trace in the quarantine.
        let looked_at = match &self.guard {
            Some(guard) if !options.overrule_guard => match guard.look_at(&named) {
                Verdict::Take { sha256 } => sha256,
                Verdict::Leave { why } => {
                    return Err(QuarantineError::Guarded { path: shown, why });
                }
            },
            _ => None,
        };

        let id = self
            .new_id()
            .map_err(failed("cannot get random bytes from the system"))?;
        let (key, nonce) = random::<32>()
            .and_then(|key| Ok((key, random::<12>()?)))
            .map_err(failed("cannot get random bytes from the system"))?;
        journal::write(
            &self.journal,
            &Note::Add {
                id: id.clone(),
                original: NotedPath::of(&named),
            },
        )
        .map_err(failed("cannot write to the quarantine's journal"))?;
        self.reached(Step::Noted)?;

        let partial = self.partial_path(&id);
        let written = (|| -> io::Result<(EntryInfo, File)> {
            let mut out = BufWriter::new(create_new_private(&partial)?);
            let info = format::write_entry(&mut source, &mut out, &key, &nonce, |size, sha256| {
                EntryInfo {
                    id: id.clone(),
                    quarantined_unix_ms: now_unix_ms(),
                    original_path: named.to_string_lossy().into_owned(),
                    original_exact: ExactPath::needed_for(&named),
                    size,
                    sha256: hex::encode(&sha256),
                    cipher: Cipher {
                        algorithm: CIPHER.to_owned(),
                        key: hex::encode(&key),
                        nonce: hex::encode(&nonce),
                    },
                    times: captured.times,
                    unix: captured.unix,
                    windows: captured.windows.clone(),
                    reason,
                    warden_version: env!("CARGO_PKG_VERSION").to_owned(),
                }
            })?;
            let file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
            file.sync_all()?;
            Ok((info, file))
        })();
        drop(source);
        // The copy stays open until its name is on the disk: the name
        // is written through by a flush of this handle.
        let (info, copy) = match written {
            Ok(written) => written,
            Err(source) => {
                let _ = fs::remove_file(&partial);
                let _ = journal::remove(&self.journal, &id);
                return Err(QuarantineError::Io {
                    context: format!("cannot copy {shown} into the quarantine"),
                    source,
                });
            }
        };
        // What the guard let through is a content. If what was copied is
        // another, the guard was not asked about it.
        if looked_at.is_some_and(|sha256| hex::encode(&sha256) != info.sha256) {
            let _ = fs::remove_file(&partial);
            let _ = journal::remove(&self.journal, &id);
            return Err(QuarantineError::Changed { path: shown });
        }
        self.reached(Step::EntryWritten)?;

        let entry_file = self.entry_path(&id);
        if let Err(source) = fs::rename(&partial, &entry_file) {
            let _ = fs::remove_file(&partial);
            let _ = journal::remove(&self.journal, &id);
            return Err(QuarantineError::Io {
                context: "cannot give the quarantine entry its name".to_owned(),
                source,
            });
        }
        let undo = |error: QuarantineError| {
            let _ = fs::remove_file(&entry_file);
            sync_dir(&self.items);
            let _ = journal::remove(&self.journal, &id);
            error
        };
        // The copy's name has to be on its disk before the original
        // goes from its own, which can be another: two disks keep no
        // order between them. If the disk does not take it, the
        // original is not touched.
        let through = self.written_through(&entry_file, Some(&copy));
        drop(copy);
        if let Err(source) = through {
            return Err(undo(QuarantineError::Io {
                context: format!(
                    "cannot write the copy of {shown} through to the quarantine's disk, so it \
                     was not quarantined"
                ),
                source,
            }));
        }
        self.reached(Step::EntryCommitted)?;

        // The copy is safe. Before the original goes, make sure it is still
        // the file that was copied: same file, same size, not written since.
        let unchanged = fs::symlink_metadata(&path).is_ok_and(|now| {
            now.file_type().is_file()
                && same_file(&opened, &now)
                && now.len() == info.size
                && now.modified().ok() == opened.modified().ok()
        });
        if !unchanged {
            return Err(undo(QuarantineError::Changed { path: shown }));
        }
        if let Err(source) = meta::make_removable(&path).and_then(|()| fs::remove_file(&path)) {
            return Err(undo(QuarantineError::Io {
                context: format!("cannot remove {shown}, so it was not quarantined"),
                source,
            }));
        }
        if let Some(parent) = path.parent() {
            sync_dir(parent);
        }
        self.reached(Step::OriginalRemoved)?;

        journal::remove(&self.journal, &id)
            .map_err(failed("cannot clear the quarantine's journal"))?;
        Ok(Entry {
            info,
            file: entry_file,
        })
    }

    /// Moves a file into the quarantine that is handed over open.
    ///
    /// The quarantine reads the content and writes the entry, with what
    /// `handed` says of the file. When the entry, its records and the
    /// folder that holds them are on the disk, it calls `remove`, once:
    /// that is to remove the file that was handed over, by whatever the
    /// caller holds of it. If `remove` says no, the entry is taken out
    /// again, and nothing is left in the quarantine.
    ///
    /// Nothing is asked by the file's name here, and the quarantine's
    /// [`Guard`] is not asked at all, since it looks at a path: whoever
    /// hands a file over open has put it to the guards with what the
    /// handle reads, and says in [`Handed::looked_at`] which content
    /// they saw.
    ///
    /// The entry's name is written through to the quarantine's disk
    /// before `remove` is called, and if the disk does not take it,
    /// `remove` is not called: the file can lie on another disk, and
    /// two disks keep no order between them.
    ///
    /// What is cut off is settled when the quarantine is next opened,
    /// without a look at where the file was: half a copy is removed,
    /// and a copy that is whole is kept and marked, with its name or
    /// given it then, see [`Outcome::Marked`]. A whole copy is never
    /// removed there, because whether the file is still at its place is
    /// not known.
    ///
    /// # Errors
    ///
    /// Fails if the content cannot be read or is more than was to be
    /// taken, if it is not the content that a guard looked at, if the
    /// quarantine cannot be written to, or if `remove` says no.
    pub fn add_handed(
        &self,
        handed: Handed<'_>,
        remove: &mut dyn FnMut(&EntryInfo) -> Result<(), String>,
    ) -> Result<Entry, QuarantineError> {
        let Handed {
            content,
            path: named,
            times,
            unix,
            windows,
            reason,
            looked_at,
            at_most,
            records,
        } = handed;
        let shown = named.display().to_string();
        for (kind, record) in &records {
            check_record_kind(kind)?;
            if record.len() as u64 > MAX_RECORD_BYTES {
                return Err(QuarantineError::RecordTooLarge {
                    bytes: record.len() as u64,
                    limit: MAX_RECORD_BYTES,
                });
            }
        }

        let id = self
            .new_id()
            .map_err(failed("cannot get random bytes from the system"))?;
        let (key, nonce) = random::<32>()
            .and_then(|key| Ok((key, random::<12>()?)))
            .map_err(failed("cannot get random bytes from the system"))?;
        journal::write(
            &self.journal,
            &Note::AddHanded {
                id: id.clone(),
                original: NotedPath::of(&named),
            },
        )
        .map_err(failed("cannot write to the quarantine's journal"))?;
        self.reached(Step::Noted)?;

        // What was begun is cleared away the same way wherever it stops
        // before the entry has its name.
        let partial = self.partial_path(&id);
        let give_up = |error: QuarantineError| {
            let _ = fs::remove_file(&partial);
            self.forget_records_of(&id);
            let _ = journal::remove(&self.journal, &id);
            error
        };
        // The records first, before the copy: an entry is never there
        // without what was to be kept with it, and neither is a whole
        // copy that a power cut leaves without its name. The flush at
        // the copy's end is behind the records' names on the same
        // disk, and takes them with it.
        for (kind, record) in &records {
            if let Err(error) = self.attach(&id, kind, record) {
                return Err(give_up(error));
            }
        }
        let written = (|| -> io::Result<(EntryInfo, File)> {
            let mut out = BufWriter::new(create_new_private(&partial)?);
            // One byte more than is taken, to tell a content that goes on.
            let mut taken = Read::take(
                content,
                at_most.map_or(u64::MAX, |most| most.saturating_add(1)),
            );
            let info = format::write_entry(&mut taken, &mut out, &key, &nonce, |size, sha256| {
                EntryInfo {
                    id: id.clone(),
                    quarantined_unix_ms: now_unix_ms(),
                    original_path: named.to_string_lossy().into_owned(),
                    original_exact: ExactPath::needed_for(&named),
                    size,
                    sha256: hex::encode(&sha256),
                    cipher: Cipher {
                        algorithm: CIPHER.to_owned(),
                        key: hex::encode(&key),
                        nonce: hex::encode(&nonce),
                    },
                    times,
                    unix,
                    windows,
                    reason,
                    warden_version: env!("CARGO_PKG_VERSION").to_owned(),
                }
            })?;
            let file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
            file.sync_all()?;
            Ok((info, file))
        })();
        // The copy stays open until its name is on the disk: the name
        // is written through by a flush of this handle.
        let (info, copy) = match written {
            Ok(written) => written,
            Err(source) => {
                return Err(give_up(QuarantineError::Io {
                    context: format!("cannot copy {shown} into the quarantine"),
                    source,
                }));
            }
        };
        if let Some(limit) = at_most
            && info.size > limit
        {
            return Err(give_up(QuarantineError::TooLarge { path: shown, limit }));
        }
        // What a guard let through is a content. If what was copied is
        // another, the guard was not asked about it.
        if looked_at.is_some_and(|sha256| hex::encode(&sha256) != info.sha256) {
            return Err(give_up(QuarantineError::Changed { path: shown }));
        }
        self.reached(Step::EntryWritten)?;

        let entry_file = self.entry_path(&id);
        if let Err(source) = fs::rename(&partial, &entry_file) {
            return Err(give_up(QuarantineError::Io {
                context: "cannot give the quarantine entry its name".to_owned(),
                source,
            }));
        }
        // From here on it is the entry that is taken out again.
        let take_out = || {
            let _ = fs::remove_file(&entry_file);
            self.forget_records_of(&id);
            sync_dir(&self.items);
            let _ = journal::remove(&self.journal, &id);
        };
        // The copy's name has to be on its disk before the file goes
        // from its own, which can be another: two disks keep no order
        // between them, and a file that is gone from the one while its
        // copy has no name on the other is a file that is lost. This
        // one call writes the name through, and the records' names
        // with it, which were given before it on the same disk. If the
        // disk does not take it, the file is not asked to go.
        let through = self.written_through(&entry_file, Some(&copy));
        drop(copy);
        if let Err(source) = through {
            take_out();
            return Err(QuarantineError::Io {
                context: format!(
                    "cannot write the copy of {shown} through to the quarantine's disk, so \
                     the file was left where it is"
                ),
                source,
            });
        }
        self.reached(Step::EntryCommitted)?;

        // The copy is safe on the disk. Now the file goes, by the hand
        // that holds it, and if it does not go, the copy does.
        if let Err(why) = remove(&info) {
            take_out();
            return Err(QuarantineError::NotRemoved { path: shown, why });
        }
        self.reached(Step::OriginalRemoved)?;

        // The file is taken, whatever becomes of the note: an error
        // here would tell whoever asked that it was not, with the file
        // gone from its place. A note that could not be cleared is
        // settled when the quarantine is next opened, which keeps the
        // entry and marks it as one whose file may still be there:
        // more caution than is needed, and nothing lost.
        let _ = journal::remove(&self.journal, &id);
        Ok(Entry {
            info,
            file: entry_file,
        })
    }

    /// Puts the file of the entry `id` back by the hand of `put`,
    /// which holds the folder that the file goes into, and removes the
    /// entry. `id` is an identifier in full, and `to` says where the
    /// file goes, for what is said and kept.
    ///
    /// The quarantine reads the entry, checks its content against its
    /// record on the way, and hands it to `put`: see [`PutsBack`] for
    /// the order. The entry goes when `put` has said that the file is
    /// back, under its name and on its disk. If the entry cannot be
    /// removed then, the file is back all the same, and a note says
    /// that the entry is still there.
    ///
    /// What is cut off is settled when the quarantine is next opened,
    /// without a look at where the file was going: the entry is kept
    /// and gets a record of the kind [`PUT_BACK_CUT_OFF`], which names
    /// the place and the name of the moment.
    ///
    /// # Errors
    ///
    /// Fails if there is no such entry, if it is damaged, or if `put`
    /// says no. The entry is still there in each case.
    pub fn restore_handed(
        &self,
        id: &str,
        to: &BackTo<'_>,
        put: &mut dyn PutsBack,
    ) -> Result<PutBack, QuarantineError> {
        let path = to.path;
        let Entry {
            info,
            file: entry_file,
        } = self.entry(id)?;
        journal::write(
            &self.journal,
            &Note::RestoreHanded {
                id: info.id.clone(),
                target: path.to_owned(),
                moment: to.moment.to_owned(),
                place: to.place.to_owned(),
            },
        )
        .map_err(failed("cannot write to the quarantine's journal"))?;
        self.reached(Step::Noted)?;

        let not_back = |why: String| {
            let _ = journal::remove(&self.journal, &info.id);
            QuarantineError::NotPutBack {
                path: path.to_owned(),
                why,
            }
        };
        if let Err(why) = put.make(&info) {
            return Err(not_back(why));
        }
        let written = File::open(&entry_file)
            .map_err(Problem::Io)
            .and_then(|mut entry| {
                // A reference to the place where the content goes is a
                // place where content goes.
                let mut out = put.content();
                format::write_content(&mut entry, &info, &mut out)
            });
        if let Err(problem) = written {
            put.give_up();
            let _ = journal::remove(&self.journal, &info.id);
            return Err(match problem {
                Problem::Io(source) => QuarantineError::Io {
                    context: format!("cannot write {path}"),
                    source,
                },
                problem => QuarantineError::Damaged {
                    file: entry_file.display().to_string(),
                    problem,
                },
            });
        }
        self.reached(Step::RestoreWritten)?;

        let mut notes = match put.finish(&info) {
            Ok(notes) => notes,
            Err(NotFinished::NotBack(why)) => return Err(not_back(why)),
            // The file is back, and its name may not outlast a power
            // cut. The entry stays, and nothing says "cut off": this
            // was no cut, and whoever asked is told what there is.
            Err(NotFinished::NotThrough(why)) => {
                let _ = journal::remove(&self.journal, &info.id);
                return Err(QuarantineError::BackAndKept {
                    path: path.to_owned(),
                    why,
                });
            }
        };
        self.reached(Step::RestoreCommitted)?;

        // The file is back, whatever becomes of the entry: an error
        // from here on would say that it is not.
        match fs::remove_file(&entry_file) {
            Ok(()) => {
                sync_dir(&self.items);
                self.forget_records_of(&info.id);
            }
            Err(error) => notes.push(format!(
                "Its quarantine entry {} could not be removed ({error}), and is still there",
                info.id
            )),
        }
        self.reached(Step::EntryRemoved)?;
        let _ = journal::remove(&self.journal, &info.id);
        Ok(PutBack { info, notes })
    }

    /// The entry with the identifier `id`, which is one in full. No
    /// other entry is read for it, so this is what a program asks that
    /// knows its entries and may not show every one to whoever asks:
    /// [`find`](Self::find) takes the beginning of an identifier, and
    /// answers for all entries.
    ///
    /// # Errors
    ///
    /// Fails if there is no such entry, or if its file cannot be used.
    pub fn entry(&self, id: &str) -> Result<Entry, QuarantineError> {
        if !is_whole_id(id) {
            return Err(QuarantineError::NotFound(id.to_owned()));
        }
        let file = self.entry_path(id);
        let mut open = match File::open(&file) {
            Ok(open) => open,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(QuarantineError::NotFound(id.to_owned()));
            }
            Err(error) => {
                return Err(QuarantineError::Damaged {
                    file: file.display().to_string(),
                    problem: Problem::Io(error),
                });
            }
        };
        match format::read_info(&mut open) {
            Ok(info) if info.id == id => Ok(Entry { info, file }),
            Ok(_) => Err(QuarantineError::Damaged {
                file: file.display().to_string(),
                problem: Problem::Io(io::Error::other(
                    "its name is not the identifier in its record",
                )),
            }),
            Err(problem) => Err(QuarantineError::Damaged {
                file: file.display().to_string(),
                problem,
            }),
        }
    }

    /// Refuses, for a quarantine that keeps to itself: taking a file by
    /// its path and putting one back to a path are done with the rights
    /// of the program itself, by a name, which is what such a
    /// quarantine is there not to do.
    fn by_paths(&self) -> Result<(), QuarantineError> {
        if self.keeps_to_itself {
            return Err(QuarantineError::KeptThroughHandles {
                dir: self.dir.display().to_string(),
            });
        }
        Ok(())
    }

    /// Whether this quarantine settles what was cut off inside its own
    /// folder only, see
    /// [`open_keeping_to_itself`](Self::open_keeping_to_itself).
    #[must_use]
    pub fn keeps_to_itself(&self) -> bool {
        self.keeps_to_itself
    }

    /// Everything in the quarantine, oldest first.
    ///
    /// # Errors
    ///
    /// Fails if the quarantine folder cannot be read. An entry file that
    /// cannot be read is listed as damaged and is not an error.
    pub fn list(&self) -> Result<Listing, QuarantineError> {
        let read_failed = || format!("cannot read the quarantine in {}", self.dir.display());
        let mut listing = Listing::default();
        for item in fs::read_dir(&self.items).map_err(failed(read_failed()))? {
            let file = item.map_err(failed(read_failed()))?.path();
            if file
                .extension()
                .is_none_or(|extension| extension != EXTENSION)
            {
                continue;
            }
            let read = File::open(&file)
                .map_err(Problem::Io)
                .and_then(|mut entry| format::read_info(&mut entry));
            match read {
                Ok(info)
                    if file
                        .file_stem()
                        .is_some_and(|stem| stem == info.id.as_str()) =>
                {
                    listing.entries.push(Entry { info, file });
                }
                Ok(_) => listing.damaged.push(Damaged {
                    file,
                    problem: "its name is not the identifier in its record".to_owned(),
                }),
                Err(problem) => listing.damaged.push(Damaged {
                    file,
                    problem: problem.to_string(),
                }),
            }
        }
        listing.entries.sort_by(|left, right| {
            (left.info.quarantined_unix_ms, &left.info.id)
                .cmp(&(right.info.quarantined_unix_ms, &right.info.id))
        });
        listing
            .damaged
            .sort_by(|left, right| left.file.cmp(&right.file));
        Ok(listing)
    }

    /// The entry with this identifier, or the only one whose identifier
    /// starts with these characters.
    ///
    /// # Errors
    ///
    /// Fails if no entry fits, if more than one does, or if the one that
    /// fits is damaged.
    pub fn find(&self, id: &str) -> Result<Entry, QuarantineError> {
        let listing = self.list()?;
        if id.is_empty() {
            return Err(QuarantineError::NotFound(id.to_owned()));
        }
        let mut fitting: Vec<Entry> = listing
            .entries
            .into_iter()
            .filter(|entry| entry.info.id.starts_with(id))
            .collect();
        if let Some(exact) = fitting.iter().position(|entry| entry.info.id == id) {
            return Ok(fitting.swap_remove(exact));
        }
        match fitting.len() {
            1 => Ok(fitting.swap_remove(0)),
            0 => {
                // Not among the readable ones. If it is there and damaged,
                // say that, and not that it does not exist.
                let damaged = listing.damaged.into_iter().find(|damaged| {
                    damaged
                        .file
                        .file_stem()
                        .is_some_and(|stem| stem.to_string_lossy().starts_with(id))
                });
                match damaged {
                    Some(damaged) => {
                        let problem = File::open(&damaged.file)
                            .map_err(Problem::Io)
                            .and_then(|mut entry| format::read_info(&mut entry).map(|_| ()))
                            .err()
                            .unwrap_or(Problem::Record("its name is not the identifier in it"));
                        Err(QuarantineError::Damaged {
                            file: damaged.file.display().to_string(),
                            problem,
                        })
                    }
                    None => Err(QuarantineError::NotFound(id.to_owned())),
                }
            }
            count => Err(QuarantineError::Ambiguous {
                prefix: id.to_owned(),
                count,
            }),
        }
    }

    /// Puts a quarantined file back, with the content, the timestamps and
    /// the permissions it had, and removes its entry.
    ///
    /// The file is written under a temporary name next to its destination
    /// and checked against the SHA-256 in the record before it gets its
    /// name. If anything fails before that, the entry stays in quarantine
    /// and nothing is left at the destination.
    ///
    /// # Errors
    ///
    /// Fails if no entry fits `id`, if the entry is damaged, if something
    /// is already at the destination and overwriting was not asked for, or
    /// if the destination cannot be written.
    pub fn restore(&self, id: &str, options: &RestoreOptions) -> Result<Restored, QuarantineError> {
        self.by_paths()?;
        let Entry {
            info,
            file: entry_file,
        } = self.find(id)?;
        let target = match &options.to {
            Some(to) => to.clone(),
            None => info
                .original()
                .ok_or_else(|| QuarantineError::NoTarget(info.id.clone()))?,
        };
        // As when a file is taken: the place that has exactly this name,
        // and the ordinary way of writing it for what is said and kept.
        let target = warden_path::exact(&target)
            .map_err(failed(format!("cannot tell where {} is", target.display())))?;
        let named = warden_path::shown(&target).into_owned();
        let shown = named.display().to_string();

        let existing = match fs::symlink_metadata(&target) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(source) => {
                return Err(QuarantineError::Io {
                    context: format!("cannot look at {shown}"),
                    source,
                });
            }
        };
        if existing
            .as_ref()
            .is_some_and(|there| !options.overwrite || !there.file_type().is_file())
        {
            return Err(QuarantineError::TargetExists { path: shown });
        }
        let parent = target
            .parent()
            .filter(|parent| parent.is_dir())
            .ok_or_else(|| QuarantineError::NoTargetFolder {
                path: named
                    .parent()
                    .map_or_else(|| shown.clone(), |parent| parent.display().to_string()),
            })?;

        // Next to the destination, so that giving the file its name is one
        // step of the file system and not a copy.
        let partial = parent.join(format!(".warden-restore-{}", info.id));
        let _ = fs::remove_file(&partial);
        journal::write(
            &self.journal,
            &Note::Restore {
                id: info.id.clone(),
                target: NotedPath::of(&named),
                partial: NotedPath::of(&warden_path::shown(&partial)),
            },
        )
        .map_err(failed("cannot write to the quarantine's journal"))?;
        self.reached(Step::Noted)?;

        let give_up = |error: QuarantineError| {
            let _ = fs::remove_file(&partial);
            let _ = journal::remove(&self.journal, &info.id);
            error
        };
        let written = (|| -> Result<(File, Vec<String>), Problem> {
            let mut out = BufWriter::new(meta::create(&partial, &info)?);
            let mut entry = File::open(&entry_file)?;
            format::write_content(&mut entry, &info, &mut out)?;
            let file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
            let notes = meta::apply(&file, &partial, &info);
            file.sync_all()?;
            Ok((file, notes))
        })();
        // The file stays open until the end: what it gets after it has its
        // name goes on through this handle.
        let (file, mut notes) = match written {
            Ok(written) => written,
            Err(Problem::Io(source)) => {
                return Err(give_up(QuarantineError::Io {
                    context: format!("cannot write {shown}"),
                    source,
                }));
            }
            Err(problem) => {
                return Err(give_up(QuarantineError::Damaged {
                    file: entry_file.display().to_string(),
                    problem,
                }));
            }
        };
        self.reached(Step::RestoreWritten)?;

        let committed = if existing.is_some() {
            meta::make_removable(&target).and_then(|()| fs::rename(&partial, &target))
        } else {
            name_without_replacing(&partial, &target)
        };
        match committed {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(give_up(QuarantineError::TargetExists { path: shown }));
            }
            Err(source) => {
                return Err(give_up(QuarantineError::Io {
                    context: format!("cannot give {shown} its name"),
                    source,
                }));
            }
        }
        sync_dir(parent);
        self.reached(Step::RestoreCommitted)?;
        if partial.exists() && fs::remove_file(&partial).is_err() {
            notes.push(format!(
                "A second name of the file was left behind and can be deleted: {}",
                warden_path::shown(&partial).display()
            ));
        }
        notes.extend(meta::apply_after_commit(&file, &info));
        // The file's name has to be on its disk before the entry goes
        // from the quarantine's, which can be another: the mirror of a
        // taking. If the disk does not take it, the entry stays: the
        // file is back, and nothing is lost by an entry too many.
        let through = self.written_through(&target, Some(&file));
        drop(file);
        if let Err(source) = through {
            let _ = journal::remove(&self.journal, &info.id);
            return Err(QuarantineError::Io {
                context: format!(
                    "{shown} is back, but that could not be written through to its disk, so \
                     its quarantine entry was kept"
                ),
                source,
            });
        }

        fs::remove_file(&entry_file).map_err(failed(format!(
            "{shown} is back, but its quarantine entry could not be removed"
        )))?;
        sync_dir(&self.items);
        self.reached(Step::EntryRemoved)?;
        journal::remove(&self.journal, &info.id)
            .map_err(failed("cannot clear the quarantine's journal"))?;
        Ok(Restored {
            info,
            path: named,
            notes,
        })
    }

    /// Removes an entry for good. The file it held cannot be brought back.
    ///
    /// Returns the record of what was removed. A damaged entry can be
    /// removed too, by its whole identifier, and then there is no record to
    /// return.
    ///
    /// # Errors
    ///
    /// Fails if no entry fits `id`, or if the entry file cannot be removed.
    pub fn delete(&self, id: &str) -> Result<Option<EntryInfo>, QuarantineError> {
        let (file, info) = match self.find(id) {
            Ok(entry) => (entry.file, Some(entry.info)),
            Err(QuarantineError::Damaged { .. }) if self.entry_path(id).is_file() => {
                (self.entry_path(id), None)
            }
            Err(error) => return Err(error),
        };
        fs::remove_file(&file).map_err(failed(format!(
            "cannot remove the quarantine entry {}",
            file.display()
        )))?;
        sync_dir(&self.items);
        // What was kept with the entry goes with it. By the identifier the
        // entry really has, which may be longer than what was given.
        let whole_id = info.as_ref().map_or(id, |info| info.id.as_str());
        self.forget_records_of(whole_id);
        Ok(info)
    }

    /// Keeps a record with an entry: a small piece of data that belongs to
    /// the entry and that the quarantine does not look into. `kind` says
    /// what the record is, in lowercase letters, digits and hyphens, and an
    /// entry has at most one record of a kind. A record that is there
    /// already is replaced, and never by half: after a power cut the old
    /// one or the new one is there, whole.
    ///
    /// A record goes when its entry is [deleted](Self::delete). It stays
    /// when the entry is [restored](Self::restore), until it is
    /// [detached](Self::detach): whoever keeps it may have more to do
    /// after the file is back.
    ///
    /// # Errors
    ///
    /// Fails if `id` is not a whole identifier, if `kind` has other
    /// characters than those named or is longer than 32 of them, if the
    /// record is larger than 16 MiB, or if the quarantine cannot be
    /// written to.
    pub fn attach(&self, id: &str, kind: &str, record: &[u8]) -> Result<(), QuarantineError> {
        let target = self.record_path(id, kind)?;
        if record.len() as u64 > MAX_RECORD_BYTES {
            return Err(QuarantineError::RecordTooLarge {
                bytes: record.len() as u64,
                limit: MAX_RECORD_BYTES,
            });
        }
        let cannot = || format!("cannot keep the {kind} record of entry {id}");
        let suffix = random::<4>().map_err(failed(cannot()))?;
        let partial = self
            .tmp
            .join(format!("{id}.{kind}.{}", hex::encode(&suffix)));
        let written = (|| -> io::Result<()> {
            let mut file = create_new_private(&partial)?;
            file.write_all(record)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&partial, &target)
        })();
        if let Err(source) = written {
            let _ = fs::remove_file(&partial);
            return Err(QuarantineError::Io {
                context: cannot(),
                source,
            });
        }
        sync_dir(&self.attached);
        Ok(())
    }

    /// The record of a kind that is kept with an entry, if there is one.
    ///
    /// # Errors
    ///
    /// Fails if `id` or `kind` cannot name a record, or if the record
    /// cannot be read.
    pub fn attached(&self, id: &str, kind: &str) -> Result<Option<Vec<u8>>, QuarantineError> {
        let path = self.record_path(id, kind)?;
        let cannot = || format!("cannot read the {kind} record of entry {id}");
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failed(cannot())(error)),
        };
        let mut record = Vec::new();
        // One byte more than is ever written, to tell a record that
        // somebody else put there.
        file.take(MAX_RECORD_BYTES + 1)
            .read_to_end(&mut record)
            .map_err(failed(cannot()))?;
        if record.len() as u64 > MAX_RECORD_BYTES {
            return Err(QuarantineError::RecordTooLarge {
                bytes: record.len() as u64,
                limit: MAX_RECORD_BYTES,
            });
        }
        Ok(Some(record))
    }

    /// Removes the record of a kind that is kept with an entry. That there
    /// is none is not an error.
    ///
    /// # Errors
    ///
    /// Fails if `id` or `kind` cannot name a record, or if the record
    /// cannot be removed.
    pub fn detach(&self, id: &str, kind: &str) -> Result<(), QuarantineError> {
        let path = self.record_path(id, kind)?;
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_dir(&self.attached);
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(failed(format!(
                "cannot remove the {kind} record of entry {id}"
            ))(error)),
        }
    }

    /// The identifiers that have a record of a kind, in order. An
    /// identifier can be among them whose entry is gone: a record outlives
    /// a restore until it is detached.
    ///
    /// # Errors
    ///
    /// Fails if `kind` cannot name a record, or if the quarantine cannot
    /// be read.
    pub fn attached_ids(&self, kind: &str) -> Result<Vec<String>, QuarantineError> {
        check_record_kind(kind)?;
        let mut ids = Vec::new();
        let listing = fs::read_dir(&self.attached).map_err(failed(format!(
            "cannot read the quarantine in {}",
            self.dir.display()
        )))?;
        for item in listing {
            let name = item
                .map_err(failed(format!(
                    "cannot read the quarantine in {}",
                    self.dir.display()
                )))?
                .file_name();
            if let Some((id, its_kind)) = name.to_str().and_then(|name| name.split_once('.'))
                && its_kind == kind
                && is_whole_id(id)
            {
                ids.push(id.to_owned());
            }
        }
        ids.sort();
        Ok(ids)
    }

    fn record_path(&self, id: &str, kind: &str) -> Result<PathBuf, QuarantineError> {
        if !is_whole_id(id) {
            return Err(QuarantineError::BadRecordName(id.to_owned()));
        }
        check_record_kind(kind)?;
        Ok(self.attached.join(format!("{id}.{kind}")))
    }

    /// Removes every record that is kept with an entry. Best effort: a
    /// record that stays is found again by [`attached_ids`](Self::attached_ids).
    fn forget_records_of(&self, id: &str) {
        if !is_whole_id(id) {
            return;
        }
        let Ok(listing) = fs::read_dir(&self.attached) else {
            return;
        };
        let prefix = format!("{id}.");
        for item in listing.flatten() {
            if item
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(&prefix))
            {
                let _ = fs::remove_file(item.path());
            }
        }
        sync_dir(&self.attached);
    }

    /// Deals with every note an earlier run left in the journal.
    fn recover(&self) -> io::Result<Vec<Recovered>> {
        let mut recovered = Vec::new();
        // Copies without a name that are whole and could not be given
        // one: they stay where they are, with their notes.
        let mut kept = Vec::new();
        for (note_file, note) in journal::read_all(&self.journal)? {
            match note {
                Some(Note::AddHanded { id, original }) => {
                    let (settled, keep_the_note) = self.recover_add_handed(&id, &original);
                    recovered.push(settled);
                    if keep_the_note {
                        kept.push(self.partial_path(&id));
                        continue;
                    }
                }
                // A quarantine that keeps to itself goes to no file's
                // place. A note of an operation by a path can only be
                // here if the folder was a quarantine of the other kind
                // before: it is said, and kept for whoever knows more.
                Some(Note::Add { id, original }) if self.keeps_to_itself => {
                    recovered.push(Recovered {
                        operation: Operation::Quarantine,
                        id,
                        path: original.text,
                        outcome: Outcome::LeftAlone(NOT_BY_A_PATH.to_owned()),
                    });
                    continue;
                }
                Some(Note::RestoreHanded {
                    id,
                    target,
                    moment,
                    place,
                }) => {
                    let (settled, keep_the_note) = self.recover_restore_handed(
                        &id,
                        &BackTo {
                            path: &target,
                            moment: &moment,
                            place: &place,
                        },
                    );
                    recovered.push(settled);
                    if keep_the_note {
                        continue;
                    }
                }
                Some(Note::Restore { id, target, .. }) if self.keeps_to_itself => {
                    recovered.push(Recovered {
                        operation: Operation::Restore,
                        id,
                        path: target.text,
                        outcome: Outcome::LeftAlone(NOT_BY_A_PATH.to_owned()),
                    });
                    continue;
                }
                Some(Note::Add { id, original }) => {
                    let (settled, keep_the_note) = self.recover_add(&id, &original);
                    recovered.push(settled);
                    if keep_the_note {
                        kept.push(self.partial_path(&id));
                        continue;
                    }
                }
                Some(Note::Restore {
                    id,
                    target,
                    partial,
                }) => recovered.push(self.recover_restore(&id, &target, &partial)),
                // The note itself was never finished, so nothing it speaks
                // of had been touched.
                None => {}
            }
            fs::remove_file(&note_file)?;
        }
        sync_dir(&self.journal);
        // Nothing of value is ever only in here, but for a whole copy
        // that could not be given its name.
        for stray in fs::read_dir(&self.tmp)? {
            let stray = stray?.path();
            if !kept.contains(&stray) {
                let _ = fs::remove_file(stray);
            }
        }
        Ok(recovered)
    }

    /// The record of the copy of entry `id` that has not got its name,
    /// if the copy is there and whole: its record reads, is this
    /// entry's, and the content is what the record says. A copy is
    /// written to its end and flushed before anything else is done
    /// with it, so one that a power cut left without its name can be
    /// whole all the same.
    fn whole_partial(&self, id: &str) -> Option<EntryInfo> {
        let mut file = File::open(self.partial_path(id)).ok()?;
        let info = format::read_info(&mut file).ok()?;
        if info.id != id {
            return None;
        }
        format::write_content(&mut file, &info, &mut io::sink()).ok()?;
        Some(info)
    }

    /// Gives the copy of entry `id` that has not got its name the name,
    /// and before it the records that were written for the entry and
    /// had not got theirs.
    fn name_the_partial(&self, id: &str) -> io::Result<()> {
        // A record is written under `<id>.<kind>.<something>` and then
        // given its name. One that is there under its name stays.
        let prefix = format!("{id}.");
        for item in fs::read_dir(&self.tmp)?.flatten() {
            let name = item.file_name();
            let Some(rest) = name.to_str().and_then(|name| name.strip_prefix(&prefix)) else {
                continue;
            };
            let Some((kind, _)) = rest.split_once('.') else {
                continue;
            };
            if let Ok(target) = self.record_path(id, kind)
                && !target.exists()
            {
                let _ = fs::rename(item.path(), target);
            }
        }
        let entry_file = self.entry_path(id);
        fs::rename(self.partial_path(id), &entry_file)?;
        sync_dir(&self.items);
        // As far as the disk takes it. What depended on it is long
        // over, one way or the other.
        let _ = journal::name_written_through(&entry_file, None);
        Ok(())
    }

    fn read_entry(&self, id: &str) -> Option<EntryInfo> {
        let mut file = File::open(self.entry_path(id)).ok()?;
        format::read_info(&mut file).ok()
    }

    fn recover_add(&self, id: &str, original: &NotedPath) -> (Recovered, bool) {
        let settled = |outcome| Recovered {
            operation: Operation::Quarantine,
            id: id.to_owned(),
            path: original.text.clone(),
            outcome,
        };
        let place = exact_of(original);
        let mut named = self.read_entry(id);
        // A copy that is whole and has no name. With the copy's name
        // written through before the file goes, that is a taking which
        // was cut off before the file was touched. But a whole copy is
        // not removed on that belief: it goes only if the file is seen
        // at its place, with this content. Otherwise the copy is what
        // there is of the file, and gets its name.
        if named.is_none()
            && let Some(info) = self.whole_partial(id)
        {
            let still_there = place
                .as_ref()
                .is_some_and(|path| matches!(compare(path, &info), Compared::Same));
            if !still_there {
                if let Err(error) = self.name_the_partial(id) {
                    return (
                        settled(Outcome::LeftAlone(format!(
                            "a whole copy of the file lies in the quarantine without a name, and \
                             could not be given one ({error}); it was kept, and so was the note"
                        ))),
                        true,
                    );
                }
                named = Some(info);
            }
        }
        let _ = fs::remove_file(self.partial_path(id));
        let outcome = match (named, place) {
            // The copy never got its name: the file is where it was.
            (None, _) => Outcome::Undone,
            (Some(_), None) => Outcome::LeftAlone(
                "the note does not say where the file was in a form this system can use".to_owned(),
            ),
            // The copy is safe, so quarantining goes through: what was
            // asked for was a file out of harm's way.
            (Some(info), Some(path)) => match compare(&path, &info) {
                Compared::Absent => Outcome::Finished,
                Compared::Same => {
                    match meta::make_removable(&path).and_then(|()| fs::remove_file(&path)) {
                        Ok(()) => Outcome::Finished,
                        Err(error) => Outcome::LeftAlone(format!(
                            "the file is in quarantine as {id}, and it is also still at its place, where it could not be removed ({error})"
                        )),
                    }
                }
                Compared::Different => Outcome::LeftAlone(format!(
                    "the file is in quarantine as {id}, and another file has its place now, which was not touched"
                )),
                Compared::Unreadable(error) => Outcome::LeftAlone(format!(
                    "the file is in quarantine as {id}; whether it is also still at its place could not be found out ({error})"
                )),
            },
        };
        (settled(outcome), false)
    }

    fn recover_add_handed(&self, id: &str, original: &NotedPath) -> (Recovered, bool) {
        // A copy that is whole and has no name is given it. With the
        // copy's name written through before the file is asked to go,
        // such a copy is one whose file was not touched; but whether
        // the file is still at its place is not looked at here, and a
        // whole copy is never removed without knowing. The worst that
        // comes of it is an entry too many, whose file is still where
        // it was, and that is what the mark says.
        if !self.entry_path(id).exists()
            && self.whole_partial(id).is_some()
            && let Err(error) = self.name_the_partial(id)
        {
            return (
                Recovered {
                    operation: Operation::Quarantine,
                    id: id.to_owned(),
                    path: original.text.clone(),
                    outcome: Outcome::LeftAlone(format!(
                        "a whole copy of the file lies in the quarantine without a name, and \
                         could not be given one ({error}); it was kept, and so was the note"
                    )),
                },
                true,
            );
        }
        let _ = fs::remove_file(self.partial_path(id));
        let (outcome, keep_the_note) = if self.entry_path(id).exists() {
            // The copy has its name, so it is whole and on the disk.
            // Whether the file is still at its place is not known here,
            // and is not found out: the entry is kept, and says so.
            let marked = serde_json::to_vec(&CutOff {
                path: original.text.clone(),
            })
            .map_err(|error| error.to_string())
            .and_then(|record| {
                self.attach(id, CUT_OFF, &record)
                    .map_err(|error| error.to_string())
            });
            match marked {
                Ok(()) => (Outcome::Marked, false),
                Err(error) => (
                    Outcome::LeftAlone(format!(
                        "the file is in quarantine as {id}, and the entry could not be marked as one whose file may still be at its place ({error})"
                    )),
                    true,
                ),
            }
        } else {
            // There is no copy, or half of one. What was written for
            // it before the name goes with it.
            self.forget_records_of(id);
            (Outcome::Undone, false)
        };
        (
            Recovered {
                operation: Operation::Quarantine,
                id: id.to_owned(),
                path: original.text.clone(),
                outcome,
            },
            keep_the_note,
        )
    }

    /// Settles a putting back by a hand that was cut off, without a
    /// look at the place: if the entry is gone, the file had its name
    /// and was on its disk before that. If it is there, it is kept and
    /// says where a file may lie, whole under its name or under the
    /// name of the moment.
    fn recover_restore_handed(&self, id: &str, to: &BackTo<'_>) -> (Recovered, bool) {
        let target = to.path;
        let (outcome, keep_the_note) = if self.entry_path(id).exists() {
            let marked = serde_json::to_vec(&PutBackCutOff {
                path: target.to_owned(),
                moment: to.moment.to_owned(),
                place: to.place.to_owned(),
            })
            .map_err(|error| error.to_string())
            .and_then(|record| {
                self.attach(id, PUT_BACK_CUT_OFF, &record)
                    .map_err(|error| error.to_string())
            });
            match marked {
                Ok(()) => (Outcome::Marked, false),
                Err(error) => (
                    Outcome::LeftAlone(format!(
                        "entry {id} is still in quarantine, and could not be marked as one whose putting back was cut off ({error})"
                    )),
                    true,
                ),
            }
        } else {
            (Outcome::Finished, false)
        };
        (
            Recovered {
                operation: Operation::Restore,
                id: id.to_owned(),
                path: target.to_owned(),
                outcome,
            },
            keep_the_note,
        )
    }

    fn recover_restore(&self, id: &str, target: &NotedPath, partial: &NotedPath) -> Recovered {
        if let Some(partial) = exact_of(partial) {
            let _ = fs::remove_file(partial);
        }
        let outcome = match (self.read_entry(id), exact_of(target)) {
            (None, _) if self.entry_path(id).exists() => {
                Outcome::LeftAlone(format!("entry {id} cannot be read"))
            }
            // The entry is gone: only the note was left to clear.
            (None, _) => Outcome::Finished,
            (Some(_), None) => Outcome::Undone,
            (Some(info), Some(path)) => match compare(&path, &info) {
                // The file is back, whole. What it gets after it has its
                // name may be missing, and the entry is left over. In this
                // order: the entry holds what the file is to get.
                Compared::Same => {
                    meta::apply_after_commit_at(&path, &info);
                    match fs::remove_file(self.entry_path(id)) {
                        Ok(()) => Outcome::Finished,
                        Err(error) => Outcome::LeftAlone(format!(
                            "the file is back, and entry {id} could not be removed ({error})"
                        )),
                    }
                }
                Compared::Absent | Compared::Different | Compared::Unreadable(_) => Outcome::Undone,
            },
        };
        Recovered {
            operation: Operation::Restore,
            id: id.to_owned(),
            path: target.text.clone(),
            outcome,
        }
    }
}

/// What is said of a note that a quarantine which keeps to itself does
/// not settle.
const NOT_BY_A_PATH: &str = "this quarantine settles nothing at a file's place, and the note is of an operation that works by a path; it was kept";

/// Where the quarantine is kept if nobody says otherwise: a folder of the
/// user who runs Warden, which other users cannot read.
///
/// A quarantine for the whole machine needs a program that owns it and
/// runs with rights of its own. That is the Windows service of a later
/// phase.
#[must_use]
pub fn default_dir() -> Option<PathBuf> {
    let from = |name: &str| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        Some(from("LOCALAPPDATA")?.join("Warden").join("Quarantine"))
    } else {
        let data = from("XDG_DATA_HOME").or_else(|| Some(from("HOME")?.join(".local/share")))?;
        Some(data.join("warden").join("quarantine"))
    }
}

/// Makes a folder that only its owner can enter, where the system has such
/// a thing as permission bits. A folder that is already there is left as it
/// is.
/// The most bytes a record kept with an entry may have.
const MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;

/// Whether this is an identifier as entries have them, in full: sixteen
/// lowercase hexadecimal digits. A record is filed under it, so nothing
/// else may get near a file name.
fn is_whole_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn check_record_kind(kind: &str) -> Result<(), QuarantineError> {
    let fine = !kind.is_empty()
        && kind.len() <= 32
        && kind
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if fine {
        Ok(())
    } else {
        Err(QuarantineError::BadRecordName(kind.to_owned()))
    }
}

fn make_private_dir(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// The path of a note, in the form that names exactly the file it says.
/// A note holds a path the way it is written for people.
fn exact_of(noted: &NotedPath) -> Option<PathBuf> {
    warden_path::exact(&noted.to_path()?).ok()
}

fn kind_of(metadata: &fs::Metadata) -> &'static str {
    let kind = metadata.file_type();
    if kind.is_dir() {
        "a folder"
    } else if kind.is_symlink() {
        "a link"
    } else {
        "not a regular file"
    }
}

/// Whether two looks at a path saw the same file, as far as the system
/// lets a program tell.
#[cfg(unix)]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    // No identity to compare without more of the Windows API. Kind and
    // creation time are what is there.
    left.file_type() == right.file_type() && left.created().ok() == right.created().ok()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(bytes)
}

/// Gives `partial` the name `target`, and fails if something has that name
/// already. A plain rename would replace it.
fn name_without_replacing(partial: &Path, target: &Path) -> io::Result<()> {
    match fs::hard_link(partial, target) {
        // The file now has both names. The temporary one is removed by the
        // caller, who can say so if that fails.
        Ok(()) => {
            let _ = fs::remove_file(partial);
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(error),
        Err(_) => {
            // A file system without hard links: some network shares, and
            // the FAT family. Look, then rename.
            if fs::symlink_metadata(target).is_ok() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            fs::rename(partial, target)
        }
    }
}

fn sha256_of(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return Ok(hasher.finalize().into()),
            Ok(read) => hasher.update(&chunk[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn compare(path: &Path, info: &EntryInfo) -> Compared {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Compared::Absent,
        Err(error) => return Compared::Unreadable(error),
    };
    if !metadata.file_type().is_file() || metadata.len() != info.size {
        return Compared::Different;
    }
    match sha256_of(path) {
        Ok(digest) if hex::encode(&digest) == info.sha256 => Compared::Same,
        Ok(_) => Compared::Different,
        Err(error) => Compared::Unreadable(error),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::info::Stamp;

    /// A quarantine folder can be carried from one machine to another, and
    /// then holds entries whose owner and access rights mean nothing where
    /// they are restored. The content and the timestamps still do.
    #[test]
    fn an_entry_from_the_other_kind_of_system_comes_back_with_a_remark() {
        let dir = tempfile::tempdir().unwrap();
        let (quarantine, _) = Quarantine::open(dir.path().join("quarantine")).unwrap();
        let target = dir.path().join("travelled.bin");
        let bytes = b"quarantined on another machine. ".repeat(100);
        let modified = Stamp {
            secs: 1_614_834_367,
            nanos: 500_000_000,
        };

        // An entry file as `add` writes it, with the record that the other
        // kind of system makes.
        let (key, nonce) = ([7u8; 32], [9u8; 12]);
        let id = "00000000000000aa";
        let mut entry = Vec::new();
        format::write_entry(
            &mut bytes.as_slice(),
            &mut entry,
            &key,
            &nonce,
            |size, sha256| EntryInfo {
                id: id.to_owned(),
                quarantined_unix_ms: 1_700_000_000_000,
                original_path: target.to_string_lossy().into_owned(),
                original_exact: None,
                size,
                sha256: hex::encode(&sha256),
                cipher: Cipher {
                    algorithm: CIPHER.to_owned(),
                    key: hex::encode(&key),
                    nonce: hex::encode(&nonce),
                },
                times: Times {
                    modified: Some(modified),
                    accessed: None,
                    created: None,
                },
                unix: cfg!(windows).then_some(UnixMeta {
                    mode: 0o644,
                    uid: 1000,
                    gid: 1000,
                }),
                windows: cfg!(unix).then(|| WindowsMeta {
                    // Read-only and "archive".
                    attributes: 0x21,
                    security_descriptor: None,
                    zone_identifier: Some(hex::encode(b"[ZoneTransfer]\r\nZoneId=3\r\n")),
                }),
                reason: Reason::note("made elsewhere"),
                warden_version: "0.1.0".to_owned(),
            },
        )
        .unwrap();
        fs::write(quarantine.entry_path(id), entry).unwrap();

        let listed = quarantine.list().unwrap();
        assert!(listed.damaged.is_empty(), "{:?}", listed.damaged);
        assert_eq!(listed.entries.len(), 1);

        let restored = quarantine
            .restore("00", &RestoreOptions::default())
            .unwrap();
        assert_eq!(restored.path, target);
        assert_eq!(fs::read(&target).unwrap(), bytes);
        assert_eq!(
            fs::metadata(&target).unwrap().modified().ok(),
            modified.to_system_time()
        );
        let remark = if cfg!(windows) {
            "The entry comes from a Unix system; its owner and permission bits mean nothing on Windows"
        } else if cfg!(unix) {
            "The entry comes from Windows, and its access rights mean nothing on this system. Only the owner of the file can read and write it"
        } else {
            return;
        };
        assert_eq!(restored.notes, [remark]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Not what a new file gets by default, which others could read.
            let mode = fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, 0o600);
        }
    }
}
