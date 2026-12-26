//! The quarantine: a folder of entries, and what can be done with them.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::format::{self, EXTENSION, Problem};
use crate::guard::{AddOptions, Guard, Verdict};
use crate::info::{CIPHER, Cipher, EntryInfo, ExactPath, Reason};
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
}

impl Quarantine {
    /// Opens the quarantine in `dir`, making the folder if it is not there,
    /// and deals with whatever an earlier run left unfinished.
    ///
    /// # Errors
    ///
    /// Fails if the folder cannot be made, locked or read.
    pub fn open(dir: impl Into<PathBuf>) -> Result<(Self, Vec<Recovered>), QuarantineError> {
        let dir = dir.into();
        // In full, so that what is printed later says where things are
        // whatever folder the program was started in.
        let dir = std::path::absolute(&dir)
            .map_err(failed(format!("cannot tell where {} is", dir.display())))?;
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
        let lock = lock
            .open(dir.join("lock"))
            .and_then(|file| {
                file.lock()?;
                Ok(file)
            })
            .map_err(failed(format!(
                "cannot lock the quarantine in {}",
                dir.display()
            )))?;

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
    use crate::info::{Stamp, Times, UnixMeta, WindowsMeta};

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
