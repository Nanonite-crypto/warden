//! The journal: a note of what is about to be done, written before it is
//! done.
//!
//! Quarantining a file is three steps that cannot happen at once: the copy
//! is written, the copy gets its final name, the original is removed.
//! Restoring is the same three in the other direction. If the machine goes
//! down in between, the note is what tells the next start what was going
//! on. It does not record how far things got: that is read off the disk,
//! where it cannot disagree with the facts.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::info::ExactPath;

/// A path as a note holds it: as text, and exactly where text is not enough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NotedPath {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact: Option<ExactPath>,
}

impl NotedPath {
    pub(crate) fn of(path: &Path) -> Self {
        Self {
            text: path.to_string_lossy().into_owned(),
            exact: ExactPath::needed_for(path),
        }
    }

    pub(crate) fn to_path(&self) -> Option<PathBuf> {
        match &self.exact {
            Some(exact) => exact.to_path(),
            None => Some(PathBuf::from(&self.text)),
        }
    }
}

/// What was about to be done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub(crate) enum Note {
    /// A file was being moved into the quarantine.
    Add { id: String, original: NotedPath },
    /// A file that was handed over open was being moved into the
    /// quarantine. What is cut off here is never settled by going to
    /// where the file was: whoever handed it over had rights that the
    /// program which opens the quarantine next may not have, or has
    /// rights itself that the file's place must not be touched with.
    AddHanded { id: String, original: NotedPath },
    /// An entry was being put back.
    Restore {
        id: String,
        target: NotedPath,
        /// The temporary name the file has until it is complete.
        partial: NotedPath,
    },
    /// An entry was being put back by somebody who holds the folder
    /// that the file goes into, open. What is cut off here is not
    /// settled by going to that folder, for the reasons of
    /// [`AddHanded`](Self::AddHanded).
    RestoreHanded {
        id: String,
        /// Where the file was being put, as whoever put it back said
        /// it.
        target: String,
        /// The name that the file has in the folder of that place
        /// until it is complete: one that nobody could know
        /// beforehand.
        moment: String,
        /// What whoever put it back keeps about the place in a form
        /// of its own.
        #[serde(default)]
        place: String,
    },
}

impl Note {
    pub(crate) fn id(&self) -> &str {
        match self {
            Self::Add { id, .. }
            | Self::AddHanded { id, .. }
            | Self::Restore { id, .. }
            | Self::RestoreHanded { id, .. } => id,
        }
    }
}

/// Where the note for an entry lies.
pub(crate) fn path_for(journal: &Path, id: &str) -> PathBuf {
    journal.join(format!("{id}.json"))
}

/// Writes a note and makes sure it is on disk before anything it speaks of
/// is touched.
/// Creates a file of the quarantine: one that must not be there yet, and
/// that, where the system has permission bits, only its owner can read. The
/// folder keeps others out already; this is for the day the file is copied
/// somewhere else.
pub(crate) fn create_new_private(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

pub(crate) fn write(journal: &Path, note: &Note) -> io::Result<()> {
    let path = path_for(journal, note.id());
    let text = serde_json::to_vec_pretty(note).map_err(io::Error::other)?;
    let mut file = create_new_private(&path)?;
    file.write_all(&text)?;
    file.sync_all()?;
    sync_dir(journal);
    Ok(())
}

/// Removes the note for an entry. That there is none is not an error.
pub(crate) fn remove(journal: &Path, id: &str) -> io::Result<()> {
    match fs::remove_file(path_for(journal, id)) {
        Ok(()) => {
            sync_dir(journal);
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Every note that is there, with the file it was read from. A note that
/// cannot be read comes back as `None`: it was being written when the
/// machine went down, so nothing it speaks of had been touched yet.
pub(crate) fn read_all(journal: &Path) -> io::Result<Vec<(PathBuf, Option<Note>)>> {
    let mut notes = Vec::new();
    for entry in fs::read_dir(journal)? {
        let path = entry?.path();
        let note = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        notes.push((path, note));
    }
    notes.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(notes)
}

/// Makes a change to a folder's list of names durable: a new name, a
/// rename, a removal. Without it a file can be on disk in full and still
/// have no name after a power cut.
///
/// Windows has no call for a folder. Its file systems keep a log of
/// their own, which puts what was done on one disk in an order, and
/// that is enough wherever one disk is all that is in play. Where two
/// are, it is not: see [`name_written_through`].
pub(crate) fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(dir) = File::open(dir) {
        // Best effort: a file system that cannot do this still works.
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Has the system write through the name that the file at `named` has
/// just been given, with what was done before it on the same disk.
/// After this a power cut leaves the file under that name.
///
/// It is for the one moment at which two disks have to be put in an
/// order. A copy in the quarantine has to be on its disk, under its
/// name, before the file that it is a copy of goes from another disk;
/// and a file that is put back has to be on its disk, under its name,
/// before the entry goes from the quarantine's. On one disk the file
/// system keeps the order of what was done. Between two disks there is
/// none: each writes its own log when it sees fit, and after a power
/// cut the later step can be on its disk and the earlier one not.
///
/// On Unix the folder that holds the name is written through. On
/// Windows there is no call for a folder: the file is flushed, through
/// `open` if whoever asks still holds it open for writing and through
/// an opening of its own if not, which has the file system write its
/// log up to this moment, and the rename is in the log. A review read
/// the image of an NTFS disk right after each call: after the rename
/// alone the copy was under its old name, and after a flush of the
/// file behind the rename under its new one.
///
/// # Errors
///
/// If the system could not write it through. Then the name can be lost
/// at a power cut, and whoever asked must not go on to what depends on
/// it. A file system on Unix that has no such call for a folder is not
/// an error: there is nothing more that it could be asked.
pub(crate) fn name_written_through(named: &Path, open: Option<&File>) -> io::Result<()> {
    #[cfg(unix)]
    {
        let _ = open;
        let folder = named
            .parent()
            .filter(|folder| !folder.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match File::open(folder)?.sync_all() {
            // The file system has no call for writing a folder through.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            other => other,
        }
    }
    #[cfg(not(unix))]
    {
        match open {
            Some(open) => open.sync_all(),
            // Flushing takes the right to write.
            None => fs::OpenOptions::new().write(true).open(named)?.sync_all(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_note_can_be_written_read_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let note = Note::Add {
            id: "00aa".to_owned(),
            original: NotedPath::of(Path::new("/somewhere/a file")),
        };
        write(dir.path(), &note).unwrap();
        // A second note for the same entry would mean two operations on it
        // at once.
        assert_eq!(
            write(dir.path(), &note).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );

        let read = read_all(dir.path()).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].1.as_ref(), Some(&note));
        assert_eq!(read[0].0, path_for(dir.path(), "00aa"));

        remove(dir.path(), "00aa").unwrap();
        remove(dir.path(), "00aa").unwrap();
        assert!(read_all(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn a_note_that_was_cut_short_is_told_apart_from_a_whole_one() {
        let dir = tempfile::tempdir().unwrap();
        let whole = Note::Restore {
            id: "00bb".to_owned(),
            target: NotedPath::of(Path::new("/somewhere/back")),
            partial: NotedPath::of(Path::new("/somewhere/.warden-restore-00bb")),
        };
        write(dir.path(), &whole).unwrap();
        fs::write(path_for(dir.path(), "00cc"), b"{\"operation\": \"ad").unwrap();
        fs::write(path_for(dir.path(), "00dd"), b"").unwrap();

        let read = read_all(dir.path()).unwrap();
        assert_eq!(read.len(), 3);
        assert_eq!(read[0].1.as_ref(), Some(&whole));
        assert_eq!(read[1].1, None);
        assert_eq!(read[2].1, None);
    }

    #[test]
    fn the_note_is_plain_json() {
        let note = Note::Add {
            id: "00aa".to_owned(),
            original: NotedPath::of(Path::new("/somewhere/a file")),
        };
        let json: serde_json::Value = serde_json::to_value(&note).unwrap();
        assert_eq!(json["operation"], "add");
        assert_eq!(json["original"]["text"], "/somewhere/a file");
        assert!(json["original"].get("exact").is_none());
    }
}
