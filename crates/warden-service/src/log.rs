//! The file that an installed service writes what it does to.
//!
//! A service in a terminal says there what it does. One that Windows
//! starts has no terminal, so it writes its lines to a file in a folder
//! of its own, which is closed to the users of the computer.
//!
//! The file has a size that it does not go past. When a line would take
//! it over, the file is put aside under a second name, in place of the
//! one that was put aside before, and a new file is begun. The two
//! together are never more than twice the limit, however long the
//! service runs and whatever its callers do to make it write. What is
//! lost that way is the oldest of it.
//!
//! A line is one line. What is written comes in part from outside, the
//! text of an error for one, and a line break in it would make a second
//! line that the service never wrote. Control characters are taken out
//! of every line, and a line that is too long is cut.
//!
//! The same file serves for lines that are data: the record of who
//! changed the service's settings is one line of JSON for each change.
//! Such a line is written as it is and through to the disk, and whoever
//! writes it sees to it that it is not longer than a line may be: one
//! that was cut is no JSON any more.
//!
//! Five things are different for a file of data, which is opened with
//! [`FileLog::open_for_data`]:
//!
//! - **Nothing is dropped to keep the size.** A log that cannot be put
//!   aside when it is full is emptied: the limit counts for more than
//!   old lines. Lines of data are the reason the file is there. If the
//!   file cannot be put aside, because another program holds the one
//!   before it, say, it goes on growing past its limit, the next line
//!   tries again, and [`FileLog::held`] says so for as long as it is so.
//! - **A line is written as it is, or not at all, and the one who wrote
//!   it is told which.** [`FileLog::entry`] refuses a text that would
//!   have to be cut or changed to be one line: a line of JSON that was
//!   cut is no JSON, and one that was written is not to be counted as
//!   written when it was not. It also says when the line is in the file
//!   and could not be written through to the disk.
//! - **A file that is there and that the service may not read is not
//!   written over, and not read back.** When the file is full, it is
//!   put in the place of the one before it. If the service is refused
//!   that one, it does not know what it would be destroying, and holds.
//!   If whoever opened the file found the one before it to be somebody
//!   else's and could not move it away
//!   ([`FileLog::leave_the_one_before_alone`]), it is not read back
//!   either, whether or not it could be: it is named as a file whose
//!   lines are missing.
//! - **What cannot be read back is said too.** [`FileLog::lines`] names
//!   a file that is there and could not be read, so that a list which
//!   lacks lines is not taken for a whole one.
//! - **A file that cannot be opened at this moment is tried again with
//!   every line.** Another program can hold a file for a moment, and a
//!   disk can be full for one. A log that cannot be opened is an error
//!   at once, because a service without its log does not start. A file
//!   of data is opened all the same, without its file:
//!   [`FileLog::not_opened`] says so, every line tries the file again,
//!   and a line that still cannot be written is refused like any other.
//!   Not so for a file that the program is refused, which is for
//!   whoever opens it to deal with.
//!
//! And for every file: one whose last line was cut off, by the end of
//! the program or by a write that failed halfway, gets a line break
//! before the next line, wherever the file is opened. The next line is
//! then whole and on a line of its own.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Longest line in bytes, not counting its time. What is longer is cut.
pub const MAX_LINE: usize = 2048;

/// What a line that was cut ends in.
pub const CUT: &str = " [cut]";

/// Longest line of data in bytes: what [`FileLog::entry`] takes. It is
/// the longest text that a line of the log would not cut.
pub const MAX_DATA_LINE: usize = MAX_LINE - CUT.len();

/// A log in a file, with a limit to its size.
#[derive(Debug)]
pub struct FileLog {
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    /// The file that is written to.
    path: PathBuf,
    /// Where it is put when it is full.
    aside: PathBuf,
    /// The open file. None if it could not be opened; the next line
    /// tries again.
    file: Option<File>,
    /// How many bytes the file has.
    bytes: u64,
    /// How many it may have.
    limit: u64,
    /// Whether the lines are data, which is not dropped to keep the
    /// size.
    data: bool,
    /// Why the file could not be put aside when it was full, if it
    /// could not: it is then longer than its limit.
    held: Option<String>,
    /// Why the file before this one is not this program's to read, if
    /// whoever opened the file found it so and could not move it away.
    /// It holds until that file is gone, or a log has put its own in
    /// its place.
    before_is_not_ours: Option<String>,
    /// Why a file of data could not be opened when it was to be, until
    /// a line has opened it.
    not_opened: Option<String>,
}

/// How a line of data got into its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entered {
    /// Written, and through to the disk.
    Through,
    /// Written, and not known to be on the disk, with why: it is in the
    /// file, and may not outlast the power going at this moment.
    NotThrough(String),
}

/// What [`FileLog::lines`] read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lines {
    /// The lines, oldest first.
    pub lines: Vec<String>,
    /// For each file that is there and could not be read: its name and
    /// why. The lines of such a file are missing above.
    pub unread: Vec<String>,
}

impl FileLog {
    /// Opens the log at `path`, which is added to if it is there. A file
    /// that is full is put aside as `path` with `.1` at its end.
    ///
    /// # Errors
    ///
    /// If the file can be neither made nor opened.
    pub fn open(path: &Path, limit: u64) -> io::Result<Self> {
        Self::open_as(path, limit, false)
    }

    /// Opens a file of lines that are data at `path`: see the top of
    /// this file for what is different about it.
    ///
    /// # Errors
    ///
    /// If the program is refused the file. A file that can be neither
    /// made nor opened for another reason is no error here: see
    /// [`not_opened`](Self::not_opened).
    pub fn open_for_data(path: &Path, limit: u64) -> io::Result<Self> {
        Self::open_as(path, limit, true)
    }

    fn open_as(path: &Path, limit: u64, data: bool) -> io::Result<Self> {
        let (file, bytes, not_opened) = match at_the_start_of_a_line(path, data) {
            Ok((file, bytes)) => (Some(file), bytes, None),
            // Lines of data, and a reason that may be gone with the
            // next line: the file is tried again then.
            Err(error) if data && error.kind() != io::ErrorKind::PermissionDenied => {
                (None, 0, Some(error.to_string()))
            }
            Err(error) => return Err(error),
        };
        let mut aside = path.as_os_str().to_owned();
        aside.push(".1");
        Ok(Self {
            inner: Mutex::new(Inner {
                path: path.to_path_buf(),
                aside: PathBuf::from(aside),
                file,
                bytes,
                limit,
                data,
                held: None,
                before_is_not_ours: None,
                not_opened,
            }),
        })
    }

    /// Why a file of data could not be opened, if it has not been
    /// opened since: when it was to be opened first, or at the last
    /// line that tried. Its lines are refused until one opens it.
    ///
    /// If a later try is refused the file, which is no reason of the
    /// moment, this goes on saying that the file was not opened, with
    /// that refusal as the reason. Nothing more is done about the file
    /// in this run: whoever opens it at the next start deals with it.
    #[must_use]
    pub fn not_opened(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .not_opened
            .clone()
    }

    /// Says that the file before this one, the one with `.1` at its
    /// end, is somebody else's, with why: it did not pass the look of
    /// whoever opened this file, and could not be moved away. From here
    /// on it is not read back. A log puts its next full file in its
    /// place; a file of data holds instead of doing that. If the file
    /// is gone when it is next looked for, this is over.
    pub fn leave_the_one_before_alone(&self, why: &str) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .before_is_not_ours = Some(why.to_owned());
    }

    /// Why a file of data that is full was not put in the place of the
    /// one before it, if that is so at this moment: it is longer than
    /// its limit, and nothing was dropped from it.
    #[must_use]
    pub fn held(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .held
            .clone()
    }

    /// Writes one line, with the time in front of it.
    ///
    /// Nothing comes back: a service that cannot write to its log has
    /// nowhere to say so, and goes on.
    pub fn line(&self, text: &str) {
        self.line_at(OffsetDateTime::now_utc(), text);
    }

    /// Writes one line as it is, without a time in front of it, and
    /// through to the disk: for a file whose lines are data and say
    /// their own time.
    ///
    /// The text is written only if it is one line as it stands: no
    /// longer than a line may be, and without a character that would
    /// have to be taken out. This is the one place that decides that.
    /// Whoever writes lines of data shortens what can be long before
    /// the line is made, and learns here if that was not enough.
    ///
    /// # Errors
    ///
    /// If the line was not written. Unlike a line of the log, a line of
    /// data that is missing is something that the caller has to know
    /// and say.
    pub fn entry(&self, text: &str) -> io::Result<Entered> {
        if one_line(text) != text {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "it does not fit a line of the file as it is",
            ));
        }
        let line = format!("{text}\n");
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !inner.write(&line) {
            return Err(io::Error::other(match &inner.not_opened {
                Some(why) => {
                    format!("the line could not be written: the file cannot be opened ({why})")
                }
                None => "the line could not be written".to_owned(),
            }));
        }
        Ok(match inner.file.as_ref().map(File::sync_data) {
            Some(Ok(())) => Entered::Through,
            Some(Err(error)) => Entered::NotThrough(error.to_string()),
            None => Entered::NotThrough("the file is not open any more".to_owned()),
        })
    }

    /// The lines that are there, oldest first: those of the file that
    /// was put aside, and then those of the file. A file that is not
    /// there has none. One that is there and cannot be read is named in
    /// what comes back, with why.
    #[must_use]
    pub fn lines(&self) -> Lines {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut read = Lines::default();
        // The one before this file, if it is somebody else's: named,
        // and not read, even if it could be.
        let not_ours = inner.still_not_ours();
        if let Some(why) = &not_ours {
            read.unread.push(format!(
                "{}: {why}",
                inner.aside.file_name().map_or_else(
                    || inner.aside.to_string_lossy(),
                    |name| name.to_string_lossy()
                )
            ));
        }
        for file in [&inner.aside, &inner.path] {
            if not_ours.is_some() && *file == inner.aside {
                continue;
            }
            match fs::read(file) {
                Ok(bytes) => read
                    .lines
                    .extend(String::from_utf8_lossy(&bytes).lines().map(str::to_owned)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => read.unread.push(format!(
                    "{}: {error}",
                    file.file_name()
                        .map_or_else(|| file.to_string_lossy(), |name| name.to_string_lossy())
                )),
            }
        }
        read
    }

    /// [`line`](Self::line) with the time given.
    fn line_at(&self, when: OffsetDateTime, text: &str) {
        let when = when
            .replace_nanosecond(0)
            .ok()
            .and_then(|when| when.format(&Rfc3339).ok())
            .unwrap_or_else(|| "at an unknown time".to_owned());
        let line = format!("{when} {}\n", one_line(text));
        // What the lock guards is a file and a count that is corrected
        // whenever the file is opened.
        let _ = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(&line);
    }
}

impl Inner {
    /// Why the file before this one is not this program's, if that was
    /// said and the file is still there.
    fn still_not_ours(&mut self) -> Option<String> {
        if self.before_is_not_ours.is_some()
            && let Err(error) = fs::symlink_metadata(&self.aside)
            && error.kind() == io::ErrorKind::NotFound
        {
            self.before_is_not_ours = None;
        }
        self.before_is_not_ours.clone()
    }

    /// Writes `line`, and says whether all of it went to the file.
    fn write(&mut self, line: &str) -> bool {
        let more = line.len() as u64;
        // A file with nothing in it takes its first line whatever the
        // limit says: putting it aside would not make room.
        if self.bytes > 0 && self.bytes.saturating_add(more) > self.limit {
            self.begin_anew();
        }
        // Opened again after a write that failed: how much of that line
        // is in the file is not known, so the file is asked how long it
        // is, and a line that was cut off is closed before the next.
        if self.file.is_none() {
            match at_the_start_of_a_line(&self.path, self.data) {
                Ok((file, bytes)) => {
                    self.bytes = bytes;
                    self.file = Some(file);
                    self.not_opened = None;
                }
                // Still not, for a file that was never opened: the
                // reason is the newest one.
                Err(error) if self.not_opened.is_some() => {
                    self.not_opened = Some(error.to_string());
                }
                Err(_) => {}
            }
        }
        match &mut self.file {
            Some(file) => match file.write_all(line.as_bytes()) {
                Ok(()) => {
                    self.bytes = self.bytes.saturating_add(more);
                    true
                }
                Err(_) => {
                    // How much of the line is in the file is not known.
                    // The next line asks the file how long it is.
                    self.file = None;
                    false
                }
            },
            None => false,
        }
    }

    /// Puts the file aside and begins a new one.
    fn begin_anew(&mut self) {
        // Closed first: Windows does not rename a file that is open.
        self.file = None;
        // Lines of data that are not the service's, or that it may not
        // read, are not written over. Nothing else stops that: on Unix,
        // putting a file in another's place asks nothing of the one
        // that goes, and on CI's Windows the service put a log of its
        // own in the place of one that refused it everything.
        if self.data {
            if let Some(why) = self.still_not_ours() {
                self.held = Some(format!("it is not the service's to write over: {why}"));
                return;
            }
            if let Err(error) = File::open(&self.aside)
                && error.kind() == io::ErrorKind::PermissionDenied
            {
                self.held = Some(format!(
                    "the service may not open it, and does not write over what it cannot \
                     read: {error}"
                ));
                return;
            }
        }
        match put_in_place(&self.path, &self.aside) {
            Ok(()) => {
                self.held = None;
                self.bytes = 0;
                // What is there now is this program's own.
                self.before_is_not_ours = None;
            }
            // Lines of data are not dropped: the file stays as it is
            // and is added to, past its limit, and the next line tries
            // again. The write that follows opens it and asks it how
            // long it is.
            Err(error) if self.data => self.held = Some(error.to_string()),
            // A log keeps its limit all the same: what cannot be put
            // aside is emptied.
            Err(_) => {
                let _ = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&self.path);
                self.bytes = 0;
            }
        }
    }
}

fn append_to(path: &Path) -> io::Result<File> {
    OpenOptions::new().append(true).create(true).open(path)
}

/// Puts the file at `new` in the place of the one at `old`, which goes.
///
/// On Windows a rename does not replace a file that is marked
/// read-only. The mark is taken off first, where the program may do
/// that, which asks for a right on that file. Where it may not, the
/// rename is tried all the same and comes back with what the system
/// says.
pub(crate) fn put_in_place(new: &Path, old: &Path) -> io::Result<()> {
    not_read_only(old);
    fs::rename(new, old)
}

/// Takes the mark "read-only" off the file at `path`, if it has the
/// mark and the program may. On Windows the mark keeps a file from
/// being written to and from being replaced, also for one who has
/// every right to the file. Elsewhere there is no such mark: what may
/// be done to a file is in its access rights and its folder's, and
/// those are not touched here.
#[cfg(windows)]
pub(crate) fn not_read_only(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    let mut permissions = metadata.permissions();
    if permissions.readonly() {
        // On Windows this is the one mark, and nothing about who may
        // write: the lint is about Unix, where it would be.
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        let _ = fs::set_permissions(path, permissions);
    }
}

/// See the Windows side of this: there is no such mark here.
#[cfg(not(windows))]
pub(crate) fn not_read_only(_path: &Path) {}

/// Opens the file at `path` to add to it, and makes sure that what is
/// added begins a line: a last line without its end is one that a write
/// was cut off in, and it is closed here. Returns the file and how many
/// bytes it has.
///
/// For a log, a file that cannot be read to find out how it ends, or
/// whose line cannot be closed, is written to all the same. For lines
/// of data that is an error: the next line could stick to half a line
/// and be counted as written.
pub(crate) fn at_the_start_of_a_line(path: &Path, data: bool) -> io::Result<(File, u64)> {
    let mut file = append_to(path)?;
    let mut bytes = file.metadata()?.len();
    if bytes == 0 {
        return Ok((file, bytes));
    }
    let closed = match ends_with_a_line_break(path) {
        Ok(closed) => closed,
        Err(error) if data => return Err(error),
        Err(_) => true,
    };
    if !closed {
        match file.write_all(b"\n") {
            Ok(()) => bytes += 1,
            Err(error) if data => return Err(error),
            Err(_) => {}
        }
    }
    Ok((file, bytes))
}

/// Whether the last byte of the file at `path` ends a line.
fn ends_with_a_line_break(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0_u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

/// `text` as one line of at most [`MAX_LINE`] bytes: without control
/// characters and without the two characters that end a line or a
/// paragraph in Unicode.
fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len().min(MAX_LINE));
    for c in text.chars() {
        if line.len() + c.len_utf8() > MAX_DATA_LINE {
            line.push_str(CUT);
            return line;
        }
        line.push(if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            ' '
        } else {
            c
        });
    }
    line
}

/// For the tests of this crate: something that keeps a file from being
/// opened for a reason that is no refusal, until it is dropped.
#[cfg(test)]
pub(crate) mod held {
    use std::fs;
    use std::path::Path;
    #[cfg(not(windows))]
    use std::path::PathBuf;

    /// On Windows the file itself, opened so that nobody else may open
    /// it, as a program does that wants a file to itself for a moment.
    /// Elsewhere there is no such opening, and a folder where the file
    /// is to be does the same to whoever wants to open the file. On
    /// Windows a folder there would be a refusal.
    pub(crate) struct Held {
        #[cfg(windows)]
        _file: fs::File,
        #[cfg(not(windows))]
        folder: PathBuf,
    }

    impl Held {
        /// Holds the file at `path`, which need not be there.
        pub(crate) fn at(path: &Path) -> Self {
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                Self {
                    _file: fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .share_mode(0)
                        .open(path)
                        .unwrap(),
                }
            }
            #[cfg(not(windows))]
            {
                fs::create_dir(path).unwrap();
                Self {
                    folder: path.to_path_buf(),
                }
            }
        }
    }

    #[cfg(not(windows))]
    impl Drop for Held {
        fn drop(&mut self) {
            let _ = fs::remove_dir(&self.folder);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::held::Held;
    use super::*;

    /// 2026-12-22, 07:11:05 and three quarters of a second, in UTC.
    fn when() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_797_923_465).unwrap()
            + time::Duration::milliseconds(750)
    }

    #[test]
    fn a_line_has_its_time_in_front_and_stays_one_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        let log = FileLog::open(&path, 1024).unwrap();
        // What a caller could get into an error's text to make the log
        // say something that the service did not.
        log.line_at(
            when(),
            "scan 3: not run: no\r\n2026-12-22T07:11:06Z scan 4: finished\u{2028}x\0y",
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "2026-12-22T07:11:05Z scan 3: not run: no  2026-12-22T07:11:06Z scan 4: finished x y\n"
        );
    }

    #[test]
    fn a_log_that_is_there_is_added_to() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        FileLog::open(&path, 1024).unwrap().line_at(when(), "first");
        FileLog::open(&path, 1024)
            .unwrap()
            .line_at(when(), "second");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "2026-12-22T07:11:05Z first\n2026-12-22T07:11:05Z second\n"
        );
    }

    #[test]
    fn the_file_and_the_one_put_aside_never_pass_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        let aside = dir.path().join("service.log.1");
        let limit = 300;
        let log = FileLog::open(&path, limit).unwrap();
        for number in 0..200 {
            log.line_at(when(), &format!("line {number:03}"));
            assert!(fs::metadata(&path).unwrap().len() <= limit);
            if let Ok(aside) = fs::metadata(&aside) {
                assert!(aside.len() <= limit);
            }
        }
        // The newest lines are there, in their order across the two
        // files, and the oldest are gone.
        let kept = format!(
            "{}{}",
            fs::read_to_string(&aside).unwrap(),
            fs::read_to_string(&path).unwrap()
        );
        assert!(kept.ends_with("line 198\n2026-12-22T07:11:05Z line 199\n"));
        assert!(!kept.contains("line 000"));
        let numbers: Vec<&str> = kept
            .lines()
            .map(|line| line.rsplit(' ').next().unwrap())
            .collect();
        let mut sorted = numbers.clone();
        sorted.sort_unstable();
        assert_eq!(numbers, sorted);
        // And nothing else was left in the folder.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn a_log_that_was_full_before_is_put_aside_by_the_next_run() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        fs::write(&path, format!("{}\n", "x".repeat(499))).unwrap();
        let log = FileLog::open(&path, 300).unwrap();
        log.line_at(when(), "after a restart");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "2026-12-22T07:11:05Z after a restart\n"
        );
        assert_eq!(
            fs::metadata(dir.path().join("service.log.1"))
                .unwrap()
                .len(),
            500
        );
    }

    #[test]
    fn a_line_that_is_too_long_is_cut_between_two_characters() {
        let long = "ä".repeat(MAX_LINE);
        let line = one_line(&long);
        assert!(line.len() <= MAX_LINE);
        assert!(line.ends_with(CUT));
        assert!(line.starts_with("ää"));
        // One that fits is left as it is.
        assert_eq!(one_line("as it is"), "as it is");
    }

    #[test]
    fn a_line_of_data_is_written_as_it_is_and_read_back_in_its_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changes.jsonl");
        let limit = 120;
        let log = FileLog::open(&path, limit).unwrap();
        assert_eq!(log.lines(), Lines::default());
        for number in 0..7 {
            assert_eq!(
                log.entry(&format!("{{\"change\":{number},\"note\":\"as it is\"}}"))
                    .unwrap(),
                Entered::Through
            );
        }
        // No time in front, and the text as it was.
        let file = fs::read_to_string(&path).unwrap();
        assert!(file.ends_with("{\"change\":6,\"note\":\"as it is\"}\n"));
        // What is read back is the file that was put aside and then the
        // file, so the newest is last. The oldest went with the file
        // that was put aside before.
        let lines = log.lines().lines;
        let numbers: Vec<u64> = lines
            .iter()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line).unwrap()["change"]
                    .as_u64()
                    .unwrap()
            })
            .collect();
        assert_eq!(numbers.last(), Some(&6));
        assert!(numbers.len() < 7, "nothing was put aside: {numbers:?}");
        assert!(
            numbers.windows(2).all(|pair| pair[0] + 1 == pair[1]),
            "{numbers:?}"
        );
        // And another program that opens the file reads the same.
        assert_eq!(FileLog::open(&path, limit).unwrap().lines().lines, lines);
    }

    #[test]
    fn a_line_of_data_is_written_as_it_is_or_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changes.jsonl");
        let log = FileLog::open_for_data(&path, 1024 * 1024).unwrap();
        // The longest text that is one line as it stands, and the first
        // lengths that are not: a line of the log would be cut there,
        // and a line of JSON that was cut is no JSON.
        let longest = MAX_DATA_LINE;
        assert_eq!(longest, 2042);
        let text = |length: usize| "x".repeat(length);
        log.entry(&text(longest)).unwrap();
        for too_long in [longest + 1, MAX_LINE - 1, MAX_LINE, MAX_LINE + 1, 100_000] {
            let refused = log.entry(&text(too_long)).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{too_long}");
        }
        // Nor a text that is more than one line, or that has a
        // character which a line of the log would lose.
        for changed in ["two\nlines", "a\u{2028}b", "a\0b", "tab\there"] {
            assert!(log.entry(changed).is_err(), "{changed:?}");
        }
        // What was refused is not in the file: not whole, not in part.
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!("{}\n", text(longest))
        );
        // A line of the log with the same text is cut, as before.
        let log = FileLog::open(&dir.path().join("service.log"), 1024 * 1024).unwrap();
        log.line_at(when(), &text(MAX_LINE));
        assert!(
            fs::read_to_string(dir.path().join("service.log"))
                .unwrap()
                .ends_with(" [cut]\n")
        );
    }

    #[test]
    fn a_last_line_that_was_cut_off_does_not_take_the_next_one_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changes.jsonl");
        // As the end of the program in the middle of a write leaves it.
        fs::write(&path, "{\"change\":1}\n{\"chan").unwrap();
        let log = FileLog::open(&path, 1024).unwrap();
        log.entry("{\"change\":3}").unwrap();
        assert_eq!(
            log.lines().lines,
            ["{\"change\":1}", "{\"chan", "{\"change\":3}"]
        );
        // The count of bytes has the line break in it: the limit holds.
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            "{\"change\":1}\n{\"chan\n{\"change\":3}\n".len() as u64
        );
        // A file that ends as it should gets nothing added.
        drop(log);
        let before = fs::read(&path).unwrap();
        drop(FileLog::open(&path, 1024).unwrap());
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_line_that_was_cut_off_in_the_middle_of_a_run_does_not_take_the_next_one_with_it() {
        // A write that fails halfway, as on a disk that is full, leaves
        // half a line, and the file is opened again for the next one.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changes.jsonl");
        let log = FileLog::open_for_data(&path, 1024).unwrap();
        log.entry("{\"change\":1}").unwrap();
        {
            let mut inner = log.inner.lock().unwrap();
            inner.file.as_mut().unwrap().write_all(b"{\"chan").unwrap();
            // What `write` does when a write fails.
            inner.file = None;
        }
        log.entry("{\"change\":3}").unwrap();
        assert_eq!(
            log.lines().lines,
            ["{\"change\":1}", "{\"chan", "{\"change\":3}"]
        );
        // And the count of bytes is the file's own.
        assert_eq!(
            log.inner.lock().unwrap().bytes,
            fs::metadata(&path).unwrap().len()
        );
    }

    #[test]
    fn lines_of_data_are_not_dropped_when_the_file_cannot_be_put_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changes.jsonl");
        // A folder with something in it where the file before this one
        // goes: a rename over it fails on every system. It stands in
        // for a file that another program holds.
        let aside = dir.path().join("changes.jsonl.1");
        fs::create_dir(&aside).unwrap();
        fs::write(aside.join("in the way"), "").unwrap();

        let limit = 60;
        let data = FileLog::open_for_data(&path, limit).unwrap();
        assert_eq!(data.held(), None);
        for number in 0..10 {
            data.entry(&format!("{{\"change\":{number}}}")).unwrap();
        }
        // Every line is there, the file is longer than its limit, and
        // that is said, with why.
        let read = data.lines();
        assert_eq!(read.lines.len(), 10, "{read:?}");
        assert!(fs::metadata(&path).unwrap().len() > limit);
        assert!(data.held().is_some());
        // The folder in the way is not a file to read lines from, and
        // is named as that and not passed over.
        assert_eq!(read.unread.len(), 1, "{read:?}");
        assert!(read.unread[0].starts_with("changes.jsonl.1: "), "{read:?}");

        // Once the way is clear, the next line puts the file aside,
        // whole, and nothing is held any more.
        fs::remove_file(aside.join("in the way")).unwrap();
        fs::remove_dir(&aside).unwrap();
        data.entry("{\"change\":10}").unwrap();
        assert_eq!(data.held(), None);
        let read = data.lines();
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(read.lines.len(), 11);
        assert_eq!(fs::read_to_string(&aside).unwrap().lines().count(), 10);

        // A log in the same place keeps its limit and loses its lines.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        let aside = dir.path().join("service.log.1");
        fs::create_dir(&aside).unwrap();
        fs::write(aside.join("in the way"), "").unwrap();
        let log = FileLog::open(&path, limit).unwrap();
        for number in 0..10 {
            log.line_at(when(), &format!("line {number}"));
            assert!(fs::metadata(&path).unwrap().len() <= limit);
        }
        assert_eq!(log.held(), None);
        let left = fs::read_to_string(&path).unwrap();
        assert!(left.ends_with(" line 9\n"), "{left}");
        assert!(left.lines().count() <= 2, "{left}");
    }

    #[test]
    fn a_file_before_this_one_that_is_somebody_elses_is_neither_read_nor_written_over() {
        // Lines of data. The file before this one is there, well formed
        // and readable, and whoever opened this file found that it is
        // not the service's.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changes.jsonl");
        let aside = dir.path().join("changes.jsonl.1");
        let theirs = "{\"change\":\"not the service's\"}\n";
        fs::write(&aside, theirs).unwrap();
        let limit = 60;
        let data = FileLog::open_for_data(&path, limit).unwrap();
        data.leave_the_one_before_alone("it is somebody else's");

        // Not read back, though it could be, and named as missing.
        data.entry("{\"change\":0}").unwrap();
        let read = data.lines();
        assert_eq!(read.lines, ["{\"change\":0}"]);
        assert_eq!(read.unread, ["changes.jsonl.1: it is somebody else's"]);
        // Not written over when the file is full: the file grows, and
        // says why.
        for number in 1..10 {
            data.entry(&format!("{{\"change\":{number}}}")).unwrap();
        }
        assert_eq!(fs::read_to_string(&aside).unwrap(), theirs);
        assert!(fs::metadata(&path).unwrap().len() > limit);
        assert_eq!(
            data.held().as_deref(),
            Some("it is not the service's to write over: it is somebody else's")
        );
        assert_eq!(data.lines().lines.len(), 10);

        // Once somebody has removed it, the next line puts the file in
        // its place, and that one is the service's own and is read.
        fs::remove_file(&aside).unwrap();
        assert_eq!(data.lines().unread, Vec::<String>::new());
        data.entry("{\"change\":10}").unwrap();
        assert_eq!(data.held(), None);
        let read = data.lines();
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(read.lines.len(), 11);
        assert_eq!(fs::read_to_string(&aside).unwrap().lines().count(), 10);

        // A log puts its own file in that place when it is full. Until
        // then the file is not read back, and after that it is the
        // log's.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        let aside = dir.path().join("service.log.1");
        fs::write(&aside, "a line that is not the service's\n").unwrap();
        let log = FileLog::open(&path, limit).unwrap();
        log.leave_the_one_before_alone("it is somebody else's");
        log.line_at(when(), "first");
        let read = log.lines();
        assert_eq!(read.lines, ["2026-12-22T07:11:05Z first"]);
        assert_eq!(read.unread, ["service.log.1: it is somebody else's"]);
        assert_eq!(
            fs::read_to_string(&aside).unwrap(),
            "a line that is not the service's\n"
        );
        for number in 0..10 {
            log.line_at(when(), &format!("line {number}"));
        }
        let read = log.lines();
        assert_eq!(read.unread, Vec::<String>::new());
        assert!(
            !fs::read_to_string(&aside)
                .unwrap()
                .contains("not the service's")
        );
        assert!(read.lines.last().unwrap().ends_with(" line 9"));
    }

    #[test]
    fn a_file_that_cannot_be_made_is_an_error_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let nowhere = dir.path().join("not-there").join("service.log");
        assert!(FileLog::open(&nowhere, 1024).is_err());
    }

    /// On Windows a rename does not replace a file that is marked
    /// read-only, and the mark is taken off first.
    #[cfg(windows)]
    #[test]
    fn a_file_that_is_marked_read_only_is_replaced_all_the_same() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("settings.json");
        let new = dir.path().join("settings.json.new");
        fs::write(&old, "old").unwrap();
        fs::write(&new, "new").unwrap();
        let mut marked = fs::metadata(&old).unwrap().permissions();
        marked.set_readonly(true);
        fs::set_permissions(&old, marked).unwrap();

        put_in_place(&new, &old).unwrap();
        assert_eq!(fs::read_to_string(&old).unwrap(), "new");
        assert!(!new.exists());

        // And a log that is full takes the place of the one before it
        // when that one is marked.
        let path = dir.path().join("service.log");
        let aside = dir.path().join("service.log.1");
        fs::write(&aside, "marked\n").unwrap();
        let mut marked = fs::metadata(&aside).unwrap().permissions();
        marked.set_readonly(true);
        fs::set_permissions(&aside, marked).unwrap();
        let log = FileLog::open(&path, 60).unwrap();
        for number in 0..10 {
            log.line_at(when(), &format!("line {number}"));
        }
        assert!(!fs::read_to_string(&aside).unwrap().contains("marked"));
    }

    /// A refusal is not a reason of the moment: a file of data that the
    /// program may not write to is an error for whoever opens it, who
    /// knows what the file is and what may be done about it.
    #[cfg(windows)]
    #[test]
    fn a_file_of_data_that_the_program_is_refused_is_an_error_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changes.jsonl");
        fs::write(&path, "{\"change\":0}\n").unwrap();
        let mut marked = fs::metadata(&path).unwrap().permissions();
        marked.set_readonly(true);
        fs::set_permissions(&path, marked).unwrap();

        let refused = match FileLog::open_for_data(&path, 1024) {
            Err(refused) => refused,
            Ok(_) => panic!("opened"),
        };
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
        // With the mark off it is opened and added to.
        not_read_only(&path);
        let data = FileLog::open_for_data(&path, 1024).unwrap();
        assert_eq!(data.not_opened(), None);
        data.entry("{\"change\":1}").unwrap();
        assert_eq!(data.lines().lines.len(), 2);
    }

    #[test]
    fn a_file_of_data_that_cannot_be_opened_at_this_moment_is_tried_with_every_line() {
        // Another program holds the file when it is to be opened. That
        // is no error for a file of data and no refusal: there are no
        // lines until the other program lets go, and then the next line
        // is written.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changes.jsonl");
        let holder = Held::at(&path);
        let data = FileLog::open_for_data(&path, 1024).unwrap();
        assert!(data.not_opened().is_some());
        let refused = data.entry("{\"change\":0}").unwrap_err();
        assert!(
            refused
                .to_string()
                .starts_with("the line could not be written: the file cannot be opened ("),
            "{refused}"
        );
        assert!(data.entry("{\"change\":1}").is_err());
        assert!(data.not_opened().is_some());
        // What cannot be opened cannot be read back, and that is said.
        let read = data.lines();
        assert_eq!(read.lines, Vec::<String>::new());
        assert_eq!(read.unread.len(), 1, "{read:?}");

        drop(holder);
        assert_eq!(data.entry("{\"change\":2}").unwrap(), Entered::Through);
        assert_eq!(data.not_opened(), None);
        assert_eq!(data.lines().lines, ["{\"change\":2}"]);

        // A log is not opened like that: a service without its log
        // does not start.
        let path = dir.path().join("service.log");
        let _holder = Held::at(&path);
        assert!(FileLog::open(&path, 1024).is_err());
    }
}
