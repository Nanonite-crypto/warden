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
//! Three things are different for a file of data, which is opened with
//! [`FileLog::open_for_data`]:
//!
//! - **Nothing is dropped to keep the size.** A log that cannot be put
//!   aside when it is full is emptied: the limit counts for more than
//!   old lines. Lines of data are the reason the file is there. If the
//!   file cannot be put aside, because another program holds the one
//!   before it, say, it goes on growing past its limit, the next line
//!   tries again, and [`FileLog::held`] says so for as long as it is so.
//! - **A line that was not written is said to the one who wrote it**:
//!   [`FileLog::entry`] returns an error.
//! - **What cannot be read back is said too.** [`FileLog::lines`] names
//!   a file that is there and could not be read, so that a list which
//!   lacks lines is not taken for a whole one.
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
const CUT: &str = " [cut]";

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
    /// If the file can be neither made nor opened.
    pub fn open_for_data(path: &Path, limit: u64) -> io::Result<Self> {
        Self::open_as(path, limit, true)
    }

    fn open_as(path: &Path, limit: u64, data: bool) -> io::Result<Self> {
        let (file, bytes) = at_the_start_of_a_line(path)?;
        let mut aside = path.as_os_str().to_owned();
        aside.push(".1");
        Ok(Self {
            inner: Mutex::new(Inner {
                path: path.to_path_buf(),
                aside: PathBuf::from(aside),
                file: Some(file),
                bytes,
                limit,
                data,
                held: None,
            }),
        })
    }

    /// Why a file of data that is full could not be put aside, if that
    /// is so at this moment: it is longer than its limit, and nothing
    /// was dropped from it.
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
    /// their own time. It is one line and no longer than any other, as
    /// [`line`](Self::line) has it, so a text that is longer than
    /// [`MAX_LINE`] bytes is cut.
    ///
    /// # Errors
    ///
    /// If the line was not written, or not written through. Unlike a
    /// line of the log, a line of data that is missing is something
    /// that the caller has to know and say.
    pub fn entry(&self, text: &str) -> io::Result<()> {
        let line = format!("{}\n", one_line(text));
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !inner.write(&line) {
            return Err(io::Error::other("the line could not be written"));
        }
        match &inner.file {
            Some(file) => file.sync_data(),
            None => Err(io::Error::other("the file is not open")),
        }
    }

    /// The lines that are there, oldest first: those of the file that
    /// was put aside, and then those of the file. A file that is not
    /// there has none. One that is there and cannot be read is named in
    /// what comes back, with why.
    #[must_use]
    pub fn lines(&self) -> Lines {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut read = Lines::default();
        for file in [&inner.aside, &inner.path] {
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
        if self.file.is_none()
            && let Ok((file, bytes)) = at_the_start_of_a_line(&self.path)
        {
            self.bytes = bytes;
            self.file = Some(file);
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
        match fs::rename(&self.path, &self.aside) {
            Ok(()) => {
                self.held = None;
                self.bytes = 0;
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

/// Opens the file at `path` to add to it, and makes sure that what is
/// added begins a line: a last line without its end is one that a write
/// was cut off in, and it is closed here. Returns the file and how many
/// bytes it has. If the file cannot be read to find out how it ends,
/// nothing is done about that: it can still be written to.
fn at_the_start_of_a_line(path: &Path) -> io::Result<(File, u64)> {
    let mut file = append_to(path)?;
    let mut bytes = file.metadata()?.len();
    if bytes > 0 && !ends_with_a_line_break(path).unwrap_or(true) && file.write_all(b"\n").is_ok() {
        bytes += 1;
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
        if line.len() + c.len_utf8() > MAX_LINE - CUT.len() {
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

#[cfg(test)]
mod tests {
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
            log.entry(&format!(
                "{{\"change\":{number},\"note\":\"a line\nbreak\"}}"
            ))
            .unwrap();
        }
        // No time in front, and still one line each: the line break
        // that the text had is a space.
        let file = fs::read_to_string(&path).unwrap();
        assert!(file.ends_with("{\"change\":6,\"note\":\"a line break\"}\n"));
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
    fn a_file_that_cannot_be_made_is_an_error_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let nowhere = dir.path().join("not-there").join("service.log");
        assert!(FileLog::open(&nowhere, 1024).is_err());
    }
}
