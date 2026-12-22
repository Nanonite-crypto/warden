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

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Longest line in bytes, not counting its time. What is longer is cut.
const MAX_LINE: usize = 2048;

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
}

impl FileLog {
    /// Opens the log at `path`, which is added to if it is there. A file
    /// that is full is put aside as `path` with `.1` at its end.
    ///
    /// # Errors
    ///
    /// If the file can be neither made nor opened.
    pub fn open(path: &Path, limit: u64) -> io::Result<Self> {
        let file = append_to(path)?;
        let bytes = file.metadata()?.len();
        let mut aside = path.as_os_str().to_owned();
        aside.push(".1");
        Ok(Self {
            inner: Mutex::new(Inner {
                path: path.to_path_buf(),
                aside: PathBuf::from(aside),
                file: Some(file),
                bytes,
                limit,
            }),
        })
    }

    /// Writes one line, with the time in front of it.
    ///
    /// Nothing comes back: a service that cannot write to its log has
    /// nowhere to say so, and goes on.
    pub fn line(&self, text: &str) {
        self.line_at(OffsetDateTime::now_utc(), text);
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
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(&line);
    }
}

impl Inner {
    fn write(&mut self, line: &str) {
        let more = line.len() as u64;
        // A file with nothing in it takes its first line whatever the
        // limit says: putting it aside would not make room.
        if self.bytes > 0 && self.bytes.saturating_add(more) > self.limit {
            self.begin_anew();
        }
        if self.file.is_none()
            && let Ok(file) = append_to(&self.path)
        {
            self.bytes = file.metadata().map_or(0, |file| file.len());
            self.file = Some(file);
        }
        if let Some(file) = &mut self.file
            && file.write_all(line.as_bytes()).is_ok()
        {
            self.bytes = self.bytes.saturating_add(more);
        }
    }

    /// Puts the file aside and begins a new one.
    fn begin_anew(&mut self) {
        // Closed first: Windows does not rename a file that is open.
        self.file = None;
        if fs::rename(&self.path, &self.aside).is_err() {
            // The limit holds all the same: what cannot be put aside is
            // emptied.
            let _ = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&self.path);
        }
        self.bytes = 0;
    }
}

fn append_to(path: &Path) -> io::Result<File> {
    OpenOptions::new().append(true).create(true).open(path)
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
        fs::write(&path, "x".repeat(500)).unwrap();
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
    fn a_file_that_cannot_be_made_is_an_error_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let nowhere = dir.path().join("not-there").join("service.log");
        assert!(FileLog::open(&nowhere, 1024).is_err());
    }
}
