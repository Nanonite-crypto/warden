//! The history of scans: what the service ran, written down as it runs.
//!
//! Every scan leaves a line when it starts and a line when it ends. The
//! first is written through to the disk before the scan begins, so that
//! a scan which the end of the service cut off is there as one that did
//! not finish. If a line cannot be written the scan runs all the same,
//! and whoever asks is told that the history lacks something.
//!
//! # Two files
//!
//! The scans that were asked for without an administrator's rights are
//! in one file, and those that were asked for with them in another. In
//! one file, a user who asks for a few thousand small scans would push
//! out the scan of an administrator that found something. Each file has
//! a lock of its own, and neither is ever held together with the lock
//! of the settings: a scan's two lines must not make a caller wait
//! behind somebody else's change, and a change not behind a scan.
//!
//! Each file stands for itself. If one cannot be used, the other is
//! kept and read as before.
//!
//! # Lines
//!
//! A line is one object of JSON, at most [`MAX_LINE`] bytes long, and
//! says the number of its layout first. There are four kinds:
//!
//! | The line has | What it is |
//! |---|---|
//! | `start` | A scan began: who asked, whether with an administrator's rights, how it came to be, with whose rights it reads, whether it looks inside archives, and what was to be scanned |
//! | `end` | A scan ended: who and with which rights once more, how it ended, the counts, and the first few files that were reported |
//! | `gap` | The service's own: so many lines before this one could not be written |
//! | `cut` | The service's own, and the first line of a file that was cut: so many scans are no longer in it |
//!
//! The two lines of a scan have the same name: the moment at which the
//! service started, and the number of the job in that run. The end
//! line says once more whose scan it was, so that an end whose start is
//! not there can still be shown to the right caller and to nobody else.
//!
//! What can be long is shortened before a line is made, so that no line
//! is refused for its length. The first few paths and files are named
//! and the rest counted. A path is whole if the line has room for
//! that; if not, it keeps its beginning and its end, where the file's
//! name is, with a mark between them, and less of its middle the less
//! room there is. The finished line is what is measured, since JSON
//! writes some characters with more bytes than they have, and when
//! every path is as short as a path gets, names are taken off the
//! line's end until it fits.
//!
//! # A line that cannot be read
//!
//! There are three kinds, and they do not mean the same:
//!
//! - **Damaged**: no JSON, or half a line. The power went, or something
//!   else wrote into the file. It is passed over and counted.
//! - **Of a newer layout**: a newer Warden wrote it. Passed over and
//!   counted, apart from the damaged ones, because an administrator who
//!   is told of the one looks for something else than one who is told
//!   of the other.
//! - **Of this layout, with a word that this program does not know**,
//!   for how a scan ended, say. The scan is kept and the word is shown
//!   as "other". A field that this program does not know is left
//!   aside.
//!
//! A line that does not say with which rights its scan was asked for is
//! the administrators', wherever it lies.
//!
//! # A scan without an end
//!
//! Nobody writes a closing line for a scan that the end of the service
//! cut off. When the history is read, a start without an end is one of
//! three things: a scan that runs, if the history still holds it open;
//! a scan of this run that ended and whose end could not be written;
//! or a scan of an earlier run, which the end of that run cut off.
//!
//! # When a file is full
//!
//! A line that would take a file over its size makes a new file, which
//! is put in the old one's place in one step. The new file begins with
//! a `cut` line, and holds about half of what a file may hold: the
//! start lines of the scans that the history holds open, whatever their
//! age, and then the newest scans, shared out among the users who have
//! scans in the file. No user gets more than an even share of the room
//! while another user's scans would have to go for it; what is left
//! over is filled with the newest. So one user's thousand scans do not
//! push out the one scan of another user that found something. They do
//! push out that same user's older scans: a program that runs as a user
//! is that user to the history.
//!
//! A scan goes or stays with both its lines. A line that is not about
//! a scan, the service's own or one that cannot be read, has no user in
//! whose share it could stay: it stays if it is in the newest part of
//! the old file, as much of it as the new file may hold, and goes with
//! the older part otherwise. What a `gap` line that goes said is added
//! to the `cut` line, and no line that stays is written anew.
//!
//! If the new file cannot be
//! put in place, the file is added to past its size, and the cut is
//! tried again only when the file has grown by a good piece more: a cut
//! reads and writes the whole file, and must not be paid for with every
//! scan. A file that has grown to several times its size is not added
//! to any more: its lines are counted as missing from then on, and
//! administrators are told why. It has no size left to grow by, so
//! there the cut is tried again with every so-many-th line that is
//! refused: what kept the file from being cut may be gone.
//!
//! Putting the new file in place, and opening it after that, are each
//! tried a few times where another program holds the file for a
//! moment, as every file of the state is: on Windows a program that
//! looks at every new file can do that.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use warden_engine::text::printable;
use warden_ipc::{
    Ending, Found, History as Answer, Identity, NotScanned, PassedOver, PastScan, ScanEnd,
    ScanStart,
};

use crate::log::at_the_start_of_a_line;
use crate::state::{self, Cleared, NotOpened, Vetting};

/// The number of the layout of a line.
pub const LAYOUT: u32 = 1;

/// Longest line in bytes.
pub const MAX_LINE: usize = 4096;

/// The file of the scans that were asked for without an administrator's
/// rights.
pub const USERS_FILE: &str = "scans-users.jsonl";

/// The file of the scans that were asked for with them.
pub const ADMINISTRATORS_FILE: &str = "scans-administrators.jsonl";

/// How large one file of the history gets before it is cut.
pub const HISTORY_BYTES: u64 = 512 * 1024;

/// The most scans in one answer.
pub const MAX_SCANS: usize = 256;

/// About how many bytes of scans one answer holds, as they are written
/// in the files. An answer is one message, and a message has a limit.
pub const ANSWER_BYTES: usize = 256 * 1024;

// A scan is two lines, and what a caller is sent is no longer than
// what the lines hold, give or take the names of the fields.
const _: () = assert!(ANSWER_BYTES * 2 <= warden_ipc::MAX_FRAME);

/// How many paths of a scan, and how many files that it reported, are
/// named in its lines. The rest are counted.
pub const NAMED: usize = 8;

/// Longest path in a line, in bytes, before the line is measured.
const PATH_BYTES: usize = 256;

/// How many bytes a path is given, from the most to the least: as much
/// of each path as the line has room for. A path on Windows can take
/// some 780 bytes, in a script whose characters take three bytes each.
const PATH_ROOM: [usize; 3] = [1024, 512, PATH_BYTES];

/// Longest name of a finding in a line.
const NAME_BYTES: usize = 96;

/// Longest reason in a line.
const WHY_BYTES: usize = 512;

/// Longest reason why a place was not scanned, of which a line can
/// have several.
const REASON_BYTES: usize = 160;

/// How many paths a line names of each kind of thing that a scan
/// passed over inside the places that it scanned.
pub const PASSED_OVER_NAMED: usize = 2;

/// What stands for the part of a text that was taken out.
const MARK: &str = "[...]";

/// A file that could not be cut is tried again when it has grown by
/// this part of its size.
const CUT_AGAIN_AFTER_ONE_IN: u64 = 8;

/// A file that could not be cut is added to until it is this many
/// times its size, and not after that.
const MOST_TIMES_ITS_SIZE: u64 = 4;

/// A file that is as large as it gets has no size left to grow by
/// before the cut is tried again. There the cut is tried with every
/// line of this many that it would have to refuse: what kept it from
/// being cut may be gone, and a service runs for months. Not with every
/// line, because a try reads the whole file.
const AT_ITS_LARGEST_TRY_EVERY: u64 = 64;

/// How many characters of a reason go into a note.
const REASON_CHARS: usize = 300;

fn yes() -> bool {
    true
}

// Serde hands the field over by reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(count: &u64) -> bool {
    *count == 0
}

/// How a scan ended, as its end line has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// To its end.
    Finished,
    /// Stopped before its end.
    Stopped,
    /// It could not be run, or not to its end.
    Failed,
    /// A word that this program does not know.
    #[serde(other)]
    Other,
}

/// One line of a file of the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Line {
    /// The number of the line's layout.
    v: u32,
    /// The scan that the line is about. Empty for the service's own
    /// lines.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    scan: String,
    /// When the line was written, in UTC.
    at: String,
    #[serde(flatten)]
    kind: Kind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Start(Start),
    End(End),
    Gap(Gap),
    Cut(Removed),
}

/// The names that a line's kind goes by, as they are in the file.
const KINDS: [&str; 4] = ["start", "end", "gap", "cut"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Start {
    who: String,
    /// Whether the scan was asked for with an administrator's rights.
    /// A line that does not say is the administrators'.
    #[serde(default = "yes")]
    administrator: bool,
    #[serde(flatten)]
    start: ScanStart,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct End {
    who: String,
    #[serde(default = "yes")]
    administrator: bool,
    how: How,
    #[serde(flatten)]
    end: ScanEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Gap {
    /// How many lines before this one could not be written.
    lines: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Removed {
    /// How many scans are no longer in the file, since the file was
    /// begun: every cut adds to it.
    scans: u64,
    /// How many lines could not be written in the part of the file
    /// that was cut away.
    #[serde(default, skip_serializing_if = "is_zero")]
    unwritten: u64,
}

/// `text` in at most `most` bytes: as it is if it fits, and otherwise
/// its beginning and its end with a mark between them. The end of a
/// path is the name of the file, which is what somebody looks for.
pub(crate) fn shortened(text: &str, most: usize) -> String {
    if text.len() <= most {
        return text.to_owned();
    }
    let room = most.saturating_sub(MARK.len());
    let mut head = room - room / 2;
    while !text.is_char_boundary(head) {
        head -= 1;
    }
    let mut tail = text.len() - room / 2;
    while !text.is_char_boundary(tail) {
        tail += 1;
    }
    format!("{}{MARK}{}", &text[..head], &text[tail..])
}

fn as_json(line: &Line) -> String {
    // A line is made of strings, numbers and lists of those.
    serde_json::to_string(line).unwrap_or_default()
}

/// The line about the start of a scan. `start` has everything that was
/// to be scanned, and the line has as much of it as fits.
fn start_line(scan: &str, at: &str, who: &Identity, start: &ScanStart) -> String {
    let named = start.roots.len().min(NAMED);
    let made = |room: usize| Line {
        v: LAYOUT,
        scan: scan.to_owned(),
        at: at.to_owned(),
        kind: Kind::Start(Start {
            who: who.user.clone(),
            administrator: who.administrator,
            start: ScanStart {
                asked: start.asked,
                read_as: start.read_as,
                archives: start.archives,
                roots: start.roots[..named]
                    .iter()
                    .map(|root| shortened(root, room))
                    .collect(),
                roots_more: start.roots_more + (start.roots.len() - named) as u64,
                schedule: start.schedule,
            },
        }),
    };
    // Each path whole, if the line has room for that, and with less of
    // its middle if it has not. The finished line is what is measured:
    // JSON writes a backslash as two bytes, and a control character as
    // six.
    let mut line = made(PATH_BYTES);
    for room in PATH_ROOM {
        line = made(room);
        let text = as_json(&line);
        if text.len() <= MAX_LINE {
            return text;
        }
    }
    // With every path as short as a path gets, fewer of them are named.
    let mut text = as_json(&line);
    while text.len() > MAX_LINE {
        let Kind::Start(inner) = &mut line.kind else {
            break;
        };
        if inner.start.roots.pop().is_none() {
            break;
        }
        inner.start.roots_more += 1;
        text = as_json(&line);
    }
    text
}

/// The line about the end of a scan. `end` has the first files that
/// were reported, and the line has as many of them as fit.
fn end_line(scan: &str, at: &str, who: &Identity, how: How, end: &ScanEnd) -> String {
    let named = end.found.len().min(NAMED);
    let made = |room: usize| Line {
        v: LAYOUT,
        scan: scan.to_owned(),
        at: at.to_owned(),
        kind: Kind::End(End {
            who: who.user.clone(),
            administrator: who.administrator,
            how,
            end: ScanEnd {
                files: end.files,
                detected: end.detected,
                milliseconds: end.milliseconds,
                found: end.found[..named]
                    .iter()
                    .map(|found| Found {
                        path: shortened(&found.path, room),
                        verdict: shortened(&found.verdict, NAME_BYTES),
                        name: shortened(&found.name, NAME_BYTES),
                    })
                    .collect(),
                found_more: end.found_more + (end.found.len() - named) as u64,
                folders_left_out: end.folders_left_out,
                files_left_out: end.files_left_out,
                list_resting: end.list_resting,
                why: end.why.as_deref().map(|why| shortened(why, WHY_BYTES)),
                // The count is of all of them, and the first few are
                // named.
                places_not_scanned: end.places_not_scanned,
                not_scanned: end
                    .not_scanned
                    .iter()
                    .take(NAMED)
                    .map(|passed| NotScanned {
                        place: shortened(&passed.place, room),
                        why: shortened(&passed.why, REASON_BYTES),
                    })
                    .collect(),
                // A kind each, with a path or two: there are few kinds.
                passed_over: end
                    .passed_over
                    .iter()
                    .take(NAMED)
                    .map(|kind| PassedOver {
                        why: shortened(&kind.why, NAME_BYTES),
                        folders: kind.folders,
                        count: kind.count,
                        paths: kind
                            .paths
                            .iter()
                            .take(PASSED_OVER_NAMED)
                            .map(|path| shortened(path, room.min(PATH_BYTES)))
                            .collect(),
                    })
                    .collect(),
                list_taken_out: end.list_taken_out,
            },
        }),
    };
    // As for a start: with the middle of a path gone, nobody finds the
    // file, so a path loses it only if the line has no room.
    let mut line = made(PATH_BYTES);
    for room in PATH_ROOM {
        line = made(room);
        let text = as_json(&line);
        if text.len() <= MAX_LINE {
            return text;
        }
    }
    let mut text = as_json(&line);
    while text.len() > MAX_LINE {
        let Kind::End(inner) = &mut line.kind else {
            break;
        };
        // A file that was reported outranks a place that was passed
        // over, so of two lists of one length the places lose a name
        // first. How many places there were stays in the count.
        // The paths of what was passed over inside a place go before
        // either: each kind keeps its number.
        if let Some(kind) = inner
            .end
            .passed_over
            .iter_mut()
            .rev()
            .find(|kind| !kind.paths.is_empty())
        {
            kind.paths.pop();
        } else if inner.end.not_scanned.len() >= inner.end.found.len()
            && inner.end.not_scanned.pop().is_some()
        {
        } else if inner.end.found.pop().is_some() {
            inner.end.found_more += 1;
        } else if let Some(why) = inner.end.why.as_mut().filter(|why| why.len() > MARK.len()) {
            // Half of it, as often as it takes.
            *why = shortened(why, (why.len() / 2).max(MARK.len()));
        } else {
            break;
        }
        text = as_json(&line);
    }
    text
}

fn own_line(at: &str, kind: Kind) -> String {
    as_json(&Line {
        v: LAYOUT,
        scan: String::new(),
        at: at.to_owned(),
        kind,
    })
}

/// What reading one line came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Read {
    /// A line of a layout that this program reads.
    Line(Box<Line>),
    /// No JSON, half a line, or a line of this layout that is not laid
    /// out as one.
    Damaged,
    /// A line of a newer layout, or of a kind that came after this
    /// program.
    Newer,
}

fn read(text: &str) -> Read {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Read::Damaged;
    };
    let Some(layout) = value.get("v").and_then(Value::as_u64) else {
        return Read::Damaged;
    };
    if layout > u64::from(LAYOUT) {
        return Read::Newer;
    }
    let known = KINDS.iter().any(|kind| value.get(kind).is_some());
    match serde_json::from_value::<Line>(value) {
        Ok(line) => Read::Line(Box::new(line)),
        Err(_) if known => Read::Damaged,
        // A kind of line that this program has never heard of.
        Err(_) => Read::Newer,
    }
}

/// One scan, as the lines of a file have it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    scan: String,
    start: Option<(String, Start)>,
    end: Option<(String, End)>,
}

impl Entry {
    fn who(&self) -> &str {
        match (&self.start, &self.end) {
            (Some((_, start)), _) => &start.who,
            (None, Some((_, end))) => &end.who,
            (None, None) => "",
        }
    }

    fn administrator(&self) -> bool {
        match (&self.start, &self.end) {
            (Some((_, start)), _) => start.administrator,
            (None, Some((_, end))) => end.administrator,
            (None, None) => true,
        }
    }
}

/// What a file of the history holds, read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Book {
    /// The scans, in the order in which their first lines are in the
    /// file.
    entries: Vec<Entry>,
    /// The file's `cut` line, if it has one, with its time.
    cut: Option<(String, Removed)>,
    /// How many lines the `gap` lines of the file say are missing.
    unwritten: u64,
    /// Lines that are damaged.
    damaged: u64,
    /// Lines of a newer layout.
    newer: u64,
}

fn book(text: &str) -> Book {
    let mut book = Book::default();
    // The newest entry of each name that has no end yet.
    let mut open: HashMap<String, usize> = HashMap::new();
    for raw in text.lines().filter(|line| !line.trim().is_empty()) {
        let line = match read(raw) {
            Read::Line(line) => *line,
            Read::Damaged => {
                book.damaged += 1;
                continue;
            }
            Read::Newer => {
                book.newer += 1;
                continue;
            }
        };
        match line.kind {
            Kind::Start(start) => {
                open.insert(line.scan.clone(), book.entries.len());
                book.entries.push(Entry {
                    scan: line.scan,
                    start: Some((line.at, start)),
                    end: None,
                });
            }
            Kind::End(end) => match open.remove(&line.scan) {
                Some(index) => book.entries[index].end = Some((line.at, end)),
                // An end whose start is not in the file: it could not
                // be written, or it was cut away.
                None => book.entries.push(Entry {
                    scan: line.scan,
                    start: None,
                    end: Some((line.at, end)),
                }),
            },
            Kind::Gap(gap) => book.unwritten += gap.lines,
            Kind::Cut(removed) => {
                let so_far = book
                    .cut
                    .take()
                    .map(|(_, removed)| removed)
                    .unwrap_or_default();
                book.cut = Some((
                    line.at,
                    Removed {
                        scans: so_far.scans + removed.scans,
                        unwritten: so_far.unwritten + removed.unwritten,
                    },
                ));
            }
        }
    }
    book
}

/// What a cut made of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shorter {
    /// The new content of the file.
    text: String,
    /// How many scans went.
    scans: u64,
}

/// One thing in a file that goes or stays as a whole: a scan with both
/// its lines, or a line that is not about a scan.
struct Unit {
    /// The lines, by their place in the file.
    lines: Vec<usize>,
    /// How many bytes they take, with their ends of line.
    bytes: usize,
    /// Whose scan it is. None for a line that is not about a scan.
    who: Option<String>,
    /// Whether the history holds the scan open.
    open: bool,
    /// The place of the unit's last line: the newer the higher.
    last: usize,
}

/// Cuts the content of a file down to about `room` bytes: see the top
/// of this file for what stays. `open` has the names of the scans that
/// the history holds open, whose lines stay whatever their age.
fn cut(old: &str, open: &BTreeSet<String>, room: usize, at: &str) -> Shorter {
    let raw: Vec<&str> = old.lines().filter(|line| !line.trim().is_empty()).collect();
    let mut units: Vec<Unit> = Vec::new();
    // The newest unit of each name that has no end yet.
    let mut unended: HashMap<String, usize> = HashMap::new();
    let mut removed = Removed::default();
    let mut gaps: Vec<(usize, u64)> = Vec::new();
    for (place, text) in raw.iter().enumerate() {
        let bytes = text.len() + 1;
        let alone = |who: Option<String>| Unit {
            lines: vec![place],
            bytes,
            who,
            open: false,
            last: place,
        };
        match read(text) {
            Read::Line(line) => match line.kind {
                Kind::Start(start) => {
                    unended.insert(line.scan.clone(), units.len());
                    units.push(Unit {
                        open: open.contains(&line.scan),
                        ..alone(Some(start.who))
                    });
                }
                Kind::End(end) => match unended.remove(&line.scan) {
                    Some(index) => {
                        let unit = &mut units[index];
                        unit.lines.push(place);
                        unit.bytes += bytes;
                        unit.last = place;
                        // Its end is there: nothing holds it open.
                        unit.open = false;
                    }
                    None => units.push(alone(Some(end.who))),
                },
                Kind::Gap(gap) => {
                    gaps.push((units.len(), gap.lines));
                    units.push(alone(None));
                }
                // The line of the cut before this one: its count goes
                // into the new one, and the line itself goes.
                Kind::Cut(before) => {
                    removed.scans += before.scans;
                    removed.unwritten += before.unwritten;
                }
            },
            // What cannot be read is kept or dropped as it is, and never
            // written anew.
            Read::Damaged | Read::Newer => units.push(alone(None)),
        }
    }

    let mut keep = vec![false; units.len()];
    let mut kept = 0_usize;
    // A line that is not about a scan stays if it is in the newest part
    // of the file, as much of it as the new file may hold, and goes
    // with the older part otherwise. It has no user in whose share it
    // could stay, and what it says is about the scans around it.
    let mut newest_part = 0_usize;
    let mut first_of_the_newest = raw.len();
    for (place, text) in raw.iter().enumerate().rev() {
        newest_part += text.len() + 1;
        if newest_part > room {
            break;
        }
        first_of_the_newest = place;
    }
    for (index, unit) in units.iter().enumerate() {
        if unit.who.is_none() && unit.last >= first_of_the_newest {
            keep[index] = true;
            kept += unit.bytes;
        }
    }

    // The scans, the newest first.
    let mut order: Vec<(usize, &str)> = units
        .iter()
        .enumerate()
        .filter_map(|(index, unit)| Some((index, unit.who.as_deref()?)))
        .collect();
    order.sort_by_key(|&(index, _)| std::cmp::Reverse(units[index].last));
    let users: BTreeSet<&str> = order.iter().map(|&(_, who)| who).collect();
    let share = room.saturating_sub(kept) / users.len().max(1);

    let mut kept_of: HashMap<&str, usize> = HashMap::new();
    // What the history holds open stays, whatever its age.
    for &(index, who) in &order {
        if units[index].open {
            keep[index] = true;
            kept += units[index].bytes;
            *kept_of.entry(who).or_insert(0) += units[index].bytes;
        }
    }
    // Each user's newest, up to an even share of the room: from the
    // newest on, until one does not fit.
    let mut full: BTreeSet<&str> = BTreeSet::new();
    for &(index, who) in &order {
        if keep[index] || full.contains(who) {
            continue;
        }
        let has = kept_of.entry(who).or_insert(0);
        if *has + units[index].bytes <= share {
            keep[index] = true;
            *has += units[index].bytes;
            kept += units[index].bytes;
        } else {
            full.insert(who);
        }
    }
    // What room is left goes to the newest of all.
    for &(index, _) in &order {
        if keep[index] {
            continue;
        }
        if kept + units[index].bytes > room {
            break;
        }
        keep[index] = true;
        kept += units[index].bytes;
    }

    let mut scans = 0_u64;
    for (index, unit) in units.iter().enumerate() {
        if !keep[index] && unit.who.is_some() {
            scans += 1;
        }
    }
    for (index, lines) in gaps {
        if !keep[index] {
            removed.unwritten += lines;
        }
    }
    removed.scans += scans;

    let mut staying: Vec<usize> = units
        .iter()
        .enumerate()
        .filter(|(index, _)| keep[*index])
        .flat_map(|(_, unit)| unit.lines.iter().copied())
        .collect();
    staying.sort_unstable();
    let mut text = own_line(at, Kind::Cut(removed));
    text.push('\n');
    for place in staying {
        text.push_str(raw[place]);
        text.push('\n');
    }
    Shorter { text, scans }
}

/// Why a file of the history is not used in this run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Closed {
    why: String,
    /// Whether a file is in the way: one that is not the service's to
    /// use and that could not be moved. An administrator has to remove
    /// it.
    in_the_way: bool,
}

/// One file of the history, as the service holds it.
#[derive(Debug)]
struct Kept {
    path: PathBuf,
    limit: u64,
    /// The open file. None if it is not open at this moment.
    file: Option<File>,
    /// How many bytes the file has.
    bytes: u64,
    closed: Option<Closed>,
    /// Why the file could not be opened, until a line has opened it.
    not_opened: Option<String>,
    /// The scans whose start line is in the file and whose end line has
    /// not been tried yet.
    open: BTreeSet<String>,
    /// Lines that could not be written since the service started.
    unwritten: u64,
    /// How many of those no `gap` line says are missing.
    unmarked: u64,
    /// Why the file could not be cut when it was full, if it could not.
    not_cut: Option<String>,
    /// The size from which the cut is tried again.
    cut_again_from: u64,
    /// How many lines were refused for the file's size since the cut
    /// was last tried.
    refused: u64,
    /// How long is waited between two tries to put a new file in the
    /// place of this one, while another program holds it for a moment.
    pause: Duration,
}

impl Kept {
    fn not_kept() -> Self {
        Self {
            path: PathBuf::new(),
            limit: 0,
            file: None,
            bytes: 0,
            closed: Some(Closed {
                why: String::new(),
                in_the_way: false,
            }),
            not_opened: None,
            open: BTreeSet::new(),
            unwritten: 0,
            unmarked: 0,
            not_cut: None,
            cut_again_from: 0,
            refused: 0,
            pause: Duration::ZERO,
        }
    }

    /// Opens the file at `path`, after the look at it that `vet` is, if
    /// one is given. What comes back with it is what there is to write
    /// into the service's log about that.
    fn open(
        path: PathBuf,
        limit: u64,
        vet: Option<&Vetting<'_>>,
        pause: Duration,
    ) -> (Self, Vec<String>) {
        type Opened = (Option<File>, u64, Option<String>);
        let open = |path: &Path| -> io::Result<Opened> {
            // A file that is not there is made by the first line, and
            // not before: a service whose users never scan through it
            // leaves no file.
            if let Err(error) = fs::symlink_metadata(path)
                && error.kind() == io::ErrorKind::NotFound
            {
                return Ok((None, 0, None));
            }
            match at_the_start_of_a_line(path, true) {
                Ok((file, bytes)) => Ok((Some(file), bytes, None)),
                // A refusal is for whoever opens the file to deal with.
                // Any other reason may be gone with the next line.
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Err(error),
                Err(error) => Ok((None, 0, Some(error.to_string()))),
            }
        };
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut said = Vec::new();
        let mut kept = Self {
            path,
            limit,
            pause,
            ..Self::not_kept()
        };
        match state::open_cleared(&kept.path, true, vet, pause, &open) {
            Ok(((file, bytes, not_opened), cleared)) => {
                kept.closed = None;
                kept.file = file;
                kept.bytes = bytes;
                kept.not_opened = not_opened;
                for cleared in cleared {
                    if let Cleared::PutAside { name: aside, why } = cleared {
                        said.push(format!(
                            "a file of the history of scans was put aside as {aside}, and a \
                             new one is begun: {why}"
                        ));
                    }
                }
            }
            Err(NotOpened::InTheWay(why)) => {
                kept.closed = Some(Closed {
                    why,
                    in_the_way: true,
                });
            }
            Err(NotOpened::Failed(error)) => {
                kept.closed = Some(Closed {
                    why: error.to_string(),
                    in_the_way: false,
                });
            }
        }
        said.extend(kept.notes_for_administrators(&name));
        (kept, said)
    }

    /// Whether lines are written to this file at all.
    fn is_kept(&self) -> bool {
        self.closed.is_none()
    }

    /// Adds one line. A line that cannot be written is counted, and the
    /// next one that can be is preceded by a line that says so.
    ///
    /// What comes back for a line that was written is nothing, or why
    /// the line could not be written through to the disk: it is in the
    /// file then, and is not counted as missing.
    fn add(&mut self, line: &str, at: &str) -> Result<Option<String>, String> {
        if self.closed.is_some() {
            return Err("the history is not being kept".to_owned());
        }
        let written = self.write(line, at);
        if written.is_err() {
            self.unwritten += 1;
            self.unmarked += 1;
        }
        written
    }

    /// Opens the file if it is not open, and makes it if it is not
    /// there: in at most `tries` tries, if what keeps it from being
    /// opened is another program that holds it at this moment.
    fn opened(&mut self, tries: u32) -> Result<(), String> {
        if self.file.is_some() {
            return Ok(());
        }
        let mut tried = 0;
        loop {
            tried += 1;
            match at_the_start_of_a_line(&self.path, true) {
                Ok((file, bytes)) => {
                    self.file = Some(file);
                    self.bytes = bytes;
                    self.not_opened = None;
                    return Ok(());
                }
                Err(error) if tried < tries && state::is_held(&error) => {
                    std::thread::sleep(self.pause);
                }
                Err(error) => {
                    self.not_opened = Some(error.to_string());
                    return Err(format!("the file cannot be opened ({error})"));
                }
            }
        }
    }

    fn write(&mut self, line: &str, at: &str) -> Result<Option<String>, String> {
        if line.len() > MAX_LINE {
            return Err(format!(
                "the line is {} bytes long, and a line of the history has at most {MAX_LINE}",
                line.len()
            ));
        }
        // One try: a file that another program holds for longer than a
        // moment must not cost every scan a wait.
        self.opened(1)?;
        let mut text = String::new();
        if self.unmarked > 0 {
            text.push_str(&own_line(
                at,
                Kind::Gap(Gap {
                    lines: self.unmarked,
                }),
            ));
            text.push('\n');
        }
        text.push_str(line);
        text.push('\n');
        let more = text.len() as u64;

        let most = self.limit.saturating_mul(MOST_TIMES_ITS_SIZE);
        // When the file has grown by a piece of its size since the last
        // try, or, where it cannot grow any more, when enough lines
        // were refused since then.
        let due = self.bytes >= self.cut_again_from
            || (self.bytes + more > most && self.refused >= AT_ITS_LARGEST_TRY_EVERY);
        let mut tries = 1;
        if self.bytes > 0 && self.bytes + more > self.limit && due {
            self.refused = 0;
            match self.cut(at) {
                Ok(()) => {
                    self.not_cut = None;
                    // The file is a new one from a moment ago, and on
                    // Windows a program that looks at every new file
                    // can hold it for that moment.
                    tries = state::TRIES;
                }
                Err(error) => self.not_cut = Some(error.to_string()),
            }
            // A cut that made no room for this line, because it could
            // not be made or because of what is held open, is not made
            // again with the next line: only when the file has grown by
            // a piece of its size.
            self.cut_again_from = if self.bytes + more > self.limit {
                self.bytes + (self.limit / CUT_AGAIN_AFTER_ONE_IN).max(1)
            } else {
                0
            };
        }
        if self.bytes + more > most {
            self.refused += 1;
            return Err(format!(
                "the file is {MOST_TIMES_ITS_SIZE} times as large as it is meant to get and \
                 could not be cut"
            ));
        }
        // A cut closes the file.
        self.opened(tries)?;
        let Some(file) = &mut self.file else {
            return Err("the file is not open".to_owned());
        };
        if let Err(error) = file.write_all(text.as_bytes()) {
            // How much of it is in the file is not known. The next line
            // asks the file how long it is.
            self.file = None;
            return Err(error.to_string());
        }
        self.bytes += more;
        self.unmarked = 0;
        // Through to the disk: the line about a start is there before
        // the scan begins. A line that is in the file and not known to
        // be on the disk is not a line that is missing, and whoever
        // asked for it is told, for the log.
        Ok(file.sync_data().err().map(|error| error.to_string()))
    }

    /// Makes the file about half as long as it may get, and puts the
    /// new one in the old one's place.
    fn cut(&mut self, at: &str) -> io::Result<()> {
        let old = fs::read(&self.path)?;
        let old = String::from_utf8_lossy(&old);
        let room = usize::try_from(self.limit / 2).unwrap_or(usize::MAX);
        let shorter = cut(&old, &self.open, room, at);

        let mut new = self.path.as_os_str().to_owned();
        new.push(".new");
        let new = PathBuf::from(new);
        let written = (|| {
            // A file of its own making, and never one that was there.
            match fs::remove_file(&new) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&new)?;
            file.write_all(shorter.text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            // Closed first: Windows does not put a file in the place of
            // one that this program holds open. A few tries, as for
            // every file of the state: on Windows a program that looks
            // at every new file can hold this one for a moment.
            self.file = None;
            state::replace(&new, &self.path, self.pause)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&new);
        }
        written?;
        self.bytes = shorter.text.len() as u64;
        Ok(())
    }

    /// What a caller with an administrator's rights is told about this
    /// file, a sentence for each thing.
    fn notes_for_administrators(&self, name: &str) -> Vec<String> {
        let mut notes = self.notes_of_this_run(name);
        notes.extend(put_aside(&self.path, name));
        notes
    }

    /// The part of that which is about this run of the service, and
    /// which no look at the disk is needed for.
    fn notes_of_this_run(&self, name: &str) -> Vec<String> {
        let mut notes = Vec::new();
        if self.path.as_os_str().is_empty() {
            return notes;
        }
        match &self.closed {
            Some(closed) if closed.in_the_way => notes.push(format!(
                "the history of scans in {name} is not being kept ({}). The service does not \
                 replace a history that it cannot read: once an administrator has removed \
                 {name}, the next start of the service begins a new one",
                printable(&closed.why, REASON_CHARS)
            )),
            Some(closed) => notes.push(format!(
                "the history of scans in {name} is not being kept for this run of the service \
                 ({})",
                printable(&closed.why, REASON_CHARS)
            )),
            None => {}
        }
        if let Some(why) = &self.not_opened {
            notes.push(format!(
                "the file {name} of the history of scans could not be opened ({}). It is \
                 tried again with every scan, and until it opens, scans leave no line there",
                printable(why, REASON_CHARS)
            ));
        }
        if self.unwritten > 0 {
            notes.push(format!(
                "{} {} since the service started could not be written to {name}, of the \
                 history of scans",
                self.unwritten,
                if self.unwritten == 1 { "line" } else { "lines" }
            ));
        }
        if let Some(why) = &self.not_cut {
            notes.push(format!(
                "{name}, of the history of scans, is longer than it is meant to get: it could \
                 not be cut ({}). It is added to until it is {MOST_TIMES_ITS_SIZE} times its \
                 size. The cut is tried again as it grows, and after that with every \
                 {AT_ITS_LARGEST_TRY_EVERY}th line that it has to refuse",
                printable(why, REASON_CHARS)
            ));
        }
        notes
    }

    /// Whether a caller without an administrator's rights is to be told
    /// that scans may be missing from what it is shown, in general
    /// words: a number would say how much others scan.
    fn lacks_something(&self) -> bool {
        !self.path.as_os_str().is_empty()
            && (self.closed.is_some() || self.not_opened.is_some() || self.unwritten > 0)
    }
}

/// What a caller with an administrator's rights is told about the
/// files that were put aside for the file at `path`, which is called
/// `name`. This looks into the folder, and is not done under a lock.
fn put_aside(path: &Path, name: &str) -> Option<String> {
    let folder = path.parent()?;
    let aside: Vec<String> = state::with_those_put_aside(folder, name)
        .into_iter()
        .skip(1)
        .filter_map(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .collect();
    if aside.is_empty() {
        return None;
    }
    let (named, older) = state::newest(&aside);
    Some(format!(
        "a file of the history of scans that could not be used was put aside as {}{}: the \
         scans in it are not shown, and this is said until an administrator has removed it",
        named.join(", "),
        match older {
            0 => String::new(),
            1 => " and 1 older one".to_owned(),
            more => format!(" and {more} older ones"),
        }
    ))
}

/// The history of scans, as the service keeps it.
#[derive(Debug)]
pub struct History {
    /// What the names of this run's scans begin with: the moment at
    /// which the service started.
    run: String,
    users: Mutex<Kept>,
    administrators: Mutex<Kept>,
    /// Whether the service was given a folder for it.
    has_a_folder: bool,
}

/// What a scan in the history is called: the run of the service that it
/// was in, and the number of its job in that run.
fn name_of(run: &str, job: u64) -> String {
    format!("{run}-{job}")
}

impl History {
    /// The history of a service that keeps nothing.
    #[must_use]
    pub fn not_kept() -> Self {
        Self {
            run: String::new(),
            users: Mutex::new(Kept::not_kept()),
            administrators: Mutex::new(Kept::not_kept()),
            has_a_folder: false,
        }
    }

    /// Whether the service was given a folder to keep a history in.
    /// One that was, and cannot use a file of it, says so in its notes.
    #[must_use]
    pub fn has_a_folder(&self) -> bool {
        self.has_a_folder
    }

    /// Opens the two files of the history in `folder`, each after the
    /// look at it that `vet` is, if one is given. `run` is what this
    /// run's scans are called by: the moment at which the service
    /// started. `limit` is how large a file gets before it is cut.
    ///
    /// What comes back with the history is what there is to write into
    /// the service's log about its files.
    #[must_use]
    pub fn open(
        folder: &Path,
        run: &str,
        limit: u64,
        vet: Option<&Vetting<'_>>,
        pause: Duration,
    ) -> (Self, Vec<String>) {
        let (users, mut said) = Kept::open(folder.join(USERS_FILE), limit, vet, pause);
        let (administrators, more) =
            Kept::open(folder.join(ADMINISTRATORS_FILE), limit, vet, pause);
        said.extend(more);
        (
            Self {
                run: run.to_owned(),
                users: Mutex::new(users),
                administrators: Mutex::new(administrators),
                has_a_folder: true,
            },
            said,
        )
    }

    fn file_of(&self, who: &Identity) -> MutexGuard<'_, Kept> {
        // What the lock guards is a file and counts that are whole
        // after every statement.
        if who.administrator {
            &self.administrators
        } else {
            &self.users
        }
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes down that the scan with the job number `job` starts, for
    /// the caller `who`, through to the disk. `start` has all that was
    /// to be scanned.
    ///
    /// What comes back for a line that was written is nothing, or why
    /// it could not be written through to the disk, for the log: the
    /// line is in the file then, and a scan that the power cuts off in
    /// that moment may not be in the history.
    ///
    /// # Errors
    ///
    /// If the line could not be written, with why, for the log. The
    /// scan is to run all the same. A service that keeps no history is
    /// no error.
    pub fn started(
        &self,
        job: u64,
        at: &str,
        who: &Identity,
        start: &ScanStart,
    ) -> Result<Option<String>, String> {
        let name = name_of(&self.run, job);
        let mut file = self.file_of(who);
        if !file.is_kept() {
            return Ok(None);
        }
        let line = start_line(&name, at, who, start);
        let through = file.add(&line, at)?;
        file.open.insert(name);
        Ok(through)
    }

    /// Writes down that the scan ended, and how.
    ///
    /// # Errors
    ///
    /// As [`started`](Self::started).
    pub fn ended(
        &self,
        job: u64,
        at: &str,
        who: &Identity,
        how: How,
        end: &ScanEnd,
    ) -> Result<Option<String>, String> {
        let name = name_of(&self.run, job);
        let mut file = self.file_of(who);
        if !file.is_kept() {
            return Ok(None);
        }
        let line = end_line(&name, at, who, how, end);
        // The scan is held open until its end line was tried, so that a
        // cut which this very line sets off keeps its start.
        let written = file.add(&line, at);
        file.open.remove(&name);
        written
    }

    /// The scans that `who` may be told of, the newest last: at most
    /// `limit`, or as many as one answer holds if that is zero.
    #[must_use]
    pub fn read(&self, who: &Identity, limit: usize) -> Answer {
        let most = match limit {
            0 => MAX_SCANS,
            limit => limit.min(MAX_SCANS),
        };
        let mut notes = Vec::new();
        let mut shown: Vec<Shown> = Vec::new();

        // A caller without an administrator's rights is shown what is
        // in the users' file, and the other one is not read for it.
        let files: &[(&Mutex<Kept>, &str)] = if who.administrator {
            &[
                (&self.administrators, ADMINISTRATORS_FILE),
                (&self.users, USERS_FILE),
            ]
        } else {
            &[(&self.users, USERS_FILE)]
        };
        let mut merged: Vec<Vec<Shown>> = Vec::new();
        let mut lacking = false;
        let mut was_cut = false;
        for (file, name) in files {
            // The bytes and the scans that are held open are taken
            // together, under the lock, and the lock is let go before
            // anything is made of them: a caller that asks in a loop
            // must not hold up the line about somebody's start.
            let (bytes, open, own_notes, path) = {
                let file = file.lock().unwrap_or_else(PoisonError::into_inner);
                if file.path.as_os_str().is_empty() {
                    continue;
                }
                lacking |= file.lacks_something();
                let bytes = if file.is_kept() {
                    match fs::read(&file.path) {
                        Ok(bytes) => Ok(bytes),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
                        Err(error) => Err(error.to_string()),
                    }
                } else {
                    Ok(Vec::new())
                };
                (
                    bytes,
                    file.open.clone(),
                    file.notes_of_this_run(name),
                    file.path.clone(),
                )
            };
            if who.administrator {
                notes.extend(own_notes);
                notes.extend(put_aside(&path, name));
            }
            let bytes = match bytes {
                Ok(bytes) => bytes,
                Err(why) => {
                    lacking = true;
                    if who.administrator {
                        notes.push(format!(
                            "{name}, of the history of scans, could not be read ({}): the \
                             scans in it are missing here",
                            printable(&why, REASON_CHARS)
                        ));
                    }
                    continue;
                }
            };
            let book = book(&String::from_utf8_lossy(&bytes));
            if let Some((at, removed)) = &book.cut {
                was_cut = true;
                if who.administrator {
                    notes.push(format!(
                        "{} older {} no longer in {name}, of the history of scans, which was \
                         last cut at {}{}",
                        removed.scans,
                        if removed.scans == 1 {
                            "scan is"
                        } else {
                            "scans are"
                        },
                        printable(at, 40),
                        match removed.unwritten {
                            0 => String::new(),
                            1 => ". In the part that went, 1 line had not been written in the \
                                  first place"
                                .to_owned(),
                            lines => format!(
                                ". In the part that went, {lines} lines had not been written \
                                 in the first place"
                            ),
                        }
                    ));
                }
            }
            if book.unwritten > 0 {
                lacking = true;
            }
            if who.administrator {
                if book.unwritten > 0 {
                    notes.push(format!(
                        "{name}, of the history of scans, says that {} {} could not be \
                         written to it",
                        book.unwritten,
                        if book.unwritten == 1 { "line" } else { "lines" }
                    ));
                }
                if book.damaged > 0 {
                    notes.push(format!(
                        "{} {} of {name}, of the history of scans, {} damaged and {} passed \
                         over",
                        book.damaged,
                        if book.damaged == 1 { "line" } else { "lines" },
                        if book.damaged == 1 { "is" } else { "are" },
                        if book.damaged == 1 { "was" } else { "were" }
                    ));
                }
                if book.newer > 0 {
                    notes.push(format!(
                        "{} {} of {name}, of the history of scans, {} written by a newer \
                         Warden and {} passed over",
                        book.newer,
                        if book.newer == 1 { "line" } else { "lines" },
                        if book.newer == 1 { "was" } else { "were" },
                        if book.newer == 1 { "was" } else { "were" }
                    ));
                }
            }
            // What the caller may not be told of is taken out before
            // anything is counted.
            merged.push(
                book.entries
                    .into_iter()
                    .filter(|entry| {
                        who.administrator || (!entry.administrator() && entry.who() == who.user)
                    })
                    .map(|entry| Shown {
                        bytes: entry_bytes(&entry),
                        name: entry.scan.clone(),
                        scan: self.shown(entry, &open, who),
                    })
                    .collect(),
            );
        }
        // Each file keeps its own order, which is the order in which
        // its lines were written. Between two files, the names of the
        // scans decide, and the times only where a name does not say.
        for file in merged {
            shown = merge(shown, file);
        }
        if !who.administrator {
            if lacking {
                notes.push(
                    "the history of scans is not whole: scans of yours may be missing from it"
                        .to_owned(),
                );
            }
            if was_cut {
                notes.push(
                    "older scans are no longer in the history: it keeps the newest".to_owned(),
                );
            }
        }

        // The newest, as many as were asked for and as one answer
        // holds.
        let mut bytes = 0_usize;
        let mut taken = 0_usize;
        for one in shown.iter().rev() {
            if taken == most || (taken > 0 && bytes + one.bytes > ANSWER_BYTES) {
                break;
            }
            bytes += one.bytes;
            taken += 1;
        }
        let omitted = shown.len() - taken;
        Answer {
            of_everybody: who.administrator,
            scans: shown
                .into_iter()
                .skip(omitted)
                .map(|one| one.scan)
                .collect(),
            omitted: omitted as u64,
            notes,
        }
    }

    /// One scan as a caller is told of it.
    fn shown(&self, entry: Entry, open: &BTreeSet<String>, who: &Identity) -> PastScan {
        let ending = match &entry.end {
            Some((_, end)) => match end.how {
                How::Finished => Ending::Finished,
                How::Stopped => Ending::Stopped,
                How::Failed => Ending::Failed,
                How::Other => Ending::Other,
            },
            None if open.contains(&entry.scan) => Ending::Running,
            // Of this run, and not held open: it ended, and the line
            // about that is not there.
            None if !self.run.is_empty() && entry.scan.starts_with(&format!("{}-", self.run)) => {
                Ending::EndNotWritten
            }
            None => Ending::Unfinished,
        };
        PastScan {
            // The numbers count up for everybody.
            scan: if who.administrator {
                entry.scan.clone()
            } else {
                String::new()
            },
            started: entry
                .start
                .as_ref()
                .map(|(at, _)| at.clone())
                .unwrap_or_default(),
            ended: entry
                .end
                .as_ref()
                .map(|(at, _)| at.clone())
                .unwrap_or_default(),
            who: entry.who().to_owned(),
            administrator: entry.administrator(),
            ending,
            start: entry.start.map(|(_, start)| start.start),
            end: entry.end.map(|(_, end)| end.end),
        }
    }

    /// What `who` is told about the history with the service's status:
    /// whether it is being kept.
    #[must_use]
    pub fn notes(&self, who: &Identity) -> Vec<String> {
        let mut notes = Vec::new();
        if who.administrator {
            for (file, name) in [
                (&self.administrators, ADMINISTRATORS_FILE),
                (&self.users, USERS_FILE),
            ] {
                let (own, path) = {
                    let file = file.lock().unwrap_or_else(PoisonError::into_inner);
                    (file.notes_of_this_run(name), file.path.clone())
                };
                notes.extend(own);
                if !path.as_os_str().is_empty() {
                    notes.extend(put_aside(&path, name));
                }
            }
        } else if self
            .users
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lacks_something()
        {
            notes.push(
                "the history of scans is not whole: scans of yours may be missing from it"
                    .to_owned(),
            );
        }
        notes
    }
}

/// About how many bytes an entry took in its file.
fn entry_bytes(entry: &Entry) -> usize {
    let line = |text: usize| text + 64;
    entry.start.as_ref().map_or(0, |(_, start)| {
        line(serde_json::to_string(start).map_or(0, |text| text.len()))
    }) + entry.end.as_ref().map_or(0, |(_, end)| {
        line(serde_json::to_string(end).map_or(0, |text| text.len()))
    })
}

/// One scan as a caller is told of it, with what the history needs to
/// put it in its place among the others.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    /// The scan's name in the history, which a caller without an
    /// administrator's rights is not told.
    name: String,
    scan: PastScan,
    /// About how many bytes it takes in an answer.
    bytes: usize,
}

impl Shown {
    /// The run of the service that the scan was in and the number of
    /// its job in that run, if its name says them.
    fn place(&self) -> Option<(&str, u64)> {
        let (run, job) = self.name.rsplit_once('-')?;
        Some((run, job.parse().ok()?))
    }

    fn at(&self) -> &str {
        if self.scan.started.is_empty() {
            &self.scan.ended
        } else {
            &self.scan.started
        }
    }

    /// Whether this scan goes before `other`, which is from another
    /// file. The names decide: the moment at which the service started
    /// sorts as it is written, and the jobs of one run count up for
    /// everybody. A time is written to the second, and two scans of one
    /// second would come out in the wrong order by it; it decides only
    /// where a name does not say.
    ///
    /// A clock that was set back between two runs gives the later run
    /// the earlier name. Each file still keeps its own order, but
    /// between the files a scan of the later run can then come before
    /// scans of the earlier one, and be among those that an answer
    /// leaves out for being older. Nothing is done about that: it
    /// would take a count that outlasts the service, for a case that
    /// is rare and costs an order.
    fn goes_before(&self, other: &Self) -> bool {
        match (self.place(), other.place()) {
            (Some(one), Some(other)) => one <= other,
            _ => self.at() <= other.at(),
        }
    }
}

/// Two lists of scans, each in its own order, as one: the order of each
/// is kept, and between the two the earlier scan goes first.
fn merge(first: Vec<Shown>, second: Vec<Shown>) -> Vec<Shown> {
    let mut merged = Vec::with_capacity(first.len() + second.len());
    let mut first = first.into_iter().peekable();
    let mut second = second.into_iter().peekable();
    loop {
        let from_first = match (first.peek(), second.peek()) {
            (Some(one), Some(other)) => one.goes_before(other),
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => return merged,
        };
        merged.extend(if from_first {
            first.next()
        } else {
            second.next()
        });
    }
}

/// Every file that the history may have left in `folder`, for whoever
/// removes the state: the two files, a new one that the end of the
/// program kept from being put in place, and those that were put aside.
#[must_use]
pub fn files(folder: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for name in [USERS_FILE, ADMINISTRATORS_FILE] {
        files.extend(state::with_those_put_aside(folder, name));
        files.push(folder.join(format!("{name}.new")));
    }
    files
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use warden_ipc::{Asked, ReadAs};

    use super::*;
    use crate::log::held::Held;

    const AT: &str = "2026-12-22T19:00:00Z";
    const ANN: &str = "S-1-5-21-7-7-7-1001";
    const BEN: &str = "S-1-5-21-7-7-7-1002";
    const ADMIN: &str = "S-1-5-21-7-7-7-500";

    fn user(name: &str) -> Identity {
        Identity {
            user: name.to_owned(),
            administrator: false,
        }
    }

    fn administrator(name: &str) -> Identity {
        Identity {
            user: name.to_owned(),
            administrator: true,
        }
    }

    fn asked_for(roots: &[&str]) -> ScanStart {
        ScanStart {
            asked: Asked::User,
            read_as: ReadAs::Caller,
            archives: true,
            roots: roots.iter().map(|&root| root.to_owned()).collect(),
            roots_more: 0,
            schedule: None,
        }
    }

    fn came_to(files: u64, found: &[(&str, &str)]) -> ScanEnd {
        ScanEnd {
            files,
            detected: found.len() as u64,
            milliseconds: 12,
            found: found
                .iter()
                .map(|&(path, name)| Found {
                    path: path.to_owned(),
                    verdict: "malicious".to_owned(),
                    name: name.to_owned(),
                })
                .collect(),
            found_more: 0,
            folders_left_out: 0,
            files_left_out: 0,
            list_resting: 0,
            why: None,
            places_not_scanned: 0,
            not_scanned: Vec::new(),
            passed_over: Vec::new(),
            list_taken_out: 0,
        }
    }

    fn start_of(scan: &str, who: &Identity) -> String {
        start_line(scan, AT, who, &asked_for(&["/home/x"]))
    }

    fn end_of(scan: &str, who: &Identity) -> String {
        end_line(scan, AT, who, How::Finished, &came_to(3, &[]))
    }

    fn parsed(text: &str) -> Line {
        match read(text) {
            Read::Line(line) => *line,
            other => panic!("{other:?}: {text}"),
        }
    }

    #[test]
    fn a_long_text_keeps_its_beginning_and_its_end() {
        assert_eq!(shortened("short", 16), "short");
        assert_eq!(shortened("exactly sixteen!", 16), "exactly sixteen!");
        let path = format!(
            "C:\\Users\\somebody\\{}\\the-file.exe",
            "deep\\".repeat(100)
        );
        let short = shortened(&path, 64);
        assert!(short.len() <= 64, "{}", short.len());
        assert!(short.starts_with("C:\\Users\\somebody\\"), "{short}");
        assert!(short.ends_with("\\the-file.exe"), "{short}");
        assert!(short.contains(MARK));
        // Between two characters, wherever the cut falls.
        for most in 5..40 {
            let short = shortened(&"\u{62d2}\u{1f600}\u{e9}x".repeat(20), most);
            assert!(short.len() <= most, "{most}: {short}");
            assert!(short.contains(MARK), "{most}: {short}");
        }
    }

    #[test]
    fn the_line_about_a_start_is_never_too_long_whatever_was_asked_for() {
        // As it was asked for, if it fits.
        let who = user(ANN);
        let line = start_line("run-7", AT, &who, &asked_for(&["C:\\Users\\x\\Downloads"]));
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            serde_json::json!({
                "v": 1, "scan": "run-7", "at": AT,
                "start": {
                    "who": ANN, "administrator": false, "asked": "user", "as": "caller",
                    "archives": true, "roots": ["C:\\Users\\x\\Downloads"]
                }
            })
        );

        // As many paths as one request takes, each as long as a path
        // can be, and made of what JSON writes with more bytes than it
        // has: one line, no longer than a line may be, and JSON.
        for filler in ["\\", "\"", "\u{1}", "x", "\u{1f600}"] {
            let root = filler.repeat(32_000 / filler.len());
            let roots: Vec<&str> = (0..64).map(|_| root.as_str()).collect();
            let line = start_line("run-7", AT, &who, &asked_for(&roots));
            assert!(line.len() <= MAX_LINE, "{filler:?}: {}", line.len());
            assert!(!line.contains('\n'));
            let Kind::Start(start) = parsed(&line).kind else {
                panic!("{line}");
            };
            // Every path is accounted for, by name or by count, and
            // at least one is named.
            assert_eq!(
                start.start.roots.len() as u64 + start.start.roots_more,
                64,
                "{filler:?}"
            );
            assert!(!start.start.roots.is_empty(), "{filler:?}");
            assert!(start.start.roots.len() <= NAMED);
            for root in &start.start.roots {
                assert!(
                    root.contains(MARK) && root.len() <= PATH_BYTES,
                    "{filler:?}"
                );
            }
            // Characters that JSON writes as they are leave room for
            // as many paths as a line ever names.
            if filler == "x" {
                assert_eq!(start.start.roots.len(), NAMED);
            }
            assert_eq!(start.who, ANN);
        }

        // A path that is longer than the least a path is given, in a
        // script whose characters take three bytes each: it is whole,
        // because the line has room for it. With its middle gone,
        // nobody would find the folder.
        let japanese = format!(
            "C:\\Users\\{}\\{}",
            "\u{65e5}\u{672c}\u{8a9e}".repeat(35),
            "\u{30d5}\u{30a9}\u{30eb}\u{30c0}"
        );
        assert!(japanese.len() > PATH_BYTES && japanese.chars().count() < 130);
        let line = start_line("run-7", AT, &who, &asked_for(&[&japanese]));
        let Kind::Start(start) = parsed(&line).kind else {
            panic!("{line}");
        };
        assert_eq!(start.start.roots, std::slice::from_ref(&japanese));
        // Eight of them are whole too.
        let eight: Vec<&str> = (0..NAMED).map(|_| japanese.as_str()).collect();
        let line = start_line("run-7", AT, &who, &asked_for(&eight));
        assert!(line.len() <= MAX_LINE);
        let Kind::Start(start) = parsed(&line).kind else {
            panic!("{line}");
        };
        assert_eq!(start.start.roots.len(), NAMED);
        assert!(start.start.roots.iter().all(|root| *root == japanese));
        // A path that no line has room for keeps as much as the most
        // that a path is given, with both its ends.
        let endless = format!("C:\\{}\\the-folder", "d".repeat(5000));
        let line = start_line("run-7", AT, &who, &asked_for(&[&endless]));
        let Kind::Start(start) = parsed(&line).kind else {
            panic!("{line}");
        };
        let [root] = start.start.roots.as_slice() else {
            panic!("{line}");
        };
        assert!(
            root.len() > PATH_BYTES && root.len() <= PATH_ROOM[0],
            "{}",
            root.len()
        );
        assert!(root.starts_with("C:\\ddd") && root.ends_with("d\\the-folder"));
        assert!(root.contains(MARK));
    }

    #[test]
    fn the_line_about_an_end_is_never_too_long_whatever_was_found() {
        let who = administrator(ADMIN);
        let line = end_line(
            "run-7",
            AT,
            &who,
            How::Finished,
            &came_to(1200, &[("C:\\x\\eicar.com", "EICAR-Test-File")]),
        );
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            serde_json::json!({
                "v": 1, "scan": "run-7", "at": AT,
                "end": {
                    "who": ADMIN, "administrator": true, "how": "finished",
                    "files": 1200, "detected": 1, "milliseconds": 12,
                    "found": [{
                        "path": "C:\\x\\eicar.com", "verdict": "malicious",
                        "name": "EICAR-Test-File"
                    }]
                }
            })
        );

        for filler in ["\\", "\"", "\u{1}", "x", "\u{1f600}"] {
            let long = filler.repeat(32_000 / filler.len());
            let found: Vec<(&str, &str)> =
                (0..40).map(|_| (long.as_str(), long.as_str())).collect();
            let mut end = came_to(9, &found);
            end.found_more = 60;
            end.why = Some(long.clone());
            let line = end_line("run-7", AT, &who, How::Failed, &end);
            assert!(line.len() <= MAX_LINE, "{filler:?}: {}", line.len());
            let Kind::End(end) = parsed(&line).kind else {
                panic!("{line}");
            };
            assert_eq!(end.end.found.len() as u64 + end.end.found_more, 100);
            assert!(end.end.found.len() <= NAMED);
            for found in &end.end.found {
                assert!(found.path.contains(MARK) && found.path.len() <= PATH_BYTES);
                assert!(found.name.contains(MARK) && found.name.len() <= NAME_BYTES);
            }
            // Characters that JSON writes as they are leave room for
            // as many files as a line ever names, beside the reason.
            if filler == "x" {
                assert_eq!(end.end.found.len(), NAMED);
            }
            assert_eq!(end.how, How::Failed);
            let why = end.end.why.unwrap();
            assert!(
                why.contains(MARK) && why.len() <= WHY_BYTES,
                "{}",
                why.len()
            );
        }

        // The path of a file that was found is whole if the line has
        // room for it, also when it is longer than the least that a
        // path is given.
        let japanese = format!(
            "C:\\Users\\{}\\{}.exe",
            "\u{65e5}\u{672c}\u{8a9e}".repeat(35),
            "\u{30d5}\u{30a1}\u{30a4}\u{30eb}"
        );
        assert!(japanese.len() > PATH_BYTES);
        let line = end_line(
            "run-7",
            AT,
            &who,
            How::Finished,
            &came_to(9, &[(&japanese, "A.Name"), (&japanese, "A.Name")]),
        );
        let Kind::End(end) = parsed(&line).kind else {
            panic!("{line}");
        };
        assert_eq!(end.end.found.len(), 2);
        assert!(end.end.found.iter().all(|found| found.path == japanese));
    }

    /// The two lines of a scan on a schedule say which schedule
    /// started it, which places it did not scan and why, and what it
    /// passed over inside the others. When a line has no room, paths
    /// of what was passed over go first, then names of places and of
    /// files in turn, a place before a file: the numbers stay.
    #[test]
    fn the_lines_of_a_scan_on_a_schedule_say_its_schedule_and_what_it_passed_over() {
        let nobody = Identity {
            user: String::new(),
            administrator: true,
        };
        let start = ScanStart {
            asked: Asked::Schedule,
            read_as: ReadAs::Service,
            schedule: Some(3),
            ..asked_for(&["D:\\Games"])
        };
        assert_eq!(
            serde_json::from_str::<Value>(&start_line("run-7", AT, &nobody, &start)).unwrap(),
            serde_json::json!({
                "v": 1, "scan": "run-7", "at": AT,
                "start": {
                    "who": "", "administrator": true, "asked": "schedule", "as": "service",
                    "archives": true, "roots": ["D:\\Games"], "schedule": 3
                }
            })
        );

        let passed = |places: usize, place: &str, why: &str| -> Vec<NotScanned> {
            (0..places)
                .map(|_| NotScanned {
                    place: place.to_owned(),
                    why: why.to_owned(),
                })
                .collect()
        };
        let kinds = |path: &str| -> Vec<PassedOver> {
            ["too_deep", "held_back", "in_use"]
                .into_iter()
                .map(|why| PassedOver {
                    why: why.to_owned(),
                    folders: why == "too_deep",
                    count: 40,
                    paths: vec![path.to_owned(); 5],
                })
                .collect()
        };
        let end = ScanEnd {
            places_not_scanned: 2,
            not_scanned: passed(2, "E:\\", "nothing is there"),
            passed_over: kinds("D:\\Games\\a.bin"),
            list_taken_out: 1,
            ..came_to(10, &[])
        };
        let line = end_line("run-7", AT, &nobody, How::Finished, &end);
        let Kind::End(read) = parsed(&line).kind else {
            panic!("{line}");
        };
        assert_eq!(read.end.places_not_scanned, 2);
        assert_eq!(read.end.not_scanned, end.not_scanned);
        assert_eq!(read.end.list_taken_out, 1);
        // A kind each with its number, and a path or two of each.
        assert_eq!(read.end.passed_over.len(), 3);
        for kind in &read.end.passed_over {
            assert_eq!((kind.count, kind.paths.len()), (40, PASSED_OVER_NAMED));
        }
        assert!(read.end.passed_over[0].folders && !read.end.passed_over[1].folders);

        // A line names the first few places, as it names the first few
        // files, and the number is of all of them.
        let many = ScanEnd {
            places_not_scanned: 16,
            not_scanned: passed(16, "E:\\", "nothing is there"),
            ..came_to(10, &[])
        };
        let line = end_line("run-7", AT, &nobody, How::Finished, &many);
        let Kind::End(read) = parsed(&line).kind else {
            panic!("{line}");
        };
        assert_eq!(
            (read.end.places_not_scanned, read.end.not_scanned.len()),
            (16, NAMED)
        );

        // Whatever the places and the paths are, the line fits, and
        // every number is the scan's.
        for filler in ["\\", "\"", "\u{1}", "x", "\u{1f600}"] {
            let long = filler.repeat(32_000 / filler.len());
            let found: Vec<(&str, &str)> =
                (0..40).map(|_| (long.as_str(), long.as_str())).collect();
            let end = ScanEnd {
                places_not_scanned: 16,
                not_scanned: passed(16, &long, &long),
                passed_over: kinds(&long),
                why: Some(long.clone()),
                ..came_to(9, &found)
            };
            let line = end_line("run-7", AT, &nobody, How::Finished, &end);
            assert!(line.len() <= MAX_LINE, "{filler:?}: {}", line.len());
            let Kind::End(read) = parsed(&line).kind else {
                panic!("{line}");
            };
            assert_eq!(read.end.places_not_scanned, 16);
            assert_eq!(read.end.found.len() as u64 + read.end.found_more, 40);
            assert!(read.end.not_scanned.len() <= NAMED);
            for place in &read.end.not_scanned {
                assert!(place.place.len() <= PATH_BYTES && place.why.len() <= REASON_BYTES);
            }
            let counts: Vec<u64> = read.end.passed_over.iter().map(|kind| kind.count).collect();
            assert_eq!(counts, [40, 40, 40]);
            // Names of places and of files went in turn, a place
            // first: neither list is more than one longer than the
            // other, and the files are not the shorter one.
            let (places, files) = (read.end.not_scanned.len(), read.end.found.len());
            assert!(
                files == places || files == places + 1,
                "{places} and {files}"
            );
            if filler == "x" {
                // Some of each are still named beside the reason.
                assert!(places >= 2 && files >= 2, "{places} and {files}");
                // And the paths of what was passed over went before
                // any of them.
                assert!(
                    read.end
                        .passed_over
                        .iter()
                        .all(|kind| kind.paths.is_empty()),
                    "{:?}",
                    read.end.passed_over
                );
            }
        }
    }

    #[test]
    fn a_line_that_cannot_be_read_is_one_of_three_things() {
        let good = start_of("run-1", &user(ANN));
        assert!(matches!(read(&good), Read::Line(_)));

        // Damaged: no JSON, half a line, no layout, or a line of this
        // layout that lacks what its kind has.
        for damaged in [
            "",
            "not JSON",
            &good[..good.len() / 2],
            r#"{"scan":"run-1","at":"x","start":{}}"#,
            r#"{"v":"one","at":"x","gap":{"lines":1}}"#,
            r#"{"v":1,"at":"x","start":{"who":"a"}}"#,
            r#"{"v":1,"at":"x","gap":{}}"#,
            r#"[1]"#,
        ] {
            assert_eq!(read(damaged), Read::Damaged, "{damaged}");
        }
        // Of a newer layout, whatever it holds, or of a kind that this
        // program has never heard of.
        for newer in [
            r#"{"v":2,"at":"x","start":"something else entirely"}"#,
            r#"{"v":99}"#,
            r#"{"v":1,"at":"x","paused":{"scan":"run-1"}}"#,
        ] {
            assert_eq!(read(newer), Read::Newer, "{newer}");
        }

        // Of this layout, with words that this program does not know
        // and a field that it does not know: the scan is kept, and the
        // words are "other".
        let later = r#"{"v":1,"scan":"run-2","at":"x","priority":3,"start":{"who":"a","administrator":false,"asked":"a_watcher","as":"somebody","archives":true,"roots":[],"note":"new"}}"#;
        let Kind::Start(start) = parsed(later).kind else {
            panic!();
        };
        assert_eq!(start.start.asked, Asked::Other);
        assert_eq!(start.start.read_as, ReadAs::Other);
        let later = r#"{"v":1,"scan":"run-2","at":"x","end":{"who":"a","administrator":false,"how":"paused","files":1,"detected":0,"milliseconds":5}}"#;
        let Kind::End(end) = parsed(later).kind else {
            panic!();
        };
        assert_eq!(end.how, How::Other);

        // A line that does not say with which rights the scan was asked
        // for is the administrators'.
        let silent = r#"{"v":1,"scan":"run-3","at":"x","end":{"who":"a","how":"finished","files":1,"detected":0,"milliseconds":5}}"#;
        let Kind::End(end) = parsed(silent).kind else {
            panic!();
        };
        assert!(end.administrator);
    }

    #[test]
    fn the_two_lines_of_a_scan_are_one_entry_and_a_line_alone_is_one_too() {
        let ann = user(ANN);
        let text = [
            // A scan with both lines, around another one's start.
            start_of("run-1", &ann),
            start_of("run-2", &ann),
            end_of("run-1", &ann),
            // An end whose start is not there.
            end_of("run-0", &ann),
            // What cannot be read.
            "half a li".to_owned(),
            r#"{"v":2,"at":"x","start":{}}"#.to_owned(),
            // The service's own lines.
            own_line(AT, Kind::Gap(Gap { lines: 2 })),
            own_line(AT, Kind::Gap(Gap { lines: 1 })),
            // A name that comes again, as it would if two runs began in
            // the same thousandth of a second: a new scan.
            start_of("run-1", &ann),
        ]
        .join("\n");
        let book = book(&text);
        let shape: Vec<(&str, bool, bool)> = book
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.scan.as_str(),
                    entry.start.is_some(),
                    entry.end.is_some(),
                )
            })
            .collect();
        assert_eq!(
            shape,
            [
                ("run-1", true, true),
                ("run-2", true, false),
                ("run-0", false, true),
                ("run-1", true, false),
            ]
        );
        assert_eq!((book.damaged, book.newer, book.unwritten), (1, 1, 3));
        assert_eq!(book.cut, None);
        assert!(book.entries.iter().all(|entry| entry.who() == ANN));
        assert!(book.entries.iter().all(|entry| !entry.administrator()));
    }

    /// The names of the scans in `text` that have a start line, and of
    /// those that have an end line.
    fn left(text: &str) -> (Vec<String>, Vec<String>) {
        let mut starts = Vec::new();
        let mut ends = Vec::new();
        for line in text.lines() {
            if let Read::Line(line) = read(line) {
                match line.kind {
                    Kind::Start(_) => starts.push(line.scan),
                    Kind::End(_) => ends.push(line.scan),
                    _ => {}
                }
            }
        }
        (starts, ends)
    }

    #[test]
    fn a_cut_keeps_the_newest_scans_and_says_how_many_went() {
        let ann = user(ANN);
        let mut text = String::new();
        for number in 0..40 {
            text.push_str(&start_of(&format!("run-{number}"), &ann));
            text.push('\n');
            text.push_str(&end_of(&format!("run-{number}"), &ann));
            text.push('\n');
        }
        // The newest scans, which are the ones that stay, have names of
        // one length.
        let pair = start_of("run-39", &ann).len() + end_of("run-39", &ann).len() + 2;
        let room = text.len() / 2;
        let shorter = cut(&text, &BTreeSet::new(), room, "2026-12-22T20:00:00Z");

        // The first line says how many scans went, and when.
        let first = shorter.text.lines().next().unwrap();
        let Kind::Cut(removed) = parsed(first).kind else {
            panic!("{first}");
        };
        assert_eq!(removed.scans, shorter.scans);
        assert_eq!(parsed(first).at, "2026-12-22T20:00:00Z");
        // As many as there is room for are left: the newest, whole, in
        // their order.
        let (starts, ends) = left(&shorter.text);
        assert_eq!(starts, ends);
        assert_eq!(starts.len() as u64 + shorter.scans, 40);
        assert_eq!(starts.len(), room / pair);
        assert_eq!(starts.len(), 19);
        let expected: Vec<String> = (40 - starts.len()..40)
            .map(|number| format!("run-{number}"))
            .collect();
        assert_eq!(starts, expected);
        assert_eq!(shorter.text.len(), first.len() + 1 + 19 * pair);

        // A second cut adds to the count of the first, so that what a
        // reader is told does not get smaller.
        let again = cut(&shorter.text, &BTreeSet::new(), room / 2, AT);
        let Kind::Cut(total) = parsed(again.text.lines().next().unwrap()).kind else {
            panic!();
        };
        assert_eq!(total.scans, shorter.scans + again.scans);
        assert_eq!(left(&again.text).0.len() as u64 + total.scans, 40);
        // One line about cuts, and it is the first.
        assert_eq!(
            again
                .text
                .lines()
                .filter(|line| matches!(read(line), Read::Line(line) if matches!(line.kind, Kind::Cut(_))))
                .count(),
            1
        );
    }

    #[test]
    fn one_users_many_scans_do_not_push_out_another_users_few() {
        // Ann's five scans, one of which found something, and then
        // Ben's program, which scans without end. The file is cut
        // again and again.
        let ann = user(ANN);
        let ben = user(BEN);
        let mut text = String::new();
        for number in 0..5 {
            text.push_str(&start_of(&format!("ann-{number}"), &ann));
            text.push('\n');
            text.push_str(&end_line(
                &format!("ann-{number}"),
                AT,
                &ann,
                How::Finished,
                &came_to(3, &[("/home/ann/found", "EICAR-Test-File")]),
            ));
            text.push('\n');
        }
        let anns = text.len();
        let room = anns * 4;
        // A cut leaves no more than there is room for, and no less than
        // fits: what one user does not need of a share goes to the
        // newest scans of the others. The largest scan that could have
        // been left out is one of those that are made below.
        let largest = start_of("ben-late-399", &ben).len() + end_of("ben-late-399", &ben).len() + 2;
        let cut_to_the_room = |text: &str| -> String {
            let shorter = cut(text, &BTreeSet::new(), room, AT);
            let first = shorter.text.lines().next().unwrap().len() + 1;
            let kept = shorter.text.len() - first;
            assert!(kept <= room, "{kept} of {room}");
            assert!(kept + largest > room, "{kept} of {room}");
            shorter.text
        };
        let mut cuts = 0;
        for number in 0..2000 {
            text.push_str(&start_of(&format!("ben-{number}"), &ben));
            text.push('\n');
            text.push_str(&end_of(&format!("ben-{number}"), &ben));
            text.push('\n');
            if text.len() > room * 2 {
                text = cut_to_the_room(&text);
                cuts += 1;
            }
        }
        assert!(cuts > 10, "{cuts}");
        let (starts, ends) = left(&text);
        for number in 0..5 {
            assert!(starts.contains(&format!("ann-{number}")), "{starts:?}");
            assert!(ends.contains(&format!("ann-{number}")));
        }
        // Ben has what room was left, and it is his newest.
        assert!(starts.contains(&"ben-1999".to_owned()));
        assert!(!starts.contains(&"ben-0".to_owned()));

        // With three users each has a third to begin with, and a user
        // who needs less leaves the rest to the others.
        let cid = user("S-1-5-21-7-7-7-1003");
        for number in 0..400 {
            for (name, who) in [("ben", &ben), ("cid", &cid)] {
                text.push_str(&start_of(&format!("{name}-late-{number}"), who));
                text.push('\n');
                text.push_str(&end_of(&format!("{name}-late-{number}"), who));
                text.push('\n');
            }
            if text.len() > room * 2 {
                text = cut_to_the_room(&text);
            }
        }
        let (starts, _) = left(&text);
        for number in 0..5 {
            assert!(starts.contains(&format!("ann-{number}")), "{starts:?}");
        }
        let of = |name: &str| starts.iter().filter(|scan| scan.starts_with(name)).count();
        assert!(of("ben") > 0 && of("cid") > 0);
        assert!(
            of("ben").abs_diff(of("cid")) <= 2,
            "{} {}",
            of("ben"),
            of("cid")
        );
    }

    #[test]
    fn a_cut_keeps_what_is_held_open_and_takes_a_scan_whole() {
        let ann = user(ANN);
        // A scan that began long ago and still runs, one that began
        // long ago and has just ended, and many in between. Before them
        // all, a scan that ended long ago and has the name of one that
        // runs now, as it can after a clock was set back: its end is
        // in the file, so nothing holds it open.
        let long_ago = "2026-12-21T08:00:00Z";
        let old_start = start_line("run-new-open", long_ago, &ann, &asked_for(&["/home/x"]));
        let mut text = String::new();
        text.push_str(&old_start);
        text.push('\n');
        text.push_str(&end_line(
            "run-new-open",
            long_ago,
            &ann,
            How::Finished,
            &came_to(3, &[]),
        ));
        text.push('\n');
        text.push_str(&start_of("run-old-open", &ann));
        text.push('\n');
        text.push_str(&start_of("run-old-ended", &ann));
        text.push('\n');
        for number in 0..60 {
            text.push_str(&start_of(&format!("run-{number}"), &ann));
            text.push('\n');
            text.push_str(&end_of(&format!("run-{number}"), &ann));
            text.push('\n');
        }
        text.push_str(&end_of("run-old-ended", &ann));
        text.push('\n');
        // A scan that is held open and whose start is among the newest
        // anyway.
        text.push_str(&start_of("run-new-open", &ann));
        text.push('\n');

        let open: BTreeSet<String> = ["run-old-open", "run-new-open", "run-not-in-the-file"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let shorter = cut(&text, &open, text.len() / 4, AT);
        let (starts, ends) = left(&shorter.text);
        // The open ones are there, once each, and of the name that came
        // twice it is the one that runs: the old one's end went with it.
        for name in ["run-old-open", "run-new-open"] {
            assert_eq!(
                starts.iter().filter(|scan| *scan == name).count(),
                1,
                "{name}"
            );
        }
        assert!(!ends.contains(&"run-new-open".to_owned()));
        assert!(!shorter.text.contains(&old_start));
        // The one that has just ended is the newest scan by its last
        // line, and it stays with both its lines.
        assert!(starts.contains(&"run-old-ended".to_owned()));
        assert!(ends.contains(&"run-old-ended".to_owned()));
        // Nothing is half there: every end has its start.
        for end in &ends {
            assert!(starts.contains(end), "{end}");
        }
        // And the lines are in the order they were in.
        let places: Vec<usize> = shorter
            .text
            .lines()
            .skip(1)
            .map(|line| text.find(line).unwrap())
            .collect();
        let mut sorted = places.clone();
        sorted.sort_unstable();
        assert_eq!(places, sorted);
        assert!(shorter.scans > 30);
    }

    #[test]
    fn a_cut_rewrites_no_line_and_carries_what_the_dropped_ones_said() {
        let ann = user(ANN);
        let unreadable_old = "half a line that was never finis";
        let newer_old = r#"{"v":7,"at":"x","something":"that a later Warden wrote"}"#;
        let unreadable_new = "another half li";
        let newer_new = r#"{"v":7,"at":"y","something":"else"}"#;
        let mut lines = vec![
            own_line(
                AT,
                Kind::Cut(Removed {
                    scans: 11,
                    unwritten: 2,
                }),
            ),
            unreadable_old.to_owned(),
            newer_old.to_owned(),
            own_line(AT, Kind::Gap(Gap { lines: 5 })),
        ];
        for number in 0..30 {
            lines.push(start_of(&format!("run-{number}"), &ann));
            lines.push(end_of(&format!("run-{number}"), &ann));
        }
        lines.push(own_line(AT, Kind::Gap(Gap { lines: 3 })));
        lines.push(unreadable_new.to_owned());
        lines.push(newer_new.to_owned());
        lines.push(start_of("run-30", &ann));
        let text = lines.join("\n") + "\n";

        let shorter = cut(&text, &BTreeSet::new(), text.len() / 3, AT);
        // What was kept is byte for byte what it was.
        for line in shorter.text.lines().skip(1) {
            assert!(lines.contains(&line.to_owned()), "{line}");
        }
        // The new ones stayed, the old ones went.
        assert!(shorter.text.contains(unreadable_new));
        assert!(shorter.text.contains(newer_new));
        assert!(!shorter.text.contains(unreadable_old));
        assert!(!shorter.text.contains(newer_old));
        // The count of the cut before is in the new one, with the lines
        // that the dropped gap line spoke of. The gap line that stayed
        // still speaks for itself.
        let Kind::Cut(removed) = parsed(shorter.text.lines().next().unwrap()).kind else {
            panic!();
        };
        assert_eq!(removed.scans, 11 + shorter.scans);
        assert_eq!(removed.unwritten, 2 + 5);
        let book = book(&shorter.text);
        assert_eq!(book.unwritten, 3);
        assert_eq!(book.cut.unwrap().1, removed);
        assert_eq!((book.damaged, book.newer), (1, 1));
    }

    fn kept_in(dir: &Path, limit: u64) -> Kept {
        Kept::open(dir.join(USERS_FILE), limit, None, Duration::ZERO).0
    }

    #[test]
    fn a_file_is_made_by_its_first_line_and_cut_when_it_is_full() {
        let dir = tempfile::tempdir().unwrap();
        let ann = user(ANN);
        let pair = (start_of("run-0", &ann).len() + end_of("run-0", &ann).len() + 2) as u64;
        let limit = pair * 20;
        let mut kept = kept_in(dir.path(), limit);
        assert!(kept.is_kept());
        assert!(!kept.path.exists());

        for number in 0..200 {
            kept.add(&start_of(&format!("run-{number}"), &ann), AT)
                .unwrap();
            kept.add(&end_of(&format!("run-{number}"), &ann), AT)
                .unwrap();
            let size = fs::metadata(&kept.path).unwrap().len();
            assert!(size <= limit, "{size}");
            assert_eq!(size, kept.bytes);
        }
        let book = book(&fs::read_to_string(&kept.path).unwrap());
        let (_, removed) = book.cut.unwrap();
        assert_eq!(removed.scans + book.entries.len() as u64, 200);
        assert_eq!(book.entries.last().unwrap().scan, "run-199");
        assert!(book.entries.len() >= 9, "{}", book.entries.len());
        assert_eq!((book.damaged, book.newer, book.unwritten), (0, 0, 0));
        // Nothing else is left in the folder.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(kept.notes_for_administrators(USERS_FILE).is_empty());

        // The next service that opens the file adds to it.
        drop(kept);
        let mut kept = kept_in(dir.path(), limit);
        kept.add(&start_of("later-1", &ann), AT).unwrap();
        let after = book_of(&kept);
        assert_eq!(after.entries.last().unwrap().scan, "later-1");
        assert!(after.entries.len() > 1);
    }

    fn book_of(kept: &Kept) -> Book {
        book(&fs::read_to_string(&kept.path).unwrap())
    }

    #[test]
    fn a_line_that_cannot_be_written_is_counted_and_the_next_one_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let ann = user(ANN);
        let mut kept = kept_in(dir.path(), 64 * 1024);
        kept.add(&start_of("run-1", &ann), AT).unwrap();

        // A line that is longer than a line may be is refused: the
        // lines that the history makes never are, and this is what
        // keeps a line that somebody else made from being cut in two.
        assert!(kept.add(&"x".repeat(MAX_LINE + 1), AT).is_err());
        assert!(kept.add(&"x".repeat(MAX_LINE + 1), AT).is_err());
        assert_eq!((kept.unwritten, kept.unmarked), (2, 2));
        let notes = kept.notes_for_administrators(USERS_FILE);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with("2 lines since the service started could not be written"),
            "{notes:?}"
        );
        assert!(kept.lacks_something());

        // The next line that is written is preceded by one that says
        // how many are missing before it.
        kept.add(&end_of("run-1", &ann), AT).unwrap();
        assert_eq!((kept.unwritten, kept.unmarked), (2, 0));
        let text = fs::read_to_string(&kept.path).unwrap();
        let kinds: Vec<&str> = text
            .lines()
            .map(|line| match parsed(line).kind {
                Kind::Start(_) => "start",
                Kind::End(_) => "end",
                Kind::Gap(gap) => {
                    assert_eq!(gap.lines, 2);
                    "gap"
                }
                Kind::Cut(_) => "cut",
            })
            .collect();
        assert_eq!(kinds, ["start", "gap", "end"]);
        assert_eq!(book_of(&kept).unwritten, 2);
        // Said once.
        kept.add(&start_of("run-2", &ann), AT).unwrap();
        assert_eq!(book_of(&kept).unwritten, 2);
    }

    #[test]
    fn a_file_that_another_program_holds_is_tried_again_with_every_line() {
        let dir = tempfile::tempdir().unwrap();
        let ann = user(ANN);
        let holder = Held::at(&dir.path().join(USERS_FILE));
        let mut kept = kept_in(dir.path(), 64 * 1024);
        assert!(kept.is_kept());
        assert!(kept.not_opened.is_some());
        assert!(kept.add(&start_of("run-1", &ann), AT).is_err());
        assert!(kept.not_opened.is_some());
        assert!(
            kept.notes_for_administrators(USERS_FILE)
                .iter()
                .any(|note| note.contains("could not be opened (")
                    && note.ends_with("until it opens, scans leave no line there")),
            "{:?}",
            kept.notes_for_administrators(USERS_FILE)
        );

        drop(holder);
        kept.add(&end_of("run-1", &ann), AT).unwrap();
        assert_eq!(kept.not_opened, None);
        let book = book_of(&kept);
        // The end is there, alone, after a line that says that one is
        // missing.
        assert_eq!(book.unwritten, 1);
        assert_eq!(book.entries.len(), 1);
        assert!(book.entries[0].start.is_none() && book.entries[0].end.is_some());
    }

    #[test]
    fn a_file_that_cannot_be_cut_grows_and_is_not_cut_at_with_every_line() {
        let dir = tempfile::tempdir().unwrap();
        let ann = user(ANN);
        let line = start_of("run-0", &ann);
        let each = line.len() as u64 + 1;
        let limit = each * 16;
        let mut kept = kept_in(dir.path(), limit);
        // A folder with something in it where the new file is to be
        // made: no cut can be written. It stands in for a file that
        // cannot be put in place.
        let in_the_way = dir.path().join(format!("{USERS_FILE}.new"));
        fs::create_dir(&in_the_way).unwrap();
        fs::write(in_the_way.join("something"), "").unwrap();

        // The file fills, cannot be cut, and is added to past its size.
        let mut written = 0_u64;
        while kept.not_cut.is_none() {
            kept.add(&line, AT).unwrap();
            written += 1;
            assert!(written < 100);
        }
        assert_eq!(written, 17);
        let tried_at = kept.bytes;
        let again_from = kept.cut_again_from;
        assert_eq!(again_from, tried_at - each + limit / CUT_AGAIN_AFTER_ONE_IN);
        let notes = kept.notes_for_administrators(USERS_FILE);
        assert!(
            notes
                .iter()
                .any(|note| note.contains("is longer than it is meant to get")),
            "{notes:?}"
        );
        // Until it has grown by a piece of its size, the cut is not
        // tried again: the way is cleared, and the file still grows.
        fs::remove_file(in_the_way.join("something")).unwrap();
        fs::remove_dir(&in_the_way).unwrap();
        kept.add(&line, AT).unwrap();
        assert!(kept.not_cut.is_some());
        assert_eq!(kept.bytes, tried_at + each);
        // Then it is, and the file is short again.
        while kept.not_cut.is_some() {
            kept.add(&line, AT).unwrap();
        }
        assert!(kept.bytes <= limit, "{}", kept.bytes);
        assert!(kept.bytes < tried_at);
        assert!(kept.notes_for_administrators(USERS_FILE).is_empty());

        // A file that can never be cut is added to until it is several
        // times its size, and then not any more: the lines are refused
        // and counted, and nobody is told that the history is whole.
        fs::create_dir(&in_the_way).unwrap();
        fs::write(in_the_way.join("something"), "").unwrap();
        let mut refused = 0_u64;
        let mut longest_without_a_try = 0;
        for _ in 0..200 {
            if kept.add(&line, AT).is_err() {
                refused += 1;
                // The cut is not tried with every line that is
                // refused: a try reads the whole file.
                longest_without_a_try = longest_without_a_try.max(kept.refused);
            }
        }
        assert!(refused > 100, "{refused}");
        assert_eq!(longest_without_a_try, AT_ITS_LARGEST_TRY_EVERY);
        let size = fs::metadata(&kept.path).unwrap().len();
        assert!(size <= limit * MOST_TIMES_ITS_SIZE, "{size}");
        assert!(size > limit * (MOST_TIMES_ITS_SIZE - 1), "{size}");
        assert!(kept.lacks_something());
        assert!(kept.unwritten >= refused);

        // What was in the way is gone. The file has no size left to
        // grow by, so nothing but a refused line can set the next try
        // off: one of every so many does, the file is cut, and lines
        // go in again without the service having been started anew.
        fs::remove_file(in_the_way.join("something")).unwrap();
        fs::remove_dir(&in_the_way).unwrap();
        let mut went_in = false;
        for _ in 0..=AT_ITS_LARGEST_TRY_EVERY {
            if kept.add(&line, AT).is_ok() {
                went_in = true;
                break;
            }
            refused += 1;
        }
        assert!(went_in, "{refused} lines refused, and none went in");
        assert!(kept.bytes <= limit, "{}", kept.bytes);
        assert_eq!(kept.not_cut, None);
        // The line that went in comes after one that says how many are
        // missing before it.
        let text = fs::read_to_string(&kept.path).unwrap();
        let last_two: Vec<&str> = text.lines().rev().take(2).collect();
        assert_eq!(last_two[0], line);
        let Kind::Gap(gap) = parsed(last_two[1]).kind else {
            panic!("{}", last_two[1]);
        };
        assert_eq!(gap.lines, refused);
        // And the note about a file that is too long is gone.
        let notes = kept.notes_for_administrators(USERS_FILE);
        assert!(
            !notes
                .iter()
                .any(|note| note.contains("longer than it is meant to get")),
            "{notes:?}"
        );
    }

    #[test]
    fn a_cut_that_makes_no_room_is_not_made_again_with_every_line() {
        let dir = tempfile::tempdir().unwrap();
        let ann = user(ANN);
        let each = start_of("run-00", &ann).len() as u64 + 1;
        let limit = each * 32;
        let mut kept = kept_in(dir.path(), limit);
        let cut_at = |kept: &Kept| -> Option<String> {
            let text = fs::read_to_string(&kept.path).unwrap();
            let first = parsed(text.lines().next().unwrap());
            matches!(first.kind, Kind::Cut(_)).then_some(first.at)
        };
        // More scans than the file holds, and all of them run: their
        // start lines stay, whatever a cut does.
        for number in 0..37 {
            let name = format!("run-{number:02}");
            kept.add(&start_of(&name, &ann), &format!("line {number}"))
                .unwrap();
            kept.open.insert(name);
            let expected = match number {
                0..=31 => None,
                // The line that did not fit set a cut off, which took
                // nothing away.
                32..=35 => Some("line 32"),
                // The next cut is made when the file has grown by a
                // piece of its size, and not before.
                _ => Some("line 36"),
            };
            assert_eq!(cut_at(&kept).as_deref(), expected, "{number}");
        }
        let book = book_of(&kept);
        assert_eq!(book.entries.len(), 37);
        assert_eq!(book.cut.unwrap().1, Removed::default());
        // The file is longer than it is meant to get, and no cut has
        // failed.
        assert!(kept.bytes > limit);
        assert_eq!(kept.not_cut, None);

        // When the scans have ended, the next cut makes room.
        for number in 0..37 {
            let name = format!("run-{number:02}");
            kept.add(&end_of(&name, &ann), "later").unwrap();
            kept.open.remove(&name);
        }
        assert!(kept.bytes <= limit, "{}", kept.bytes);
    }

    fn history_in(dir: &Path, run: &str, limit: u64) -> History {
        History::open(dir, run, limit, None, Duration::ZERO).0
    }

    #[test]
    fn a_caller_is_told_of_its_own_scans_and_an_administrator_of_everybodys() {
        let dir = tempfile::tempdir().unwrap();
        let history = history_in(dir.path(), "run", 64 * 1024);
        let ann = user(ANN);
        let ben = user(BEN);
        let admin = administrator(ADMIN);
        // Ann with an administrator's rights is the same user to
        // Windows, and her scans with them are the administrators'.
        let ann_with_rights = administrator(ANN);

        // All in one second, as quick scans are: the times do not say
        // which was first.
        let start = asked_for(&["/home/x"]);
        let callers = [&ann, &ben, &admin, &ann, &ann_with_rights];
        for (number, who) in callers.iter().enumerate() {
            let job = number as u64 + 1;
            history.started(job, AT, who, &start).unwrap();
            history
                .ended(job, AT, who, How::Finished, &came_to(job, &[]))
                .unwrap();
        }

        // Ann is told of her two scans without the rights, in their
        // order, and of nothing else: no name of a scan, no count that
        // is about anybody else's.
        let hers = history.read(&ann, 0);
        assert_eq!(hers.omitted, 0);
        assert_eq!(hers.notes, Vec::<String>::new());
        assert_eq!(hers.scans.len(), 2);
        for scan in &hers.scans {
            assert_eq!((scan.who.as_str(), scan.administrator), (ANN, false));
            assert_eq!(scan.scan, "");
            assert_eq!(scan.ending, Ending::Finished);
        }
        assert_eq!(hers.scans[0].end.as_ref().unwrap().files, 1);
        assert_eq!(hers.scans[1].end.as_ref().unwrap().files, 4);
        // With a limit, what is left out is counted among her own.
        let newest = history.read(&ann, 1);
        assert_eq!(newest.scans.len(), 1);
        assert_eq!(newest.scans[0].end.as_ref().unwrap().files, 4);
        assert_eq!(newest.omitted, 1);
        // Ben has one.
        assert_eq!(history.read(&ben, 0).scans.len(), 1);
        // Somebody who never scanned has none, and is not told that
        // there are any.
        let nobody = history.read(&user("S-1-5-21-7-7-7-1009"), 0);
        assert_eq!((nobody.scans.len(), nobody.omitted), (0, 0));
        assert_eq!(nobody.notes, Vec::<String>::new());

        // An administrator is told of all five, in the order in which
        // they ran across the two files, with their names.
        let all = history.read(&admin, 0);
        assert_eq!(all.omitted, 0);
        let order: Vec<(&str, &str, bool)> = all
            .scans
            .iter()
            .map(|scan| (scan.scan.as_str(), scan.who.as_str(), scan.administrator))
            .collect();
        assert_eq!(
            order,
            [
                ("run-1", ANN, false),
                ("run-2", BEN, false),
                ("run-3", ADMIN, true),
                ("run-4", ANN, false),
                ("run-5", ANN, true),
            ]
        );
        let last_two = history.read(&ann_with_rights, 2);
        assert_eq!(last_two.omitted, 3);
        assert_eq!(last_two.scans[0].scan, "run-4");

        // The scans with the rights are in a file of their own.
        let users = fs::read_to_string(dir.path().join(USERS_FILE)).unwrap();
        let administrators = fs::read_to_string(dir.path().join(ADMINISTRATORS_FILE)).unwrap();
        assert_eq!(users.lines().count(), 6);
        assert_eq!(administrators.lines().count(), 4);
        assert!(!users.contains(ADMIN));
    }

    #[test]
    fn between_two_files_the_names_decide_and_each_file_keeps_its_order() {
        let shown = |name: &str, started: &str| Shown {
            name: name.to_owned(),
            scan: PastScan {
                scan: String::new(),
                started: started.to_owned(),
                ended: String::new(),
                who: ANN.to_owned(),
                administrator: false,
                ending: Ending::Finished,
                start: None,
                end: None,
            },
            bytes: 1,
        };
        let names =
            |list: Vec<Shown>| -> Vec<String> { list.into_iter().map(|one| one.name).collect() };
        // Two runs of the service. In each, the jobs count up for both
        // files, and 10 comes after 9. All of one second.
        let users = vec![
            shown("20261222T190000.000Z-1", AT),
            shown("20261222T190000.000Z-9", AT),
            shown("20261222T200000.000Z-2", AT),
        ];
        let administrators = vec![
            shown("20261222T190000.000Z-2", AT),
            shown("20261222T190000.000Z-10", AT),
            shown("20261222T200000.000Z-1", AT),
        ];
        let expected = [
            "20261222T190000.000Z-1",
            "20261222T190000.000Z-2",
            "20261222T190000.000Z-9",
            "20261222T190000.000Z-10",
            "20261222T200000.000Z-1",
            "20261222T200000.000Z-2",
        ];
        assert_eq!(
            names(merge(users.clone(), administrators.clone())),
            expected
        );
        assert_eq!(names(merge(administrators, users)), expected);

        // A file whose own order is not the order of its names, as it
        // is after a clock was set back between two runs: its order is
        // kept, and the other file's scans go in where they fit.
        let users = vec![
            shown("20261222T200000.000Z-1", AT),
            shown("20261222T190000.000Z-1", AT),
        ];
        let administrators = vec![shown("20261222T193000.000Z-1", AT)];
        assert_eq!(
            names(merge(users, administrators)),
            [
                "20261222T193000.000Z-1",
                "20261222T200000.000Z-1",
                "20261222T190000.000Z-1",
            ]
        );

        // A name that does not say: the times decide.
        let users = vec![shown("something else", "2026-12-22T19:00:05Z")];
        let administrators = vec![
            shown("20261222T190000.000Z-1", "2026-12-22T19:00:01Z"),
            shown("20261222T190000.000Z-2", "2026-12-22T19:00:09Z"),
        ];
        assert_eq!(
            names(merge(users, administrators)),
            [
                "20261222T190000.000Z-1",
                "something else",
                "20261222T190000.000Z-2",
            ]
        );
    }

    #[test]
    fn a_scan_without_an_end_runs_or_was_cut_off_or_lost_its_last_line() {
        let dir = tempfile::tempdir().unwrap();
        let ann = user(ANN);
        let start = asked_for(&["/home/x"]);
        {
            // A run of the service that ends while a scan runs.
            let before = history_in(dir.path(), "before", 64 * 1024);
            before.started(1, AT, &ann, &start).unwrap();
            before.started(2, AT, &ann, &start).unwrap();
            before
                .ended(2, AT, &ann, How::Stopped, &came_to(0, &[]))
                .unwrap();
            assert_eq!(before.read(&ann, 0).scans[0].ending, Ending::Running);
        }
        let history = history_in(dir.path(), "now", 64 * 1024);
        // A scan of this run that runs.
        history.started(1, AT, &ann, &start).unwrap();
        // One whose end line cannot be written: it is longer than a
        // line may be only if something is wrong, so the file is held
        // for that moment.
        history.started(2, AT, &ann, &start).unwrap();
        {
            let _holder = hold_writes(&history, &ann);
            assert!(
                history
                    .ended(2, AT, &ann, How::Finished, &came_to(1, &[]))
                    .is_err()
            );
        }
        // One that failed, with why.
        history.started(3, AT, &ann, &start).unwrap();
        let mut failed = came_to(0, &[]);
        failed.why = Some("no such folder".to_owned());
        history.ended(3, AT, &ann, How::Failed, &failed).unwrap();

        let told = history.read(&ann, 0);
        let endings: Vec<Ending> = told.scans.iter().map(|scan| scan.ending).collect();
        assert_eq!(
            endings,
            [
                Ending::Unfinished,
                Ending::Stopped,
                Ending::Running,
                Ending::EndNotWritten,
                Ending::Failed,
            ]
        );
        assert_eq!(
            told.scans[4].end.as_ref().unwrap().why.as_deref(),
            Some("no such folder")
        );
        // The user is told that something is missing, without a number.
        assert_eq!(
            told.notes,
            ["the history of scans is not whole: scans of yours may be missing from it"]
        );
        // An administrator is told how much.
        let notes = history.read(&administrator(ADMIN), 0).notes;
        assert!(
            notes
                .iter()
                .any(|note| note
                    .starts_with("1 line since the service started could not be written")),
            "{notes:?}"
        );

        // After this run, the scan that still ran and the one whose end
        // was not written both read as cut off: nothing else is known.
        drop(history);
        let later = history_in(dir.path(), "later", 64 * 1024);
        let endings: Vec<Ending> = later
            .read(&ann, 0)
            .scans
            .iter()
            .map(|scan| scan.ending)
            .collect();
        assert_eq!(
            endings,
            [
                Ending::Unfinished,
                Ending::Stopped,
                Ending::Unfinished,
                Ending::Unfinished,
                Ending::Failed,
            ]
        );
    }

    /// Makes the next line of `who`'s file fail, for as long as what
    /// comes back is kept: the file is taken away from under the
    /// history and a folder is put where it was.
    fn hold_writes(history: &History, who: &Identity) -> impl Drop {
        struct Back(PathBuf, PathBuf);
        impl Drop for Back {
            fn drop(&mut self) {
                let _ = fs::remove_dir(&self.0);
                fs::rename(&self.1, &self.0).unwrap();
            }
        }
        let mut file = history.file_of(who);
        let path = file.path.clone();
        let away = path.with_extension("away");
        file.file = None;
        fs::rename(&path, &away).unwrap();
        fs::create_dir(&path).unwrap();
        Back(path, away)
    }

    #[test]
    fn an_answer_holds_so_many_scans_and_so_many_bytes_and_counts_the_rest_of_the_callers_own() {
        let dir = tempfile::tempdir().unwrap();
        let history = history_in(dir.path(), "run", 8 * 1024 * 1024);
        let ann = user(ANN);
        let ben = user(BEN);
        // Paths that make a line as long as a line gets.
        let long = "x".repeat(300);
        let roots: Vec<&str> = (0..8).map(|_| long.as_str()).collect();
        let start = asked_for(&roots);
        let found: Vec<(&str, &str)> = (0..8).map(|_| (long.as_str(), "a-name")).collect();
        let end = came_to(9, &found);
        for job in 0..300_u64 {
            // Ben scans three times as often as Ann.
            let who = if job % 4 == 0 { &ann } else { &ben };
            history.started(job, AT, who, &start).unwrap();
            history.ended(job, AT, who, How::Finished, &end).unwrap();
        }

        // Ann has 75. An answer holds fewer than that many of this
        // size, and says how many of hers it leaves out, which says
        // nothing about Ben's 225.
        let hers = history.read(&ann, 0);
        assert!(hers.scans.iter().all(|scan| scan.who == ANN));
        assert_eq!(hers.scans.len() as u64 + hers.omitted, 75);
        assert!(hers.omitted > 0, "{}", hers.scans.len());
        let size = serde_json::to_string(&hers).unwrap().len();
        assert!(size <= ANSWER_BYTES + ANSWER_BYTES / 4, "{size}");
        assert!(size > ANSWER_BYTES / 2, "{size}");
        // The newest are the ones that are there.
        assert_eq!(
            history.read(&ann, 3).scans,
            hers.scans[hers.scans.len() - 3..]
        );
        assert_eq!(history.read(&ann, 3).omitted, 72);
        // And no answer is longer than a message may be, whoever asks.
        let all = history.read(&administrator(ADMIN), 0);
        assert_eq!(all.scans.len() as u64 + all.omitted, 300);
        assert!(serde_json::to_string(&all).unwrap().len() < warden_ipc::MAX_FRAME / 2);
        // A scan alone that is larger than the bound is still shown.
        assert_eq!(history.read(&ann, 1).scans.len(), 1);
    }

    #[test]
    fn an_answer_holds_at_most_so_many_scans_however_many_are_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        let history = history_in(dir.path(), "run", 8 * 1024 * 1024);
        let ann = user(ANN);
        let start = asked_for(&["/home/x"]);
        for job in 0..MAX_SCANS as u64 + 44 {
            history.started(job, AT, &ann, &start).unwrap();
            history
                .ended(job, AT, &ann, How::Finished, &came_to(job, &[]))
                .unwrap();
        }
        for limit in [0, MAX_SCANS, MAX_SCANS + 1, usize::MAX] {
            let told = history.read(&ann, limit);
            assert_eq!((told.scans.len(), told.omitted), (MAX_SCANS, 44), "{limit}");
            // The newest.
            assert_eq!(told.scans[0].end.as_ref().unwrap().files, 44);
        }
        let told = history.read(&ann, 10);
        assert_eq!(
            (told.scans.len(), told.omitted),
            (10, MAX_SCANS as u64 + 34)
        );
    }

    #[test]
    fn a_line_that_does_not_say_the_rights_is_shown_to_administrators_only() {
        let dir = tempfile::tempdir().unwrap();
        let ann = user(ANN);
        // The users' file, with three scans that say they are Ann's:
        // one as the history writes it, one whose lines do not say with
        // which rights it was asked for, and one whose lines say that
        // it was asked for with an administrator's. The last two are
        // not lines that this program writes into this file.
        let silent = |text: String| text.replace(r#""administrator":false,"#, "");
        let with_rights =
            |text: String| text.replace(r#""administrator":false"#, r#""administrator":true"#);
        let lines = [
            start_of("old-1", &ann),
            end_of("old-1", &ann),
            silent(start_of("old-2", &ann)),
            silent(end_of("old-2", &ann)),
            with_rights(start_of("old-3", &ann)),
            with_rights(end_of("old-3", &ann)),
        ];
        assert!(
            !lines[2].contains("administrator") && lines[4].contains(r#""administrator":true"#)
        );
        fs::write(dir.path().join(USERS_FILE), lines.join("\n") + "\n").unwrap();
        let history = history_in(dir.path(), "run", 64 * 1024);

        // Ann is shown the one that is hers beyond doubt, and is not
        // told that there are others.
        let hers = history.read(&ann, 0);
        assert_eq!((hers.scans.len(), hers.omitted), (1, 0));
        assert_eq!(hers.notes, Vec::<String>::new());
        // An administrator is shown all three, the two as scans that
        // were asked for with the rights.
        let all = history.read(&administrator(ADMIN), 0);
        let told: Vec<(&str, bool)> = all
            .scans
            .iter()
            .map(|scan| (scan.scan.as_str(), scan.administrator))
            .collect();
        assert_eq!(told, [("old-1", false), ("old-2", true), ("old-3", true)]);
    }

    #[test]
    fn a_file_that_cannot_be_read_at_the_moment_is_said_to_be_missing_from_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        let history = history_in(dir.path(), "run", 64 * 1024);
        let ann = user(ANN);
        let admin = administrator(ADMIN);
        let start = asked_for(&["/home/x"]);
        for (job, who) in [(1, &ann), (2, &admin)] {
            history.started(job, AT, who, &start).unwrap();
            history
                .ended(job, AT, who, How::Finished, &came_to(1, &[]))
                .unwrap();
        }
        assert_eq!(history.read(&ann, 0).scans.len(), 1);

        // The users' file cannot be read for a moment. An empty list
        // alone would say that the user never scanned.
        {
            let _away = hold_writes(&history, &ann);
            let hers = history.read(&ann, 0);
            assert_eq!(hers.scans.len(), 0);
            assert_eq!(
                hers.notes,
                ["the history of scans is not whole: scans of yours may be missing from it"]
            );
            // An administrator is told which file and why, and is shown
            // what the other file has.
            let all = history.read(&admin, 0);
            assert_eq!(all.scans.len(), 1);
            assert!(
                all.notes
                    .iter()
                    .any(|note| note.starts_with(
                        "scans-users.jsonl, of the history of scans, could not be read ("
                    ) && note.ends_with("): the scans in it are missing here")),
                "{:?}",
                all.notes
            );
        }
        // And then it can be read again.
        let hers = history.read(&ann, 0);
        assert_eq!((hers.scans.len(), hers.notes.len()), (1, 0));
    }

    #[test]
    fn each_file_stands_for_itself_and_a_history_that_is_not_kept_says_so() {
        // The users' file is in the way: the service is refused the
        // look at it and cannot move it.
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(USERS_FILE), "lines that nobody may read\n").unwrap();
        fs::write(
            dir.path().join(format!("{USERS_FILE}.broken-{}", u32::MAX)),
            "",
        )
        .unwrap();
        let vet = |file: &Path| -> io::Result<Result<(), String>> {
            if file.ends_with(USERS_FILE) {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                Ok(Ok(()))
            }
        };
        let (history, said) =
            History::open(dir.path(), "run", 64 * 1024, Some(&vet), Duration::ZERO);
        assert!(history.has_a_folder());
        let in_the_way = |notes: &[String]| {
            notes.iter().any(|note| {
                note.starts_with(
                    "the history of scans in scans-users.jsonl is not being kept (the service \
                     itself may not open it (",
                ) && note.ends_with(
                    "once an administrator has removed scans-users.jsonl, the next start of \
                     the service begins a new one",
                )
            })
        };
        assert!(in_the_way(&said), "{said:?}");

        let ann = user(ANN);
        let admin = administrator(ADMIN);
        let start = asked_for(&["/home/x"]);
        // A user's scan leaves no line, and that is no error: the scan
        // runs. The file is as it was.
        history.started(1, AT, &ann, &start).unwrap();
        history
            .ended(1, AT, &ann, How::Finished, &came_to(1, &[]))
            .unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join(USERS_FILE)).unwrap(),
            "lines that nobody may read\n"
        );
        // An administrator's scan is written down as ever.
        history.started(2, AT, &admin, &start).unwrap();
        history
            .ended(2, AT, &admin, How::Finished, &came_to(1, &[]))
            .unwrap();

        // The user is told in general words, with the status and with
        // the history. The administrator is told which file, why, and
        // what ends it, and is shown the scan that was written down.
        let general = ["the history of scans is not whole: scans of yours may be missing from it"];
        assert_eq!(history.notes(&ann), general);
        let hers = history.read(&ann, 0);
        assert_eq!(hers.scans.len(), 0);
        assert_eq!(hers.notes, general);
        assert!(in_the_way(&history.notes(&admin)));
        let all = history.read(&admin, 0);
        assert!(in_the_way(&all.notes), "{:?}", all.notes);
        assert_eq!(all.scans.len(), 1);
        assert_eq!(all.scans[0].scan, "run-2");

        // A service without a folder keeps none, and says nothing.
        let none = History::not_kept();
        assert!(!none.has_a_folder());
        none.started(1, AT, &ann, &start).unwrap();
        assert_eq!(none.read(&ann, 0), Answer::default());
        assert_eq!(none.read(&admin, 0).scans, []);
        assert_eq!(none.notes(&admin), Vec::<String>::new());
        assert_eq!(none.notes(&ann), Vec::<String>::new());
    }

    #[test]
    fn what_a_file_says_about_itself_is_told_to_administrators_with_numbers() {
        let dir = tempfile::tempdir().unwrap();
        let ann = user(ANN);
        let lines = [
            own_line(
                "2026-12-22T18:00:00Z",
                Kind::Cut(Removed {
                    scans: 40,
                    unwritten: 3,
                }),
            ),
            start_of("old-1", &ann),
            "half a li".to_owned(),
            r#"{"v":3,"at":"x","start":{}}"#.to_owned(),
            own_line(AT, Kind::Gap(Gap { lines: 2 })),
            end_of("old-1", &ann),
        ];
        fs::write(dir.path().join(USERS_FILE), lines.join("\n") + "\n").unwrap();
        // A file of the history that an earlier start put aside.
        fs::write(dir.path().join(format!("{USERS_FILE}.broken-1")), "").unwrap();
        let history = history_in(dir.path(), "run", 64 * 1024);

        let notes = history.read(&administrator(ADMIN), 0).notes;
        for expected in [
            "40 older scans are no longer in scans-users.jsonl, of the history of scans, which \
             was last cut at 2026-12-22T18:00:00Z. In the part that went, 3 lines had not been \
             written in the first place",
            "scans-users.jsonl, of the history of scans, says that 2 lines could not be written \
             to it",
            "1 line of scans-users.jsonl, of the history of scans, is damaged and was passed over",
            "1 line of scans-users.jsonl, of the history of scans, was written by a newer \
             Warden and was passed over",
            "a file of the history of scans that could not be used was put aside as \
             scans-users.jsonl.broken-1: the scans in it are not shown, and this is said until \
             an administrator has removed it",
        ] {
            assert!(
                notes.contains(&expected.to_owned()),
                "{expected}\n{notes:?}"
            );
        }
        assert_eq!(notes.len(), 5, "{notes:?}");
        // The user whose scans they are is told the same in general
        // words, and no number.
        let hers = history.read(&ann, 0);
        assert_eq!(hers.scans.len(), 1);
        assert_eq!(
            hers.notes,
            [
                "the history of scans is not whole: scans of yours may be missing from it",
                "older scans are no longer in the history: it keeps the newest",
            ]
        );
        // And every file that the history can leave is on the list for
        // whoever removes the state.
        let listed = files(dir.path());
        for entry in fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            assert!(listed.contains(&path), "{}", path.display());
        }
        assert!(listed.contains(&dir.path().join(format!("{ADMINISTRATORS_FILE}.new"))));
    }
}
