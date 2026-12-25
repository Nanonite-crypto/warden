//! The service's side of a conversation.
//!
//! [`Server`] is what all connections share: the scanner, the scans that
//! run, and the limits. [`Server::handle`] is one connection from its
//! `hello` to its end, on the thread that calls it.
//!
//! # A caller cannot hold up a scan
//!
//! While a scan runs, what it has to say goes into a queue, and a second
//! thread writes the queue to the caller. If the caller reads slowly, the
//! queue fills and what does not fit is dropped: progress is out of date a
//! moment later anyway, and every detection is in the report again. If the
//! caller is gone, the scan is cancelled, because nobody is left to run it
//! for. Either way the scan itself never waits for its caller, so it can
//! always be cancelled, and it frees its place when it ends.
//!
//! The report at the end is written when the scan has ended and has given
//! back its place. The caller has a time to take each part of it in.
//!
//! # A caller cannot hold on to the service either
//!
//! Every caller takes one of a limited number of places, and a thread. A
//! caller that connects and says nothing, that begins a message and does
//! not end it, or that asks for a report and does not read it, would keep
//! both for as long as it liked, and enough of them would keep everybody
//! else out. So every wait for a caller has an end, [`Patience`] says
//! which, and a caller that is not heard from or does not listen in that
//! time is told so, if it still listens, and let go. A new connection
//! can be made at once.
//!
//! What this does not stop is a caller that keeps asking. For that, one
//! user can be held to a share of the places and of the scans that run
//! at a time: see [`Config`]. The service in a terminal has one user and
//! uses neither.
//!
//! # With whose rights a scan reads
//!
//! [`ScansAs`] says. A service that is its user's own program scans with
//! its own rights, which are its callers'. A service that has more
//! rights than its callers asks each connection for the caller's, once,
//! when the caller has connected, and every scan of that conversation
//! lists and opens with them: see [`Known::rights`]. A caller whose
//! connection has none to give is still a caller. It is told so when it
//! asks for a scan, and nothing is scanned with the service's rights in
//! their place.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use warden_engine::text::printable;
use warden_engine::{
    CancelToken, Detection, ENGINE_VERSION, Finding, LeaveOut, LeftOut, NetworkUse, PartialScan,
    Progress, Recorded, Rights, ScanError, ScanObserver, ScanReport, Scanner, Skipped, Start,
    TrustCheck, Whose,
};
use warden_ipc::{
    Asked, By, Change, ClientMessage, Connection, Days, Error, ErrorCode, Exclusions, Found,
    MAX_ENTRY, PART_BYTES, PROTOCOL, ReadAs, Record, ReportList, ScanEnd, ScanStart, Scheduled,
    ScheduledFolder, Schedules, ServerMessage, Setting, Settings, Status, TimeOfDay, Timeouts,
    ToScan,
};

use crate::clock::{self, Clock};
use crate::exclusions::{self, NotAdded};
use crate::history::{self, History, How};
use crate::jobs::{Jobs, Refusal};
use crate::log::{CUT, Entered, FileLog, MAX_DATA_LINE, MAX_LINE};
use crate::packages;
use crate::places::{self, DEEPEST, Place, Places, Started, System, Tree};
use crate::request;
use crate::schedules::{self, Moment, NotSet};
use crate::state::{self, Cleared, Done, NotChanged, Part, Standing, Stored, Vetting};
use crate::who::{BelowOrdinary, Identity, Known, Withheld};

mod scheduled;

pub use scheduled::{
    LEFT_BEHIND_AT_MOST, LIST_EVERY, LOOK_EVERY, NO_LOOK_SAID_AFTER, SECOND_TRY, WATCH_LOOKS,
};

/// The service's version, as it names it in `hello` and `status`.
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// How many messages of a running scan wait for a caller that reads
/// slowly before the next ones are dropped.
const EVENT_QUEUE: usize = 1024;

/// How many bytes of such messages wait at most. A detection can be large,
/// and a thousand large ones are more than a caller that does not read is
/// worth.
const EVENT_QUEUE_BYTES: usize = 4 * 1024 * 1024;

/// What a progress message counts as, in bytes, against that limit.
const PROGRESS_BYTES: usize = 128;

/// How much of a text that came from a caller is put into one line of the
/// log.
const LOGGED_CHARS: usize = 300;

/// How much of what the service itself has to say about its state is
/// put into one line of the log. These are its own sentences, with a
/// reason in them that is bounded where it is made, so this is room
/// for all of one and a bound all the same.
const SAID_CHARS: usize = 1000;

/// How long a service that was stopped waits for its scans to end.
pub(crate) const STOP_PATIENCE: Duration = Duration::from_secs(10);

/// How long the service waits for a caller, at each point where it does.
///
/// When one of these times runs out, the caller is told, with the error
/// code `timeout`, and its connection is ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Patience {
    /// For `hello`, from the moment a caller has connected.
    pub hello: Duration,
    /// For the next request of a caller that has said `hello` and has
    /// nothing under way.
    pub idle: Duration,
    /// For the whole of a message, from its first byte.
    pub message: Duration,
    /// For the caller to take one message of the service's.
    pub answer: Duration,
}

impl Default for Patience {
    fn default() -> Self {
        Self {
            hello: Duration::from_secs(10),
            idle: Duration::from_secs(10 * 60),
            message: Duration::from_secs(10),
            answer: Duration::from_secs(30),
        }
    }
}

/// With whose rights a scan lists folders and opens files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScansAs {
    /// The service's own. Right for a service that has no more rights
    /// than its callers: the one in a terminal, which is its user's own
    /// program.
    #[default]
    Itself,
    /// The caller's, as the connection hands them over. For a service
    /// that has more rights than its callers. A caller whose connection
    /// hands over none gets no scan, and is told why.
    Caller,
}

/// The limits of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// How many scans run at a time. One more is turned away as "busy".
    pub max_scans: usize,
    /// How many of them may be one user's. One more of that user's is
    /// turned away as "busy", whatever else runs. The default is all of
    /// them: a service in a terminal has one user. A scan that was asked
    /// for with an administrator's rights is not held to this and does
    /// not count in it.
    pub max_scans_per_user: usize,
    /// How many callers are connected at a time. One more is told "busy"
    /// and let go.
    pub max_connections: usize,
    /// How many of them may be one user's. One more of that user's is
    /// told "busy" and let go, whoever else is connected. The default is
    /// all of them: a service in a terminal has one user. A caller with
    /// an administrator's rights is not held to this and does not count
    /// in it.
    pub max_connections_per_user: usize,
    /// How many of the places are kept for callers with an
    /// administrator's rights, so that a service that is full of others
    /// can still be asked how it is and told to stop a scan. None by
    /// default.
    pub kept_for_administrators: usize,
    /// With whose rights a scan reads.
    pub scans_as: ScansAs,
    /// Whether changing the service's state, and reading who changed
    /// it, takes an administrator's rights. Not at a service in a
    /// terminal, whose callers are its owner and nobody else: whoever
    /// runs it may set it. At a service for all users of a computer it
    /// does: a setting that is switched off weakens what the service
    /// does for everybody.
    pub changes_need_administrator: bool,
    /// How long a caller is waited for.
    pub patience: Patience,
    /// How large one file of the history of scans gets before it is
    /// cut, in bytes.
    pub history_bytes: u64,
    /// How many folders below a folder are looked at, when it is named
    /// as one that scans leave out, for one that somebody other than an
    /// administrator can write into.
    pub look_below: u64,
    /// How long after its first try a scan on a schedule tries what
    /// another program holds once more: a place of its schedule, and a
    /// folder or a file in one. [`SECOND_TRY`] unless a test says
    /// otherwise.
    pub scheduled_second_try: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_scans: 2,
            max_scans_per_user: 2,
            max_connections: 32,
            max_connections_per_user: 32,
            kept_for_administrators: 0,
            scans_as: ScansAs::default(),
            changes_need_administrator: false,
            patience: Patience::default(),
            history_bytes: history::HISTORY_BYTES,
            look_below: exclusions::LOOK_BELOW,
            scheduled_second_try: SECOND_TRY,
        }
    }
}

impl Config {
    /// The limits of a service that is installed for a whole computer
    /// and runs with more rights than its callers.
    ///
    /// It reads with each caller's rights and never with its own. And
    /// every user is held to a share, of the places for callers and of
    /// the scans that run at a time, so that one user cannot keep the
    /// others out by asking often enough; some places are kept for
    /// administrators, who have to get through to a service that is
    /// full. The numbers are a judgment: four scans, each with a worker
    /// for every processor, are as much as a computer does well at a
    /// time, and half of them is the most that one user gets.
    #[must_use]
    pub fn installed() -> Self {
        Self {
            max_scans: 4,
            max_scans_per_user: 2,
            max_connections: 32,
            max_connections_per_user: 8,
            kept_for_administrators: 2,
            scans_as: ScansAs::Caller,
            changes_need_administrator: true,
            patience: Patience::default(),
            history_bytes: history::HISTORY_BYTES,
            look_below: exclusions::LOOK_BELOW,
            scheduled_second_try: SECOND_TRY,
        }
    }
}

/// The settings as a line of the log has them: each one that is not
/// what the program comes with.
fn as_a_line(settings: Settings) -> String {
    let usual = Settings::default();
    let mut said = Vec::new();
    if settings.archives != usual.archives {
        said.push(if settings.archives {
            "archives are unpacked"
        } else {
            "archives are not unpacked"
        });
    }
    if settings.revocation_lists != usual.revocation_lists {
        said.push(if settings.revocation_lists {
            "lists of revoked certificates are fetched"
        } else {
            "lists of revoked certificates are not fetched"
        });
    }
    said.join(", ")
}

/// This moment in UTC, to the second, as a record writes a time.
fn now() -> String {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .and_then(|now| now.format(&Rfc3339).ok())
        .unwrap_or_else(|| "at an unknown time".to_owned())
}

/// What the scans of this run of the service are called by in the
/// history: the moment at which it started, to the thousandth of a
/// second, in UTC. Two runs do not start at the same moment, so a scan's
/// name is the name of one scan.
fn this_run() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}.{:03}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond()
    )
}

/// Whether `count` is 1, 10, 100 and so on: the counts at which
/// something that can happen very often is still written down.
fn is_a_power_of_ten(mut count: u64) -> bool {
    if count == 0 {
        return false;
    }
    while count.is_multiple_of(10) {
        count /= 10;
    }
    count == 1
}

/// A time as a message to a caller says it: "10 s", "10 min".
fn in_words(time: Duration) -> String {
    let seconds = time.as_secs();
    if seconds >= 120 && seconds.is_multiple_of(60) {
        format!("{} min", seconds / 60)
    } else if time.subsec_millis() == 0 {
        format!("{seconds} s")
    } else {
        format!("{:.1} s", time.as_secs_f64())
    }
}

/// Where the service writes what it does, one line at a time.
pub type Log = dyn Fn(&str) + Send + Sync;

/// The places that callers without an administrator's rights have taken,
/// once the service knows who they are. A caller with those rights is
/// held to the number of connections and to nothing else, and is not in
/// these counts: the same user's programs without them must not be able
/// to take its place, and they are the same user to the system.
#[derive(Debug, Default)]
struct Seats {
    /// How many each user has.
    of: HashMap<String, usize>,
    /// How many that is in all.
    common: usize,
}

/// What all connections of a service share.
pub struct Server {
    scanner: Scanner,
    /// The same scanner with a check of who signed a file that fetches
    /// lists of revoked certificates, at a service that has this second
    /// way to ask: a scan goes by it if the settings say so when it
    /// starts. None at a service that has the one way of its scanner.
    fetching: Option<Scanner>,
    jobs: Jobs,
    config: Config,
    connections: AtomicUsize,
    seats: Mutex<Seats>,
    stopping: AtomicBool,
    /// How long whoever serves waits for the scans once the service
    /// was stopped, in thousandths of a second.
    stop_millis: AtomicU64,
    /// How many callers were let go because they run below the level
    /// of an ordinary program.
    below_ordinary: AtomicU64,
    /// How many callers were let go because the connection did not
    /// say who they are.
    unnamed: AtomicU64,
    /// What the service keeps from one run to the next.
    kept: Mutex<Kept>,
    /// The scans that it ran, written down. It has locks of its own,
    /// which are never held together with the one above.
    history: History,
    /// How many callers are being answered out of the history at this
    /// moment.
    reading_history: Mutex<Vec<Option<String>>>,
    /// What is asked where a file really is, and about the folders
    /// that scans leave out.
    system: Arc<dyn System>,
    /// The clock that the schedules go by.
    clock: Arc<dyn Clock>,
    /// What the looks at the clock keep between them, and whether a
    /// scan on a schedule is on its way. Taken before the lock on the
    /// state where both are, and never while that one is held.
    scheduler: Mutex<scheduled::Scheduler>,
    /// Told when no scan on a schedule runs and none is being started.
    scheduler_idle: Condvar,
    /// The number of the schedule whose scan runs. Nought for none.
    running_schedule: AtomicU64,
    /// How many scans that were due on a schedule did not start since
    /// the service started, because their start could not be written
    /// down.
    not_started: AtomicU64,
    /// How often the service's notes on its schedules could not be
    /// written since the service started.
    notes_not_written: AtomicU64,
    /// How many scans on a schedule were given up as scans that did
    /// not move and have not come back: each is a thread that waits
    /// somewhere.
    left_behind: AtomicU32,
    /// When the service last looked at its clock, by the clock's count
    /// of time that no setting moves. None before the first look.
    last_look: Mutex<Option<Duration>>,
    /// The way by which a scan with the service's own rights comes to
    /// a file's package, if the program that runs the service handed
    /// one to its scanner: see [`packages`]. The service takes its
    /// count when a scan on a schedule has ended.
    way: Option<Arc<packages::ByWhereItIs>>,
    /// The look at a file of the state, where the state is kept in a
    /// folder that the users of the computer are kept out of: for the
    /// part that the service reads again while it runs.
    vet: Option<state::KeptVetting>,
    started: Instant,
    log: Box<Log>,
}

/// The end of a scan on a schedule that could not be written to the
/// service's notes when the scan ended. It is written at a later look
/// at the clock, if the notes still are about that scan.
#[derive(Debug, Clone)]
struct KeptEnd {
    /// The schedule's number.
    id: u64,
    /// The scan's number, for the log.
    scan: u64,
    /// When the scan started, as the notes have it.
    started: OffsetDateTime,
    /// How it ended.
    end: schedules::End,
}

/// What the service keeps from one run to the next: see
/// [`state`](crate::state).
struct Kept {
    settings: Part<Settings>,
    /// The folders that scans leave out.
    exclusions: Part<exclusions::List>,
    /// The scans that are set for a time of day.
    schedules: Part<schedules::Schedules>,
    /// What the service remembers about each of them.
    served: Part<schedules::Served>,
    /// Who changed what. None at a service that keeps nothing, and if
    /// the file could not be opened.
    record: Option<FileLog>,
    /// Why there is no record, if there should be one, and whether
    /// that is a file in the way: one that is not the service's to use
    /// and that could not be moved.
    record_closed: Option<(String, bool)>,
    /// How many lines since the service started were to be written to
    /// the record and could not be.
    unrecorded: u64,
    /// How many of those the record itself does not say are missing
    /// yet: the next line that can be written is preceded by one that
    /// says so, because this count is gone with the next start.
    unmarked: u64,
    /// The ends of scans on a schedule that are not in the service's
    /// notes yet: at most one for a schedule. This is not kept from
    /// one run to the next. If the service ends before such an end is
    /// written, the scan reads as one without an end, and is treated
    /// as one.
    ends_kept: Vec<KeptEnd>,
}

impl Kept {
    /// What the service remembers about the schedule with the number
    /// `id`, as it is at this moment: what the notes say, with the end
    /// of its last scan if that end is not in the notes yet.
    /// Everything that is decided about a schedule is decided from
    /// this, and whatever is written about it next is written from
    /// this, so that such an end gets into the notes with the next
    /// thing that does.
    fn remembered(&self, id: u64) -> Option<schedules::Remembered> {
        let noted = self.served.get().of(id)?;
        let with_its_end = self
            .ends_kept
            .iter()
            .find(|kept| kept.id == id)
            .and_then(|kept| noted.with_its_end(kept.started, kept.end.clone()));
        Some(with_its_end.unwrap_or_else(|| noted.clone()))
    }

    /// The service's notes as they are at this moment: as
    /// [`remembered`](Self::remembered) for every schedule. What a
    /// caller is told is told from this.
    fn served_now(&self) -> schedules::Served {
        let mut now = self.served.get().clone();
        let by = now.written_by().to_owned();
        for kept in &self.ends_kept {
            if let Some(with_its_end) = now
                .of(kept.id)
                .and_then(|noted| noted.with_its_end(kept.started, kept.end.clone()))
            {
                now = now.with(with_its_end, &by);
            }
        }
        now
    }

    /// What a caller who may read the record of changes is told about
    /// the record itself.
    fn record_notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        if let Some((why, in_the_way)) = &self.record_closed {
            notes.push(format!(
                "the record of who changed what could not be opened ({why}): changes are made \
                 all the same, and are written to the service's log only{}",
                if *in_the_way {
                    format!(
                        ". The service does not replace a record that it cannot read: once an \
                         administrator has removed {RECORD_FILE}, the next start of the \
                         service begins a new one"
                    )
                } else {
                    String::new()
                }
            ));
        }
        if let Some(why) = self.record.as_ref().and_then(FileLog::not_opened) {
            notes.push(format!(
                "the file of the record of who changed what could not be opened ({why}). It \
                 is tried again with every change, and until it opens, changes are made all \
                 the same and are written to the service's log only"
            ));
        }
        if self.unrecorded > 0 {
            notes.push(format!(
                "{} {} since the service started could not be written to the record of who \
                 changed what: the service's log has {}",
                self.unrecorded,
                if self.unrecorded == 1 {
                    "line"
                } else {
                    "lines"
                },
                if self.unrecorded == 1 { "it" } else { "them" }
            ));
        }
        if let Some(why) = self.record.as_ref().and_then(FileLog::held) {
            notes.push(format!(
                "the record of who changed what is longer than it is meant to get: the file \
                 before it was not replaced ({why}). Nothing was dropped, and it is tried \
                 again with the next line"
            ));
        }
        notes
    }

    /// Writes `change` to the record, after a line about lines that are
    /// missing before it if there are such. If it cannot be written, it
    /// is counted, the log has why, and whoever reads the record is told
    /// from then on that it lacks lines. With no record there is
    /// nothing to write to, which is said in its own note.
    fn write(&mut self, change: &Change, log: &Log) {
        let Some(record) = &self.record else {
            return;
        };
        // What is missing before this line, said first. Once that line
        // is in the record, those lines are spoken for, whatever
        // becomes of the line after it.
        if self.unmarked > 0 {
            let gap = by_the_service(
                "record.gap",
                Value::Null,
                format!(
                    "{} {} before this one could not be written here; the service's log has {}",
                    self.unmarked,
                    if self.unmarked == 1 { "line" } else { "lines" },
                    if self.unmarked == 1 { "it" } else { "them" }
                ),
            );
            if let Ok(entered) = as_a_record_line(&gap)
                .and_then(|line| record.entry(&line).map_err(|error| error.to_string()))
            {
                self.unmarked = 0;
                not_through(&entered, log);
            }
        }
        match as_a_record_line(change)
            .and_then(|line| record.entry(&line).map_err(|error| error.to_string()))
        {
            Ok(entered) => not_through(&entered, log),
            Err(error) => {
                self.unrecorded += 1;
                self.unmarked += 1;
                log(&printable(
                    &format!(
                        "a line could not be written to the record of who changed what \
                         ({error}): {}",
                        serde_json::to_string(change).unwrap_or_default()
                    ),
                    SAID_CHARS,
                ));
            }
        }
    }
}

/// Says in the log if a line of the record is in its file and was not
/// written through to the disk. The line is there, so it is not counted
/// as missing; it may not outlast the power going at that moment.
fn not_through(entered: &Entered, log: &Log) {
    if let Entered::NotThrough(why) = entered {
        log(&printable(
            &format!(
                "a line of the record of who changed what was written and could not be \
                 written through to the disk ({why})"
            ),
            SAID_CHARS,
        ));
    }
}

/// `change` as a line of the record: JSON.
///
/// A reason is the one field of a change that can be long: it has the
/// words of the system's errors in it, in the system's language. If
/// the line would be longer than the file takes, the reason is
/// shortened to the longest beginning with which the line fits, and
/// ends in a mark that says so. A line that is too long without its
/// reason, because of a field that is not to be cut, comes back as it
/// is: the file refuses it, and that is counted.
fn as_a_record_line(change: &Change) -> Result<String, String> {
    let as_json = |change: &Change| serde_json::to_string(change).map_err(|e| e.to_string());
    let line = as_json(change)?;
    let Some(reason) = change.reason.as_deref() else {
        return Ok(line);
    };
    if line.len() <= MAX_DATA_LINE {
        return Ok(line);
    }
    // Where each beginning of the reason ends, by how many characters
    // it has: a reason is cut between two characters.
    let ends: Vec<usize> = reason
        .char_indices()
        .map(|(at, _)| at)
        .chain([reason.len()])
        .collect();
    let with = |characters: usize| {
        let mut shortened = change.clone();
        shortened.reason = Some(format!("{}{CUT}", &reason[..ends[characters]]));
        as_json(&shortened)
    };
    let mut best = with(0)?;
    if best.len() > MAX_DATA_LINE {
        return Ok(line);
    }
    // More of the reason makes a longer line, so the longest beginning
    // that fits is found by halving.
    let (mut fits, mut too_long) = (0, ends.len() - 1);
    while too_long - fits > 1 {
        let middle = fits + (too_long - fits) / 2;
        let tried = with(middle)?;
        if tried.len() <= MAX_DATA_LINE {
            fits = middle;
            best = tried;
        } else {
            too_long = middle;
        }
    }
    Ok(best)
}

/// A line of the record that is the service's own.
fn by_the_service(what: &str, to: Value, reason: String) -> Change {
    Change {
        at: now(),
        by: By::Service,
        who: String::new(),
        what: what.to_owned(),
        from: Value::Null,
        to,
        reason: Some(reason),
    }
}

/// The file with the record of who changed what, in the folder of the
/// state. One line of JSON for each change, the newest last.
///
/// A line is at most as long as a line of the log may be. A change of
/// a setting is far shorter. Whoever adds a kind of change whose values
/// can be long has to cut them before they are written: a line that
/// was cut by the file is not read back.
///
/// The record is for knowing what happened, among callers who may
/// change the state. It is no protection against one of them: whoever
/// may change the state can also fill the record until what is old
/// falls out of it, and on an installed service an administrator can
/// change the file itself.
pub const RECORD_FILE: &str = "changes.jsonl";

/// Every file that a service which keeps its state in `folder` may
/// have left there, for whoever removes it: the settings, the
/// exclusions, the schedules and the service's notes on them, what was
/// put aside of each, the record of changes and the history of scans.
#[must_use]
pub fn kept_files(folder: &Path) -> Vec<std::path::PathBuf> {
    let mut files = state::files_of::<Settings>(folder);
    files.extend(state::files_of::<exclusions::List>(folder));
    files.extend(state::files_of::<schedules::Schedules>(folder));
    files.extend(state::files_of::<schedules::Served>(folder));
    files.extend(state::with_those_put_aside(folder, RECORD_FILE));
    files.extend(state::with_those_put_aside(
        folder,
        &format!("{RECORD_FILE}.1"),
    ));
    files.extend(history::files(folder));
    files
}

/// How large the record of changes gets before it is put aside, in place
/// of the one put aside before.
const RECORD_BYTES: u64 = 256 * 1024;

/// How many callers are answered out of the history of scans at a time.
/// Every user may ask, and an answer reads up to two files.
const HISTORY_READERS: usize = 4;

/// How many of them may be one user's, so that one user who asks
/// without end does not make the others hear "busy". A caller with an
/// administrator's rights is not held to this, as with the scans.
const HISTORY_READERS_OF_ONE_USER: usize = 2;

/// The most changes in one answer. A line of the record is no longer
/// than a line of the log may be, so these fit into one frame with as
/// much room again for what is around them.
const MAX_CHANGES: usize = 256;

const _: () = assert!(MAX_CHANGES * MAX_LINE * 2 <= warden_ipc::MAX_FRAME);

/// What a part of the state is called where a change of it is written
/// down.
struct Called {
    /// In the record of changes: the first word of what a line is
    /// about.
    part: &'static str,
    /// In a sentence.
    called: &'static str,
    /// What is done to it, in a sentence about who did it.
    done: &'static str,
    /// What held while its file could not be used, in a sentence about
    /// that time.
    held: &'static str,
}

const SETTINGS: Called = Called {
    part: "settings",
    called: "the settings",
    done: "set",
    held: "the defaults were in use, with the lists of revoked certificates switched off,",
};

const EXCLUSIONS: Called = Called {
    part: "exclusions",
    called: "the exclusions",
    done: "changed",
    held: "no folder was left out",
};

/// Why a schedule was not set, once the request itself was in order.
enum NotScheduled {
    /// The schedules do not take it.
    NotSet(NotSet),
    /// One of the two files could not be written, with what the
    /// refusal says beyond why.
    NotChanged(NotChanged, &'static str),
}

const SCHEDULES: Called = Called {
    part: "schedules",
    called: "the schedules",
    done: "changed",
    held: "no scan ran on a schedule",
};

/// The service's own notes on its schedules: a change of the schedules
/// writes them anew.
const SERVED: Called = Called {
    part: "served",
    called: "the service's notes on its schedules",
    done: "written anew",
    held: "every schedule counted as served up to now",
};

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("jobs", &self.jobs)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// With what a caller's scans read: settled once, when the caller has
/// connected, and the same for every scan of the conversation.
enum Reading {
    /// With the service's own rights.
    AsItself,
    /// With the caller's.
    As(Arc<dyn Rights>),
    /// Not at all: the service scans with its callers' rights, and this
    /// caller's are not to be had. What the caller is told when it asks
    /// for a scan.
    Refused(ErrorCode, String),
}

impl Reading {
    /// Whose scan a scan for this caller is, or why the caller gets
    /// none.
    ///
    /// This is the one place where the service says of a scan that it
    /// reads with the program's own rights and that those are the
    /// rights of whoever asked for it: where it scans as itself, which
    /// is right for a service that has no more rights than its
    /// callers. Whoever scans without a caller, as a scan on a schedule
    /// will, does not come here, and has to say its own word. That no
    /// rights were handed over does not say whose scan it is: such a
    /// scan has none to be handed either.
    fn whose(&self) -> Result<Whose<'_>, (ErrorCode, &str)> {
        match self {
            Self::AsItself => Ok(Whose::OwnAndTheirs),
            Self::As(rights) => Ok(Whose::Theirs(&**rights)),
            Self::Refused(code, why) => Err((*code, why)),
        }
    }
}

/// The caller is gone, or the connection is of no more use.
struct Gone;

impl From<Error> for Gone {
    fn from(_: Error) -> Self {
        Self
    }
}

impl Server {
    /// A service that scans with `scanner`, within the limits of `config`,
    /// and says what it does to `log`.
    #[must_use]
    pub fn new(scanner: Scanner, config: Config, log: Box<Log>) -> Self {
        Self {
            scanner,
            fetching: None,
            jobs: Jobs::new(config.max_scans).with_share(config.max_scans_per_user),
            config,
            connections: AtomicUsize::new(0),
            seats: Mutex::new(Seats::default()),
            stopping: AtomicBool::new(false),
            stop_millis: AtomicU64::new(
                u64::try_from(STOP_PATIENCE.as_millis()).unwrap_or(u64::MAX),
            ),
            below_ordinary: AtomicU64::new(0),
            unnamed: AtomicU64::new(0),
            kept: Mutex::new(Kept {
                settings: Part::not_kept(),
                exclusions: Part::not_kept(),
                schedules: Part::not_kept(),
                served: Part::not_kept(),
                record: None,
                record_closed: None,
                unrecorded: 0,
                unmarked: 0,
                ends_kept: Vec::new(),
            }),
            history: History::not_kept(),
            reading_history: Mutex::new(Vec::new()),
            system: places::of_this_computer(),
            clock: clock::of_this_computer(),
            scheduler: Mutex::default(),
            scheduler_idle: Condvar::new(),
            running_schedule: AtomicU64::new(0),
            not_started: AtomicU64::new(0),
            notes_not_written: AtomicU64::new(0),
            left_behind: AtomicU32::new(0),
            last_look: Mutex::new(None),
            way: None,
            vet: None,
            started: Instant::now(),
            log,
        }
    }

    /// The same service with a second way to ask about a signature:
    /// `check`, on a sibling of the service's scanner that shares its
    /// detectors. It is for a check that fetches lists of revoked
    /// certificates, beside a scanner whose own check asks nobody.
    ///
    /// A scan goes the second way if the setting `revocation_lists` is
    /// on when it starts, and the scanner's own way if it is off: one
    /// way from its start to its end, whatever is set meanwhile. With
    /// the setting off, nothing of `check` is used: it is not asked
    /// about a file, by no scan.
    ///
    /// A service that is not given this has the one way of its scanner,
    /// and the setting changes nothing there. Where that is another way
    /// than the setting says, the service's notes say so.
    ///
    /// To be given before the service is given the folder of its state:
    /// what it says about its settings when it has read them goes by
    /// whether it has this.
    #[must_use]
    pub fn fetching_lists_with(mut self, check: impl TrustCheck + 'static) -> Self {
        self.fetching = Some(self.scanner.with_trust(check));
        self
    }

    /// Whether the lists of revoked certificates are switched off by
    /// what stands in for a file of the settings that could not be
    /// used, and by nobody's word: the settings may not be what
    /// somebody set, the lists are off, and the program comes with
    /// them on.
    fn lists_are_held_back(kept: &Kept) -> bool {
        kept.settings.may_not_be_what_was_set()
            && !kept.settings.get().revocation_lists
            && Settings::default().revocation_lists
    }

    /// The scanner that a scan starts with under `settings`: the one
    /// that fetches lists of revoked certificates if the service has it
    /// and the setting is on, and the service's own otherwise.
    fn scanner_under(&self, settings: Settings) -> &Scanner {
        match &self.fetching {
            Some(fetching) if settings.revocation_lists => fetching,
            _ => &self.scanner,
        }
    }

    /// The same service, which takes the count of `way` when a scan on
    /// a schedule has ended: how many searches for a file's package
    /// ended before they came to one. It is the way that the scanner
    /// of this service was built with, by whoever runs the service.
    ///
    /// The count is the way's and not a scan's. It is one scan's all
    /// the same: only a scan with the service's own rights goes this
    /// way, scans on a schedule are the only such scans, and the
    /// service runs one of them at a time.
    #[must_use]
    pub fn counting_on(mut self, way: Arc<packages::ByWhereItIs>) -> Self {
        self.way = Some(way);
        self
    }

    /// The same service, going by `clock` in place of the computer's
    /// own: for a test that turns one.
    #[must_use]
    pub fn by_the_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The same service, asking `system` where files are and about the
    /// folders that scans leave out, in place of the computer's own
    /// answers: for a test that has to say what no real folder says on
    /// demand.
    #[must_use]
    pub fn asking(mut self, system: Arc<dyn System>) -> Self {
        self.system = system;
        self
    }

    /// Looks once at the folders that scans leave out, and takes out of
    /// the list every entry whose folder is gone or was replaced since
    /// the service last looked. For a service that has just started.
    ///
    /// It is to be called when the service takes its callers, and
    /// beside them, not before. The look opens up to 64 folders, and a
    /// disk that is asleep takes seconds over that, one that is failing
    /// longer: a service must not keep Windows, or anybody who wants a
    /// scan, waiting for a folder that it leaves out. Nothing is lost
    /// by its coming a moment later, because every scan looks for
    /// itself before it leaves anything out. And the first moments
    /// after a computer starts are when its drives arrive: a drive that
    /// is not there yet takes nothing out, and its entries rest until
    /// it is.
    pub fn look_at_the_list(&self) {
        self.look_at_the_list_when("the service started");
    }

    /// The same look at another time than a start: `when` says when,
    /// as the words after "when" in what the record and the log say of
    /// an entry that was taken out.
    pub(crate) fn look_at_the_list_when(&self, when: &str) {
        if self.kept().exclusions.get().folders().is_empty() {
            return;
        }
        let (list, held) = self.left_out_now();
        self.take_out(&list, &held.over, when);
    }

    /// [`look_at_the_list`](Self::look_at_the_list) on a thread of its
    /// own: what a program that serves callers does once it listens.
    pub fn look_at_the_list_beside_the_callers(self: &Arc<Self>) {
        let server = Arc::clone(self);
        let begun = thread::Builder::new()
            .name("warden-list".to_owned())
            .spawn(move || server.look_at_the_list());
        if let Err(error) = begun {
            (self.log)(&format!(
                "exclusions: the look at the list that a service takes when it starts could \
                 not be begun ({error}). Every scan looks for itself"
            ));
        }
    }

    /// The same service, keeping its state in `folder`: what was set
    /// there before is read now, and what is set from here on is still
    /// there for the next service that is given the folder. Without
    /// this a service keeps nothing, and its settings are the defaults
    /// and stay the defaults.
    ///
    /// This is for a service whose folder is its user's own, as that of
    /// a service in a terminal is: the files in it are taken as they
    /// are found.
    ///
    /// This does not fail. A file that cannot be used is dealt with as
    /// [`state`](crate::state) describes, and the log, `status` and
    /// `settings` say so for as long as it is so.
    #[must_use]
    pub fn keeping_state_in(self, folder: &Path) -> Self {
        self.keeping(folder, None)
    }

    /// [`keeping_state_in`](Self::keeping_state_in) for a service that
    /// runs with more rights than its callers, in a folder that they
    /// are kept out of. Every file of the state is shown to `vet`
    /// before it is read or added to, and one that a caller could have
    /// changed is put aside and not used: see
    /// [`Vetting`](crate::state::Vetting).
    ///
    /// The service keeps the look: its notes on its schedules are read
    /// again while it runs, if they could not be read when it started,
    /// and are shown to the same look then.
    #[must_use]
    pub fn keeping_closed_state_in(mut self, folder: &Path, vet: state::KeptVetting) -> Self {
        self.vet = Some(Arc::clone(&vet));
        self.keeping(folder, Some(&*vet))
    }

    fn keeping(mut self, folder: &Path, vet: Option<&Vetting<'_>>) -> Self {
        let settings = Part::<Settings>::load_with(folder, state::PAUSE, vet);
        let exclusions = Part::<exclusions::List>::load_with(folder, state::PAUSE, vet);
        let schedules = Part::<schedules::Schedules>::load_with(folder, state::PAUSE, vet);
        let served = Part::<schedules::Served>::load_with(folder, state::PAUSE, vet);

        // The record of changes, and the one before it. Neither is
        // added to or read back if a caller could have written it: it
        // is put aside, and a new record says that there was one. If
        // it cannot be put aside, the record is not kept for this run,
        // and the one before it is left where it is and not read.
        let (record, records_cleared, record_closed) = match state::open_lines(
            &folder.join(RECORD_FILE),
            RECORD_BYTES,
            true,
            vet,
            state::PAUSE,
        ) {
            Ok((record, cleared)) => (Some(record), cleared, None),
            Err(error) => (
                None,
                Vec::new(),
                Some((
                    error.to_string(),
                    matches!(error, state::NotOpened::InTheWay(_)),
                )),
            ),
        };
        let mut kept = Kept {
            settings,
            exclusions,
            schedules,
            served,
            record,
            record_closed,
            unrecorded: 0,
            unmarked: 0,
            ends_kept: Vec::new(),
        };
        for note in self
            .notes_for_all(&kept)
            .into_iter()
            .chain(kept.exclusions.notes())
            .chain(kept.schedules.notes())
            .chain(kept.served.notes())
            .chain(kept.record_notes())
        {
            (self.log)(&printable(&note, SAID_CHARS));
        }

        // What the service did to its own state just now is in the
        // record with the changes that callers made, so that whoever
        // reads the record sees when the settings stopped holding, and
        // that the record itself begins anew. A line that cannot be
        // written is counted like a caller's.
        for cleared in &records_cleared {
            match cleared {
                Cleared::PutAside { name, why } => {
                    (self.log)(&printable(
                        &format!("a record of changes was put aside as {name}: {why}"),
                        SAID_CHARS,
                    ));
                    let line = by_the_service(
                        "record",
                        Value::Null,
                        format!(
                            "a file of the record could not be used ({why}); it was put aside \
                             as {name}, and the record goes on in a new file"
                        ),
                    );
                    kept.write(&line, &self.log);
                }
                // The record before this one, which the service may
                // not read: it is left where it is, the record is
                // written, and whoever asks for the changes is told
                // that this file's are missing.
                Cleared::LeftAlone { name, why } => (self.log)(&printable(
                    &format!(
                        "{name}, the record of changes before the current one, is left as it \
                         is: {why}"
                    ),
                    SAID_CHARS,
                )),
                // A file of data is not replaced.
                Cleared::Replaced { .. } => {}
            }
        }
        let lost = kept
            .settings
            .just_put_aside()
            .map(|(name, what)| (name.to_owned(), what.to_owned()));
        if let Some((name, what)) = lost {
            (self.log)(&printable(
                &format!("the settings that were found could not be used: {what}"),
                SAID_CHARS,
            ));
            // The settings as they are from here on, which is what
            // stands in for a file that cannot be used, and not what
            // the program comes with.
            let line = by_the_service(
                "settings",
                json!(kept.settings.get()),
                format!("the file could not be used ({what}); it was put aside as {name}"),
            );
            kept.write(&line, &self.log);
        }

        // The same for a file of the exclusions that could not be
        // used: from here on no folder is left out, and the record says
        // since when.
        let lost = kept
            .exclusions
            .just_put_aside()
            .map(|(name, what)| (name.to_owned(), what.to_owned()));
        if let Some((name, what)) = lost {
            (self.log)(&printable(
                &format!("the exclusions that were found could not be used: {what}"),
                SAID_CHARS,
            ));
            let line = by_the_service(
                EXCLUSIONS.part,
                json!(0),
                format!("the file could not be used ({what}); it was put aside as {name}"),
            );
            kept.write(&line, &self.log);
        }

        // The same for a file of the schedules that could not be used:
        // from here on no scan runs on a schedule, and the record says
        // since when.
        let lost = kept
            .schedules
            .just_put_aside()
            .map(|(name, what)| (name.to_owned(), what.to_owned()));
        if let Some((name, what)) = lost {
            (self.log)(&printable(
                &format!("the schedules that were found could not be used: {what}"),
                SAID_CHARS,
            ));
            let line = by_the_service(
                SCHEDULES.part,
                json!(0),
                format!("the file could not be used ({what}); it was put aside as {name}"),
            );
            kept.write(&line, &self.log);
        }
        // What the service remembered about them is nobody's setting,
        // so that it could not be used is for the log and not for the
        // record.
        self.settle_the_notes(&mut kept);

        // What is not the default is said at the start: whoever reads
        // the log of a service that found nothing in an archive sees
        // why.
        let settings = *kept.settings.get();
        if settings != Settings::default() {
            (self.log)(&format!("settings: {}", as_a_line(settings)));
        }
        // And so is how many folders its scans leave out.
        let left_out = kept.exclusions.get().folders().len();
        if left_out > 0 {
            (self.log)(&format!(
                "exclusions: the list has {left_out} {}",
                if left_out == 1 { "folder" } else { "folders" }
            ));
        }
        // And how many scans are set for a time of day.
        let set = kept.schedules.get().schedules().len();
        if set > 0 {
            (self.log)(&format!(
                "schedules: {set} {} set",
                if set == 1 { "scan is" } else { "scans are" }
            ));
        }
        self.kept = Mutex::new(kept);

        // The history of scans, in two files of its own.
        let (history, said) = History::open(
            folder,
            &this_run(),
            self.config.history_bytes,
            vet,
            state::PAUSE,
        );
        for line in said {
            (self.log)(&printable(&format!("history: {line}"), SAID_CHARS));
        }
        self.history = history;
        self
    }

    /// What every caller is told about the settings, a sentence for
    /// each thing: how their file stands, and whether the service was
    /// started in a way that a setting does not change.
    fn notes_for_all(&self, kept: &Kept) -> Vec<String> {
        let mut notes = kept.settings.notes();
        if !self.scanner.options().archives.unpacks() {
            notes.push(
                "this service was started without the unpacking of archives: its scans do \
                 not unpack them, whatever the setting says"
                    .to_owned(),
            );
        }
        // Where a file of the settings could not be used, the lists of
        // revoked certificates are switched off, by what stands in for
        // such a file. That is another value than the program comes
        // with, which nobody set: said after what the settings say of
        // their file, for as long as that is said.
        if self.fetching.is_some() && Self::lists_are_held_back(kept) {
            notes.push(format!(
                "the lists of revoked certificates are switched off {}: what the file held is \
                 not known, and it may have said that none is to be fetched",
                if kept.settings.can_be_set().is_ok() {
                    "until an administrator switches them on"
                } else {
                    "while that is so"
                }
            ));
        }
        // A service with one way to ask about a signature goes that
        // way. Where the setting says another, a caller who reads the
        // setting would take the service for one that fetches lists,
        // or for one that asks nobody, and it is neither.
        if self.fetching.is_none() {
            let fetches = kept.settings.get().revocation_lists;
            // A check that cannot check anything on this system asks
            // nobody about anything, and there is nothing to say.
            let asks = self
                .scanner
                .trust_check()
                .filter(|check| check.available)
                .map(|check| check.network);
            match (fetches, asks) {
                (true, Some(NetworkUse::Never)) => notes.push(
                    "this service was started so that its check of who signed a file asks \
                     nobody: no list of revoked certificates is fetched, whatever the setting \
                     says"
                        .to_owned(),
                ),
                (false, Some(NetworkUse::AsTheSystemSeesFit)) => notes.push(
                    "this service was started so that Windows itself asks about a certificate \
                     as it sees fit: that goes on, whatever the setting for the lists of \
                     revoked certificates says"
                        .to_owned(),
                ),
                (false, Some(NetworkUse::ListedSigners)) => notes.push(
                    "this service was started so that its check of who signed a file fetches \
                     lists of revoked certificates: that goes on, whatever the setting says"
                        .to_owned(),
                ),
                // The setting and the service say the same, or the
                // service has no check that could ask anybody.
                _ => {}
            }
        }
        notes
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        // What the lock guards is whole after every statement: a value
        // that was written to the disk before it was put here.
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The settings as they are at this moment.
    #[must_use]
    pub fn settings(&self) -> Settings {
        *self.kept().settings.get()
    }

    /// The scans that run.
    #[must_use]
    pub fn jobs(&self) -> &Jobs {
        &self.jobs
    }

    /// The limits this service was given.
    #[must_use]
    pub fn config(&self) -> Config {
        self.config
    }

    /// How many places callers of `user` have at this moment: its
    /// connections, from the moment each was made, without those that
    /// came with an administrator's rights, which are in no user's
    /// share.
    #[must_use]
    pub fn places_of(&self, user: &str) -> usize {
        self.seats().of.get(user).copied().unwrap_or(0)
    }

    /// Begins the end: no scan starts from here on, and every scan that
    /// runs is asked to stop. Each still sends its report, which says that
    /// it was cut short.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.jobs.close();
    }

    /// [`stop`](Self::stop), and how long whoever serves is to wait for
    /// the scans to end. The shortest time that is ever asked for
    /// holds.
    pub(crate) fn stop_within(&self, patience: Duration) {
        let millis = u64::try_from(patience.as_millis()).unwrap_or(u64::MAX);
        self.stop_millis.fetch_min(millis, Ordering::SeqCst);
        self.stop();
    }

    /// How long to wait for the scans of a service that was stopped.
    pub(crate) fn stop_patience(&self) -> Duration {
        Duration::from_millis(self.stop_millis.load(Ordering::SeqCst))
    }

    /// Writes a line to the service's log, for the parts of the service
    /// that are not a conversation.
    pub(crate) fn note(&self, line: &str) {
        (self.log)(line);
    }

    /// Whether [`stop`](Self::stop) was called.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Counts a caller in, if there is room for one more. The caller is
    /// counted out again when what this returns is dropped.
    pub(crate) fn admit(self: &Arc<Self>) -> Option<Admitted> {
        let limit = self.config.max_connections.max(1);
        self.connections
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
                (now < limit).then_some(now + 1)
            })
            .ok()
            .map(|_| Admitted(Arc::clone(self)))
    }

    fn seats(&self) -> std::sync::MutexGuard<'_, Seats> {
        // Counts that are whole after every statement.
        self.seats.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives a caller its place, now that the service knows who it is.
    /// The place is given back when what this returns is dropped.
    ///
    /// # Errors
    ///
    /// Why there is none, as a sentence for the caller: its user has as
    /// many as one user may have, or the places that are not kept for
    /// administrators are taken. Neither is said to a caller with an
    /// administrator's rights. An administrator's programs without those
    /// rights are the same user as the ones with them, so a share that
    /// counted both would let the first keep the second out of the very
    /// places that are kept for it.
    fn seat(&self, who: &Identity) -> Result<Seat<'_>, String> {
        if who.administrator {
            return Ok(Seat {
                server: self,
                counted: None,
            });
        }
        let per_user = self.config.max_connections_per_user.max(1);
        let all = self.config.max_connections.max(1);
        // At least one place is anybody's, whatever is kept.
        let common = all
            .saturating_sub(self.config.kept_for_administrators)
            .max(1);
        let mut seats = self.seats();
        let has = seats.of.get(&who.user).copied().unwrap_or(0);
        if has >= per_user {
            return Err(format!(
                "this user has {has} connections to the service, which is as many as one user may have"
            ));
        }
        if seats.common >= common {
            return Err(format!(
                "the {common} places for callers without administrator rights are taken"
            ));
        }
        seats.common += 1;
        *seats.of.entry(who.user.clone()).or_insert(0) += 1;
        Ok(Seat {
            server: self,
            counted: Some(who.user.clone()),
        })
    }

    /// Tells a caller for whom there is no room that the service is busy.
    /// The caller's `hello` is not waited for: a caller that says nothing
    /// would keep everybody behind it waiting.
    pub(crate) fn turn_away<S: Read + Write + Timeouts>(&self, stream: S) {
        let mut caller = Line::new(stream, self.config.patience.answer);
        // Whether it arrives is the caller's business.
        let _ = caller.say(&ServerMessage::Error {
            id: 0,
            code: ErrorCode::Busy,
            message: format!(
                "the service has {} callers connected, which is as many as it takes",
                self.config.max_connections.max(1)
            ),
        });
    }

    /// Talks to one caller until the caller leaves, says something that
    /// ends the conversation, or is not heard from for longer than the
    /// service waits.
    pub fn handle<S: Read + Write + Send + Timeouts + Known>(&self, stream: S) {
        let mut caller = Line::new(stream, self.config.patience.answer);
        let Ok((who, reading, _seat)) = self.greet(&mut caller) else {
            return;
        };
        // Every way out of this loop is the end of the conversation, and
        // gives the caller's place back.
        while self.answer_one(&mut caller, &who, &reading).is_ok() {}
    }

    /// With what the scans of the caller at `stream` read.
    fn reading<S: Known>(&self, stream: &mut S) -> Reading {
        if self.config.scans_as == ScansAs::Itself {
            return Reading::AsItself;
        }
        match stream.rights() {
            Ok(rights) => Reading::As(rights),
            Err(Withheld::ByTheCaller) => Reading::Refused(
                ErrorCode::NotAllowed,
                "this service scans with the rights of whoever asks, and this caller connected \
                 in a way that lets the service see who it is and not act for it; nothing was \
                 scanned"
                    .to_owned(),
            ),
            Err(Withheld::BySystem(error)) => {
                (self.log)(&format!(
                    "a caller gets no scans: its rights could not be had: {}",
                    printable(&error.to_string(), LOGGED_CHARS)
                ));
                Reading::Refused(
                    ErrorCode::Internal,
                    "this service scans with the rights of whoever asks, and could not get \
                     this caller's from the system; nothing was scanned"
                        .to_owned(),
                )
            }
        }
    }

    /// The start of a conversation. The service finds out who made the
    /// connection and whether that user has a place left. Then the
    /// caller names its protocol, and the service agrees or says which
    /// it speaks.
    fn greet<S: Read + Write + Timeouts + Known>(
        &self,
        caller: &mut Line<S>,
    ) -> Result<(Identity, Reading, Seat<'_>), Gone> {
        // Who is calling is asked of the connection before the caller
        // has said a word. A caller is whoever made the connection, and
        // not whoever writes on it: a program can be handed a
        // connection that somebody else made, and what it writes there
        // is still the other's call.
        let who = match caller.connection.stream_mut().who() {
            Ok(who) => who,
            Err(error) if BelowOrdinary::is_said_by(&error) => {
                // Let go before it has a place or a name. Such a caller
                // may be one of very many, from a program that does
                // nothing else, so the log gets a line for the first,
                // the tenth, the hundredth and so on, and not for each.
                // Whoever is not taken as a caller must not be able to
                // push everything else out of the log. Each reason
                // counts for itself, so that many of one kind do not
                // hide the first of the other.
                let count = self.below_ordinary.fetch_add(1, Ordering::Relaxed) + 1;
                if is_a_power_of_ten(count) {
                    (self.log)(&format!(
                        "a caller was let go: it runs below the level of an ordinary program; \
                         that makes {count} since the service started"
                    ));
                }
                let _ = caller.refuse(
                    0,
                    ErrorCode::NotAllowed,
                    "the service takes no caller that runs below the level of an ordinary \
                     program",
                );
                return Err(Gone);
            }
            Err(error) => {
                let count = self.unnamed.fetch_add(1, Ordering::Relaxed) + 1;
                if is_a_power_of_ten(count) {
                    (self.log)(&format!(
                        "a caller was let go: who it is could not be found out: {}; that \
                         makes {count} since the service started",
                        printable(&error.to_string(), LOGGED_CHARS)
                    ));
                }
                let _ = caller.refuse(
                    0,
                    ErrorCode::NotAllowed,
                    "the service could not find out who is calling; it takes callers whose \
                     connection says who made it",
                );
                return Err(Gone);
            }
        };
        // From this moment the caller has one of its user's places, and
        // not only from its first word: a caller that connects and says
        // nothing counts like any other.
        let seat = match self.seat(&who) {
            Ok(seat) => seat,
            Err(why) => {
                let _ = caller.refuse(0, ErrorCode::Busy, &why);
                return Err(Gone);
            }
        };
        // Asked with the question who it is, so that both answers are
        // about the same caller for as long as the conversation lasts.
        // A caller whose rights are not to be had is still a caller: it
        // is told so when it asks for a scan, and may ask for
        // everything else.
        let reading = self.reading(caller.connection.stream_mut());

        let patience = self.config.patience;
        match caller.hear(patience.hello, patience.message) {
            Ok(ClientMessage::Hello {
                protocol: PROTOCOL, ..
            }) => {
                caller.say(&ServerMessage::Hello {
                    protocol: PROTOCOL,
                    service: SERVICE_VERSION.to_owned(),
                    engine: ENGINE_VERSION.to_owned(),
                })?;
                Ok((who, reading, seat))
            }
            Ok(ClientMessage::Hello { protocol, .. }) => {
                let _ = caller.say(&ServerMessage::Refused {
                    message: format!(
                        "this service speaks protocol {PROTOCOL}, and the caller speaks {protocol}"
                    ),
                    protocols: vec![PROTOCOL],
                });
                Err(Gone)
            }
            Ok(_) | Err(Error::Unknown(_)) => {
                let _ = caller.refuse(0, ErrorCode::Protocol, "the first message is hello");
                Err(Gone)
            }
            Err(error) if error.is_timeout() => {
                let _ = caller.refuse(
                    0,
                    ErrorCode::Timeout,
                    &format!(
                        "no hello within {}, or one that was begun and not ended within {}",
                        in_words(patience.hello),
                        in_words(patience.message)
                    ),
                );
                Err(Gone)
            }
            Err(error) => {
                caller.say_why_it_ends(&error);
                Err(Gone)
            }
        }
    }

    /// Reads one request of the caller `who` and answers it.
    fn answer_one<S: Read + Write + Send + Timeouts>(
        &self,
        caller: &mut Line<S>,
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        let patience = self.config.patience;
        match caller.hear(patience.idle, patience.message) {
            Ok(ClientMessage::Hello { .. }) => {
                caller.refuse(0, ErrorCode::Protocol, "hello was said already")
            }
            Ok(ClientMessage::Scan { id, roots }) => self.scan(caller, id, &roots, who, reading),
            Ok(ClientMessage::Cancel { id, job }) => {
                // A scan of somebody else is, for this caller, a scan
                // that is not there.
                let was_running = self.jobs.cancel(job, who);
                if was_running {
                    (self.log)(&format!("scan {job}: asked to stop"));
                }
                caller.say(&ServerMessage::Cancelled {
                    id,
                    job,
                    was_running,
                })
            }
            Ok(ClientMessage::Settings { id }) => {
                let answer = {
                    let kept = self.kept();
                    ServerMessage::Settings {
                        id,
                        settings: *kept.settings.get(),
                        notes: self.notes_for_all(&kept),
                    }
                };
                caller.say(&answer)
            }
            Ok(ClientMessage::Set { id, setting }) => self.set(caller, id, setting, who),
            Ok(ClientMessage::Changes { id, limit }) => self.changes(caller, id, limit, who),
            Ok(ClientMessage::History { id, limit }) => self.history(caller, id, limit, who),
            Ok(ClientMessage::Exclude { id, path }) => {
                self.exclude(caller, id, &path, who, reading)
            }
            Ok(ClientMessage::Include { id, exclusion }) => {
                self.include(caller, id, exclusion, who)
            }
            Ok(ClientMessage::Exclusions { id }) => self.exclusions(caller, id, who),
            Ok(ClientMessage::Schedule { id, days, at, what }) => {
                self.schedule(caller, id, (days, at), &what, who, reading)
            }
            Ok(ClientMessage::Unschedule { id, schedule }) => {
                self.unschedule(caller, id, schedule, who)
            }
            Ok(ClientMessage::Schedules { id }) => self.schedules(caller, id, who),
            Ok(ClientMessage::Status { id }) => {
                let reads_the_list = self.may_read_exclusions(who);
                let (settings, in_the_list, folders, set, scheduled, mut notes) = {
                    let kept = self.kept();
                    let mut notes = self.notes_for_all(&kept);
                    // How the list of exclusions is kept is everybody's
                    // to know, as how many folders it has is: it says
                    // whether a scan leaves anything out.
                    notes.extend(kept.exclusions.notes());
                    // And so is how the schedules are kept: no schedule
                    // is no scan in the night.
                    notes.extend(self.schedule_notes(&kept, who));
                    if self.may_change(who) {
                        notes.extend(kept.record_notes());
                    }
                    let folders = kept.exclusions.get().folders();
                    (
                        *kept.settings.get(),
                        folders.len() as u64,
                        reads_the_list.then(|| folders.to_vec()),
                        kept.schedules.get().schedules().len() as u64,
                        self.runs_of_all(&kept),
                        notes,
                    )
                };
                // How the folders of the list stand at this moment is
                // for whoever may read the list. Looking opens each of
                // them: after the lock above is let go, and for nobody
                // else.
                let stands = folders.map(|folders| exclusions::held(&*self.system, &folders));
                // After the lock above is let go: the history has its
                // own.
                notes.extend(self.history.notes(who));
                caller.say(&ServerMessage::Status {
                    id,
                    status: Status {
                        service: SERVICE_VERSION.to_owned(),
                        engine: ENGINE_VERSION.to_owned(),
                        uptime_seconds: self.started.elapsed().as_secs(),
                        jobs: self.jobs.running_of(who),
                        scans_finished: self.jobs.finished_of(who),
                        // As a scan that started at this moment would
                        // have it: the check that the settings pick.
                        runs_with: Some(json!({
                            "detectors": self.scanner.detectors(),
                            "trust_check": self.scanner_under(settings).trust_check(),
                        })),
                        settings: Some(settings),
                        exclusions: Some(in_the_list),
                        exclusions_resting: stands.as_ref().map(|held| held.resting as u64),
                        exclusions_open: stands.as_ref().map(|held| held.open as u64),
                        schedules: Some(set),
                        scheduled,
                        notes,
                        caller: Some(who.clone()),
                    },
                })
            }
            // A whole frame that is no request: one of a later version,
            // perhaps. The caller is told, and may go on.
            Err(Error::Unknown(_)) => caller.refuse(
                0,
                ErrorCode::Protocol,
                "not a request that this service knows",
            ),
            Err(error) if error.is_timeout() => {
                let _ = caller.refuse(
                    0,
                    ErrorCode::Timeout,
                    &format!(
                        "nothing was asked for {}, or a message was begun and not ended within {}; the connection is ended, and a new one can be made",
                        in_words(patience.idle),
                        in_words(patience.message)
                    ),
                );
                Err(Gone)
            }
            Err(error) => {
                caller.say_why_it_ends(&error);
                Err(Gone)
            }
        }
    }

    /// Whether `who` may change the service's state and read who
    /// changed it.
    fn may_change(&self, who: &Identity) -> bool {
        !self.config.changes_need_administrator || who.administrator
    }

    /// Tells a caller of the scans in the history that are the caller's
    /// to know of.
    fn history<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        limit: u32,
        who: &Identity,
    ) -> Result<(), Gone> {
        if !self.history.has_a_folder() {
            return caller.refuse(
                id,
                ErrorCode::Unavailable,
                "this service was started without a folder for its state, and keeps no history \
                 of scans",
            );
        }
        // Every user may ask, and an answer reads a file: only so many
        // are made at a time, and only so many of them for one user.
        let answer = match Asking::begin(&self.reading_history, who) {
            Ok(_place) => self
                .history
                .read(who, usize::try_from(limit).unwrap_or(usize::MAX)),
            Err(why) => return caller.refuse(id, ErrorCode::Busy, why),
        };
        caller.say(&ServerMessage::History {
            id,
            history: answer,
        })
    }

    /// What every change of a part of the state brings with it, before
    /// the line about the change itself is written: a word in the log
    /// if the change may not outlast the power going now, and a line in
    /// the record if the new file took the place of one that was in the
    /// way. What that file held is gone, and the record says who made
    /// it go, what was the matter with it, and with `as_it_is` what the
    /// part is from here on.
    fn before_the_change(
        &self,
        kept: &mut Kept,
        done: &Done,
        who: &Identity,
        part: &Called,
        as_it_is: Value,
    ) {
        if let Some(why) = &done.not_through {
            (self.log)(&printable(
                &format!(
                    "{} were changed, and the folder could not be written through to the \
                     disk ({why}): the change holds, and may not outlast the power going at \
                     this moment",
                    part.called
                ),
                SAID_CHARS,
            ));
        }
        if let Some(why) = &done.replaced {
            let replaced = Change {
                at: now(),
                by: By::User,
                who: who.user.clone(),
                what: format!("{}.replaced", part.part),
                from: Value::Null,
                to: as_it_is,
                reason: Some(printable(
                    &format!(
                        "the file of {} was one that the service could not use ({why}), and \
                         {} while it was there; a new file was put in its place, and what \
                         the old one held is gone",
                        part.called, part.held
                    ),
                    SAID_CHARS,
                )),
            };
            (self.log)(&printable(
                &format!(
                    "{} were {} by {}, and the new file took the place of one that the \
                     service could not use: {why}",
                    part.called, part.done, replaced.who
                ),
                SAID_CHARS,
            ));
            kept.write(&replaced, &self.log);
        }
    }

    /// And after it: whoever changed a part has seen to the files of it
    /// that were put aside. The note about those is gone from here on,
    /// and the record says who made it go. The newest few by name, and
    /// the older ones counted: the line has to fit a line, and the
    /// newest are the ones that are kept.
    fn after_the_change(&self, kept: &mut Kept, done: &Done, who: &Identity, part: &Called) {
        if done.seen_to.is_empty() {
            return;
        }
        let (named, older) = state::newest(&done.seen_to);
        let seen = Change {
            at: now(),
            by: By::User,
            who: who.user.clone(),
            what: format!("{}.seen_to", part.part),
            from: json!(named),
            to: Value::Null,
            reason: (older > 0).then(|| {
                format!(
                    "and {older} older {}",
                    if older == 1 { "one" } else { "ones" }
                )
            }),
        };
        (self.log)(&printable(
            &format!(
                "{} were {} by {}, which sees to what was put aside of them: {}",
                part.called,
                part.done,
                seen.who,
                done.seen_to.join(", ")
            ),
            LOGGED_CHARS,
        ));
        kept.write(&seen, &self.log);
    }

    /// Changes one setting, for a caller that may.
    fn set<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        setting: Setting,
        who: &Identity,
    ) -> Result<(), Gone> {
        if !self.may_change(who) {
            return caller.refuse(
                id,
                ErrorCode::NeedsAdministrator,
                "changing a setting takes an administrator's rights, and this caller has none; \
                 nothing was changed",
            );
        }
        // The scans that run at this moment, as this caller may know of
        // them: each read the settings when it started, and goes on as
        // it started. Counted before the change, and outside the lock
        // of the state, which the scans have a lock of their own beside.
        let running = self.jobs.running_of(who).len();
        // The lock is held from the reading of what is there to the
        // writing of what comes of it, and let go before a word is said
        // to the caller, who may take its time.
        let outcome = {
            let mut kept = self.kept();
            let before = *kept.settings.get();
            // Whether the lists are off at this moment because a file
            // of the settings could not be used. A change ends that
            // saying, and leaves the lists off unless it names them.
            let held_back = Self::lists_are_held_back(&kept);
            let mut after = before;
            let (from, to) = match setting {
                Setting::Archives(value) => {
                    after.archives = value;
                    (json!(before.archives), json!(value))
                }
                Setting::RevocationLists(value) => {
                    after.revocation_lists = value;
                    (json!(before.revocation_lists), json!(value))
                }
            };
            // Written also when it is what was there: that is how
            // somebody who may says that the settings are as they
            // should be, after a file of them was put aside.
            match kept.settings.set(after) {
                Ok(done) => {
                    // The setting is on the disk by now, and the record
                    // follows it: a line in the record says what
                    // happened, never what was only tried.
                    //
                    // First, a file that was in the way, and that this
                    // change has put a new file in the place of. The
                    // record says all the settings as they are from
                    // here on: what the old file said about each of
                    // them is not known, so every one that this change
                    // did not name has just become its default for
                    // good.
                    self.before_the_change(&mut kept, &done, who, &SETTINGS, json!(after));
                    if after != before {
                        let change = Change {
                            at: now(),
                            by: By::User,
                            who: who.user.clone(),
                            what: format!("settings.{}", setting.name()),
                            from,
                            to,
                            reason: None,
                        };
                        (self.log)(&printable(
                            &format!(
                                "{} changed from {} to {} by {}",
                                change.what, change.from, change.to, change.who
                            ),
                            LOGGED_CHARS,
                        ));
                        kept.write(&change, &self.log);
                    }
                    self.after_the_change(&mut kept, &done, who, &SETTINGS);
                    let mut notes = self.notes_for_all(&kept);
                    // The settings are somebody's again, and nothing
                    // is said any more of the file that could not be
                    // used. The lists are still off, by nobody's word,
                    // and this answer is the last place to say so, and
                    // which setting it is that switches them on.
                    if self.fetching.is_some()
                        && held_back
                        && !matches!(setting, Setting::RevocationLists(_))
                    {
                        notes.push(format!(
                            "the lists of revoked certificates stay switched off, as they have \
                             been since a file of the settings could not be used. Switching \
                             them on is a change of its own, of the setting {}",
                            Setting::RevocationLists(true).name()
                        ));
                    }
                    // Whoever switches something off wants to know at
                    // that moment that it is not off for a scan which
                    // runs already: a scan of everything can run for
                    // hours. Said in the answer to the change, and
                    // nowhere else.
                    if after != before && running > 0 {
                        notes.push(format!(
                            "{} started before this change and {} as {} started, to {} end: \
                             a scan goes by the settings as they are when it starts",
                            if running == 1 {
                                "1 scan that runs now".to_owned()
                            } else {
                                format!("{running} scans that run now")
                            },
                            if running == 1 { "goes on" } else { "go on" },
                            if running == 1 { "it" } else { "they" },
                            if running == 1 { "its" } else { "their" },
                        ));
                    }
                    Ok(ServerMessage::Settings {
                        id,
                        settings: after,
                        notes,
                    })
                }
                Err(error) => Err(error),
            }
        };
        match outcome {
            Ok(answer) => caller.say(&answer),
            Err(error @ NotChanged::Write { .. }) => {
                (self.log)(&printable(&error.to_string(), LOGGED_CHARS));
                caller.refuse(id, ErrorCode::Internal, &error.to_string())
            }
            // A file in the way that could not be replaced either:
            // nothing is wrong with the service, and nothing changes
            // until somebody has removed the file. The log has it too.
            Err(error @ NotChanged::InTheWay { .. }) => {
                let said = printable(&error.to_string(), SAID_CHARS);
                (self.log)(&said);
                caller.refuse(id, ErrorCode::Unavailable, &said)
            }
            Err(error) => caller.refuse(id, ErrorCode::Unavailable, &error.to_string()),
        }
    }

    /// Says who changed what, to a caller that may know.
    fn changes<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        limit: u32,
        who: &Identity,
    ) -> Result<(), Gone> {
        if !self.may_change(who) {
            return caller.refuse(
                id,
                ErrorCode::NeedsAdministrator,
                "who changed the service's settings is told to callers with an \
                 administrator's rights, and this caller has none",
            );
        }
        let (lines, mut notes) = {
            let kept = self.kept();
            if matches!(kept.settings.standing(), Standing::NotKept) {
                drop(kept);
                return caller.refuse(
                    id,
                    ErrorCode::Unavailable,
                    "this service was started without a folder for its state: nothing can be \
                     changed, and it keeps no record of changes",
                );
            }
            (
                kept.record.as_ref().map(FileLog::lines).unwrap_or_default(),
                kept.record_notes(),
            )
        };
        // A file of the record that is there and could not be read at
        // this moment: what is shown lacks its lines, and says so. An
        // empty list that was really a file somebody else held would
        // read as "nobody changed anything".
        for unread in &lines.unread {
            notes.push(printable(
                &format!(
                    "a file of the record could not be read ({unread}): the changes in it \
                     are missing here"
                ),
                SAID_CHARS,
            ));
        }
        let lines = lines.lines;
        // A line that is not a change is passed over, and counted: one
        // that the end of the program cut off, or one that something
        // else wrote into the file.
        let mut changes = Vec::with_capacity(lines.len());
        let mut unread = 0_u64;
        for line in lines.iter().filter(|line| !line.trim().is_empty()) {
            match serde_json::from_str::<Change>(line) {
                Ok(change) => changes.push(change),
                Err(_) => unread += 1,
            }
        }
        if unread > 0 {
            notes.push(format!(
                "{unread} {} of the record could not be read as {} and {} passed over",
                if unread == 1 { "line" } else { "lines" },
                if unread == 1 { "a change" } else { "changes" },
                if unread == 1 { "was" } else { "were" },
            ));
        }
        let most = match usize::try_from(limit) {
            Ok(0) | Err(_) => MAX_CHANGES,
            Ok(limit) => limit.min(MAX_CHANGES),
        };
        let omitted = changes.len().saturating_sub(most);
        let changes = changes.split_off(omitted);
        caller.say(&ServerMessage::Changes {
            id,
            record: Record {
                changes,
                omitted: omitted as u64,
                notes,
            },
        })
    }

    /// Whether `who` is told which folders scans leave out.
    ///
    /// The one place that decides it. Whoever may change the list may
    /// read it, and nobody else: a list of what is not scanned is where
    /// a program goes that does not want to be found. The table of who
    /// may ask for what, in the roadmap, says the same.
    ///
    /// This keeps less back than it looks. A scan's report names every
    /// folder that the scan passed over, because a report that did not
    /// would call a scan clean that read nothing. So a user who scans a
    /// whole drive is told which folders of the list that scan came to.
    /// What only the list says is who named a folder and when, what was
    /// found about it, the folders that such a scan does not come to,
    /// and the entries that rest. How many folders there are is told to
    /// everybody, by `status`.
    fn may_read_exclusions(&self, who: &Identity) -> bool {
        self.may_change(who)
    }

    /// The list of exclusions as an answer: every folder with how it
    /// stands at this moment. The folders are looked at here, which
    /// opens each of them: never while the lock on the state is held.
    fn exclusions_answer(
        &self,
        id: u64,
        folders: &[exclusions::Folder],
        added: Option<u64>,
        removed: Option<&exclusions::Folder>,
        notes: Vec<String>,
    ) -> ServerMessage {
        ServerMessage::Exclusions {
            id,
            exclusions: Exclusions {
                folders: exclusions::listed(&*self.system, folders),
                added,
                removed: removed.map(|folder| exclusions::one(&*self.system, folder)),
                notes,
            },
        }
    }

    /// Says which folders scans leave out, to a caller that may know.
    fn exclusions<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        who: &Identity,
    ) -> Result<(), Gone> {
        if !self.may_read_exclusions(who) {
            return caller.refuse(
                id,
                ErrorCode::NeedsAdministrator,
                "which folders scans leave out is told to callers with an administrator's \
                 rights, and this caller has none; `status` says how many there are",
            );
        }
        let (folders, notes) = {
            let kept = self.kept();
            (
                kept.exclusions.get().folders().to_vec(),
                kept.exclusions.notes(),
            )
        };
        let answer = self.exclusions_answer(id, &folders, None, None, notes);
        caller.say(&answer)
    }

    /// Refuses a change of the list of exclusions that could not be
    /// written, as a change of the settings is refused.
    fn exclusions_not_changed<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        error: &NotChanged,
    ) -> Result<(), Gone> {
        match error {
            NotChanged::Write { .. } => {
                (self.log)(&printable(&error.to_string(), LOGGED_CHARS));
                caller.refuse(id, ErrorCode::Internal, &error.to_string())
            }
            NotChanged::InTheWay { .. } => {
                let said = printable(&error.to_string(), SAID_CHARS);
                (self.log)(&said);
                caller.refuse(id, ErrorCode::Unavailable, &said)
            }
            _ => caller.refuse(id, ErrorCode::Unavailable, &error.to_string()),
        }
    }

    /// Names a folder that scans leave out from now on, for a caller
    /// that may.
    fn exclude<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        path: &str,
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        if !self.may_change(who) {
            return caller.refuse(
                id,
                ErrorCode::NeedsAdministrator,
                "naming a folder that scans leave out takes an administrator's rights, and \
                 this caller has none; nothing was changed",
            );
        }
        let cannot = |why: &str| {
            format!(
                "\"{}\" cannot be left out: {why}",
                printable(path, LOGGED_CHARS)
            )
        };
        let full = || {
            cannot(&format!(
                "the list has {} folders, which is as many as it takes: take one back first, \
                 or name a folder that holds several of them",
                exclusions::MAX_FOLDERS
            ))
        };
        // A service that keeps nothing says so before it opens
        // anything, and so does one whose list is full: a folder that
        // is taken is given a mark, and one that is not should not be.
        {
            let kept = self.kept();
            if matches!(kept.exclusions.standing(), Standing::NotKept) {
                drop(kept);
                return caller.refuse(
                    id,
                    ErrorCode::Unavailable,
                    &NotChanged::NotKept(exclusions::List::CALLED).to_string(),
                );
            }
            if kept.exclusions.get().folders().len() >= exclusions::MAX_FOLDERS {
                drop(kept);
                return caller.refuse(id, ErrorCode::BadRequest, &full());
            }
        }
        // The path is the caller's, and is opened as the caller: a
        // drive letter means what it means to that user, and nothing is
        // opened that the caller could not open.
        let rights: Option<&dyn Rights> = match reading {
            Reading::AsItself => None,
            Reading::As(rights) => Some(&**rights),
            Reading::Refused(code, _) => {
                return caller.refuse(
                    id,
                    *code,
                    "the service opens the folder with the caller's own rights, and this \
                     caller's are not to be had; nothing was opened with the service's \
                     rights instead",
                );
            }
        };
        let folder = match request::folder(path) {
            Ok(folder) => folder,
            Err(why) => return caller.refuse(id, ErrorCode::BadRequest, &why),
        };
        // In the form in which every name is taken as it is written, as
        // a scan opens what it is given.
        let exact = match warden_path::exact(&folder) {
            Ok(exact) => exact,
            Err(error) => {
                return caller.refuse(id, ErrorCode::BadRequest, &cannot(&error.to_string()));
            }
        };
        let asked = match warden_engine::rights::with(rights, || places::open_to_ask(&exact)) {
            Ok(Ok(asked)) => asked,
            Ok(Err(error)) => {
                // As for a path to scan: one that is not there, or that
                // the caller may not open, is "not found".
                let code = match error.kind() {
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => {
                        ErrorCode::NotFound
                    }
                    _ => ErrorCode::BadRequest,
                };
                return caller.refuse(
                    id,
                    code,
                    &cannot(&format!("it could not be opened as this caller: {error}")),
                );
            }
            Err(error) => {
                return caller.refuse(
                    id,
                    ErrorCode::Internal,
                    &cannot(&format!(
                        "the caller's rights could not be taken on ({error}), and nothing is \
                         opened with the service's own instead"
                    )),
                );
            }
        };
        // Everything that takes time, before the lock: the system is
        // asked about the folder, and the folders below it are looked
        // at.
        let found = match exclusions::find(&*self.system, &asked, self.config.look_below) {
            Ok(found) => found,
            Err(why) => return caller.refuse(id, ErrorCode::BadRequest, &cannot(&why)),
        };
        let place = exclusions::in_the_record(&self.system.written(&found.place));
        let outcome = {
            let mut kept = self.kept();
            // Looked at again now that nobody else can change the list:
            // whether the folder is in it, and whether there is room.
            match kept.exclusions.get().with(found, path, &now(), &who.user) {
                Err(NotAdded::Twice(number)) => Err(Ok(cannot(&format!(
                    "it is left out already, as number {number}"
                )))),
                Err(NotAdded::Full) => Err(Ok(full())),
                Ok((after, number)) => {
                    let count = after.folders().len();
                    match kept.exclusions.set(after) {
                        Ok(done) => {
                            self.before_the_change(
                                &mut kept,
                                &done,
                                who,
                                &EXCLUSIONS,
                                json!(count),
                            );
                            let change = Change {
                                at: now(),
                                by: By::User,
                                who: who.user.clone(),
                                what: "exclusions.added".to_owned(),
                                from: Value::Null,
                                to: json!({
                                    "id": number,
                                    "as": exclusions::in_the_record(path),
                                    "place": place,
                                }),
                                reason: None,
                            };
                            (self.log)(&printable(
                                &format!(
                                    "exclusions: number {number} added by {}: {place}",
                                    change.who
                                ),
                                SAID_CHARS,
                            ));
                            kept.write(&change, &self.log);
                            self.after_the_change(&mut kept, &done, who, &EXCLUSIONS);
                            Ok((
                                number,
                                kept.exclusions.get().folders().to_vec(),
                                kept.exclusions.notes(),
                            ))
                        }
                        Err(error) => Err(Err(error)),
                    }
                }
            }
        };
        match outcome {
            Ok((number, folders, notes)) => {
                let answer = self.exclusions_answer(id, &folders, Some(number), None, notes);
                caller.say(&answer)
            }
            Err(Ok(why)) => caller.refuse(id, ErrorCode::BadRequest, &why),
            Err(Err(error)) => self.exclusions_not_changed(caller, id, &error),
        }
    }

    /// Takes a folder back that scans leave out, for a caller that may.
    fn include<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        number: u64,
        who: &Identity,
    ) -> Result<(), Gone> {
        if !self.may_change(who) {
            return caller.refuse(
                id,
                ErrorCode::NeedsAdministrator,
                "taking back a folder that scans leave out takes an administrator's rights, \
                 and this caller has none; nothing was changed",
            );
        }
        let outcome = loop {
            // The folder that has the number now, and the lock let go:
            // how its place is written is asked of the system, which is
            // not done while everybody else waits for the state.
            let looked_up = self
                .kept()
                .exclusions
                .get()
                .folders()
                .iter()
                .find(|folder| folder.id == number)
                .cloned();
            let Some(looked_up) = looked_up else {
                break Err(None);
            };
            let place = exclusions::in_the_record(&self.system.written(&looked_up.place()));
            let mut kept = self.kept();
            break match kept.exclusions.get().without(number) {
                None => Err(None),
                // The entry under the number is not the one that was
                // looked up a moment ago. The list gives a number out
                // once, so nothing brings this about as the service is
                // written, and no test comes here. It is kept so that
                // a later change which does bring it about leads to
                // another look, and not to a line in the record with
                // one folder's place and another folder's name.
                Some((_, folder)) if folder != looked_up => continue,
                Some((after, folder)) => {
                    let count = after.folders().len();
                    match kept.exclusions.set(after) {
                        Ok(done) => {
                            self.before_the_change(
                                &mut kept,
                                &done,
                                who,
                                &EXCLUSIONS,
                                json!(count),
                            );
                            let change = Change {
                                at: now(),
                                by: By::User,
                                who: who.user.clone(),
                                what: "exclusions.removed".to_owned(),
                                from: json!({
                                    "id": number,
                                    "as": exclusions::in_the_record(&folder.written),
                                    "place": place,
                                }),
                                to: Value::Null,
                                reason: None,
                            };
                            (self.log)(&printable(
                                &format!(
                                    "exclusions: number {number} taken back by {}: {place}",
                                    change.who
                                ),
                                SAID_CHARS,
                            ));
                            kept.write(&change, &self.log);
                            self.after_the_change(&mut kept, &done, who, &EXCLUSIONS);
                            Ok((
                                folder,
                                kept.exclusions.get().folders().to_vec(),
                                kept.exclusions.notes(),
                            ))
                        }
                        Err(error) => Err(Some(error)),
                    }
                }
            };
        };
        match outcome {
            Ok((folder, folders, notes)) => {
                let answer = self.exclusions_answer(id, &folders, None, Some(&folder), notes);
                caller.say(&answer)
            }
            Err(None) => caller.refuse(
                id,
                ErrorCode::NotFound,
                &format!(
                    "the list of folders that scans leave out has no number {number}; nothing \
                     was changed"
                ),
            ),
            Err(Some(error)) => self.exclusions_not_changed(caller, id, &error),
        }
    }

    /// Whether `who` is told which folders a schedule names, and who
    /// set it and when.
    ///
    /// Every caller is told when each schedule runs and how much it
    /// scans, and only a caller who may set one is told which folders:
    /// a path that an administrator wrote can name a folder that a
    /// user may not see, and a scan of one folder every night says
    /// where somebody expects something. It is this one function, and
    /// the table of who may ask for what, in the roadmap, says the
    /// same.
    fn may_read_what_schedules_name(&self, who: &Identity) -> bool {
        self.may_change(who)
    }

    /// What `who` is told about how the schedules are kept. That their
    /// file could not be used is everybody's to know: no schedule is
    /// no scan in the night. So is that nothing runs them yet, for as
    /// long as that is so. What became of the service's own notes on
    /// them is for whoever looks after the computer.
    fn schedule_notes(&self, kept: &Kept, who: &Identity) -> Vec<String> {
        let mut notes = kept.schedules.notes();
        // A scan that was due and did not start is no scan in the
        // night, which is everybody's to know. So is that none starts.
        notes.extend(self.not_started_note());
        notes.extend(self.none_starts_note(kept));
        if self.may_change(who) {
            notes.extend(kept.served.notes());
            notes.extend(Self::ends_kept_note(kept));
        }
        notes
    }

    /// One schedule as a caller is told of it: `with_names` for a
    /// caller that may know which folders it names. How a place is
    /// written is asked of the system here: never while the lock on the
    /// state is held.
    fn told(
        &self,
        schedule: &schedules::Schedule,
        served: &schedules::Served,
        with_names: bool,
    ) -> Scheduled {
        let (everything, folders, named) = match &schedule.what {
            schedules::What::Everything => (true, 0, None),
            schedules::What::Folders(folders) => (
                false,
                folders.len() as u64,
                with_names.then(|| {
                    folders
                        .iter()
                        .map(|folder| ScheduledFolder {
                            written: exclusions::shown(&folder.written),
                            place: exclusions::shown(&self.system.written(&folder.place())),
                        })
                        .collect()
                }),
            ),
        };
        Scheduled {
            id: schedule.id,
            days: schedule.days,
            at: schedule.at,
            everything,
            folders,
            named,
            set: with_names.then(|| printable(&schedule.set, 64)),
            by: with_names.then(|| printable(&schedule.by, 512)),
            // How its scans have gone is every caller's to know.
            runs: served
                .of(schedule.id)
                .map(|remembered| self.runs(remembered)),
        }
    }

    /// The schedules as an answer for `who`: `set` with what the
    /// service remembers about each, which is `served`.
    #[allow(clippy::too_many_arguments)]
    fn schedules_answer(
        &self,
        id: u64,
        set: &[schedules::Schedule],
        served: &schedules::Served,
        added: Option<u64>,
        removed: Option<&schedules::Schedule>,
        notes: Vec<String>,
        who: &Identity,
    ) -> ServerMessage {
        let with_names = self.may_read_what_schedules_name(who);
        ServerMessage::Schedules {
            id,
            schedules: Schedules {
                schedules: set
                    .iter()
                    .map(|schedule| self.told(schedule, served, with_names))
                    .collect(),
                added,
                removed: removed.map(|schedule| self.told(schedule, served, with_names)),
                notes,
            },
        }
    }

    /// Says which scans are set for a time of day, to any caller, and
    /// to each as much as is that caller's to know.
    fn schedules<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        who: &Identity,
    ) -> Result<(), Gone> {
        let (set, served, notes) = {
            let kept = self.kept();
            (
                kept.schedules.get().schedules().to_vec(),
                kept.served_now(),
                self.schedule_notes(&kept, who),
            )
        };
        let answer = self.schedules_answer(id, &set, &served, None, None, notes, who);
        caller.say(&answer)
    }

    /// Refuses a change of the schedules that could not be written, as
    /// a change of the settings is refused. `more` is what the refusal
    /// says beyond why.
    fn schedules_not_changed<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        error: &NotChanged,
        more: &str,
    ) -> Result<(), Gone> {
        let said = printable(&format!("{error}{more}"), SAID_CHARS);
        match error {
            NotChanged::Write { .. } => {
                (self.log)(&printable(&said, LOGGED_CHARS));
                caller.refuse(id, ErrorCode::Internal, &said)
            }
            NotChanged::InTheWay { .. } => {
                (self.log)(&said);
                caller.refuse(id, ErrorCode::Unavailable, &said)
            }
            _ => caller.refuse(id, ErrorCode::Unavailable, &said),
        }
    }

    /// Writes the service's notes anew for an administrator who took a
    /// schedule back: without what was remembered about it, and so
    /// that files of the notes which were put aside are seen to by
    /// this change, as they are when a schedule is set. If the notes
    /// cannot be written, the log says so: what they hold about a
    /// number that no schedule has is not used, and is dropped when
    /// they next are written.
    fn write_the_notes_anew(&self, kept: &mut Kept, who: &Identity) {
        let (agreeing, dropped) = kept.served.get().agreeing_with(kept.schedules.get());
        match kept.served.set(agreeing) {
            Ok(noted) => {
                self.before_the_change(kept, &noted, who, &SERVED, Value::Null);
                self.after_the_change(kept, &noted, who, &SERVED);
            }
            Err(error) if !dropped.is_empty() => (self.log)(&printable(
                &format!(
                    "schedules: what the service remembers under {} is about no schedule, \
                     and could not be dropped ({error}). It is not used, and it is dropped \
                     when the notes are next written",
                    exclusions::numbered(&dropped)
                ),
                SAID_CHARS,
            )),
            Err(_) => {}
        }
    }

    /// What is done about the service's notes on its schedules when
    /// they have been read: when the service starts, and when a later
    /// look at the clock could read notes that could not be read
    /// before ([`Part::read_again`]).
    ///
    /// The log says if a file of them was put aside just now. What
    /// they remember about a number that no schedule has is dropped.
    /// And the rests that another version of the program left in them
    /// are lifted.
    fn settle_the_notes(&self, kept: &mut Kept) {
        let lost = kept
            .served
            .just_put_aside()
            .map(|(name, what)| (name.to_owned(), what.to_owned()));
        if let Some((name, what)) = lost {
            (self.log)(&printable(
                &format!(
                    "the service's notes on its schedules could not be used ({what}) and were \
                     put aside as {name}: every schedule counts as served up to now"
                ),
                SAID_CHARS,
            ));
        }
        // The two files are written one after the other, and either
        // can be lost by itself. What is remembered about a number that
        // no schedule has is dropped: of a schedule that was taken
        // back, or of one whose setting was never written. Not where
        // the schedules themselves could not be read: a file of them
        // that was merely held by another program, or that a newer
        // program wrote, says nothing about which numbers there are.
        self.drop_what_no_schedule_has(kept);
        // A rest is for the program that ran into it. Notes that
        // another version wrote are written anew with no schedule
        // resting, now: before a caller sets a schedule, which would
        // write the whole file as this version's, the old rests with
        // it.
        // Not where the schedules themselves could not be read: then
        // this program runs none of them, and the notes on them are
        // left as they are, for the program that can.
        let by = kept.served.get().written_by().to_owned();
        if by != SERVICE_VERSION
            && matches!(
                kept.schedules.standing(),
                Standing::Sound | Standing::InTheWay(_)
            )
            && let Some(lifted) = kept.served.get().without_rests(SERVICE_VERSION)
        {
            let by = if by.is_empty() {
                "no version that they name".to_owned()
            } else {
                format!("version {}", printable(&by, 64))
            };
            match kept.served.set_by_the_service(lifted) {
                Ok(_) => (self.log)(&format!(
                    "schedules: the service's notes on its schedules were written by {by}, \
                     and this is version {SERVICE_VERSION}: a schedule that rested under the \
                     other one does not rest any more"
                )),
                Err(error) => (self.log)(&printable(
                    &format!(
                        "schedules: the service's notes on its schedules were written by \
                         {by}, and the rests in them could not be lifted ({error})"
                    ),
                    SAID_CHARS,
                )),
            }
        }
    }

    /// Drops what the service remembers about numbers that no schedule
    /// has: of a schedule that was taken back, or of one whose setting
    /// was not written after what is remembered about it was. Notes
    /// that could not be read are left as they are.
    fn drop_what_no_schedule_has(&self, kept: &mut Kept) {
        // Which numbers there are is known only where the schedules are
        // what their file says, or where that file is not used at all.
        if !matches!(
            kept.schedules.standing(),
            Standing::Sound | Standing::InTheWay(_)
        ) {
            return;
        }
        // Notes that could not be read remember nothing here, so there
        // is nothing of theirs to drop, and they are not written over.
        let (agreeing, dropped) = kept.served.get().agreeing_with(kept.schedules.get());
        if dropped.is_empty() {
            return;
        }
        let which = exclusions::numbered(&dropped);
        match kept.served.set_by_the_service(agreeing) {
            Ok(done) => {
                (self.log)(&format!(
                    "schedules: what the service remembered under {which} was dropped: no \
                     schedule has {}",
                    if dropped.len() == 1 {
                        "that number"
                    } else {
                        "those numbers"
                    }
                ));
                if let Some(why) = &done.not_through {
                    (self.log)(&printable(
                        &format!(
                            "the service's notes on its schedules were written, and the \
                             folder could not be written through to the disk ({why})"
                        ),
                        SAID_CHARS,
                    ));
                }
            }
            Err(error) => (self.log)(&printable(
                &format!(
                    "schedules: what the service remembers under {which} is about no \
                     schedule, and could not be dropped ({error}). It is not used, and it is \
                     dropped when the notes are next written"
                ),
                SAID_CHARS,
            )),
        }
    }

    /// Opens one folder that a schedule is to name, by the path that
    /// the caller wrote and with the caller's rights, and has the
    /// system say where it really is: that place is what the schedule
    /// keeps.
    fn folder_of_a_schedule(
        &self,
        path: &str,
        rights: Option<&dyn Rights>,
    ) -> Result<schedules::Folder, (ErrorCode, String)> {
        let cannot = |why: &str| {
            format!(
                "\"{}\" cannot be scanned on a schedule: {why}; nothing was set",
                printable(path, LOGGED_CHARS)
            )
        };
        let folder = request::folder(path).map_err(|why| (ErrorCode::BadRequest, why))?;
        // In the form in which every name is taken as it is written, as
        // a scan opens what it is given.
        let exact = warden_path::exact(&folder)
            .map_err(|error| (ErrorCode::BadRequest, cannot(&error.to_string())))?;
        let asked = match warden_engine::rights::with(rights, || places::open_to_ask(&exact)) {
            Ok(Ok(asked)) => asked,
            Ok(Err(error)) => {
                // As for a path to scan: one that is not there, or that
                // the caller may not open, is "not found".
                let code = match error.kind() {
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => {
                        ErrorCode::NotFound
                    }
                    _ => ErrorCode::BadRequest,
                };
                return Err((
                    code,
                    cannot(&format!("it could not be opened as this caller: {error}")),
                ));
            }
            Err(error) => {
                return Err((
                    ErrorCode::Internal,
                    cannot(&format!(
                        "the caller's rights could not be taken on ({error}), and nothing is \
                         opened with the service's own instead"
                    )),
                ));
            }
        };
        let place = schedules::place_of(&*self.system, &asked)
            .map_err(|why| (ErrorCode::BadRequest, cannot(&why)))?;
        Ok(schedules::Folder {
            volume: place.volume,
            names: place.names,
            written: path.to_owned(),
        })
    }

    /// How much a schedule scans, in the few words of a line of the
    /// log.
    fn how_much(what: &schedules::What) -> String {
        match what {
            schedules::What::Everything => "everything".to_owned(),
            schedules::What::Folders(folders) if folders.len() == 1 => "1 folder".to_owned(),
            schedules::What::Folders(folders) => format!("{} folders", folders.len()),
        }
    }

    /// A schedule as a line of the record has it: its number, when it
    /// runs, and either that it scans everything or how many folders it
    /// names. The folders have a line each.
    fn schedule_in_the_record(schedule: &schedules::Schedule) -> Value {
        let mut line = json!({
            "id": schedule.id,
            "days": schedule.days.word(),
            "at": schedule.at.to_string(),
        });
        match &schedule.what {
            schedules::What::Everything => line["everything"] = json!(true),
            schedules::What::Folders(folders) => line["folders"] = json!(folders.len()),
        }
        line
    }

    /// Writes down that `schedule` was set or taken back: a line for
    /// the schedule and one for each folder that it names, of which
    /// `places` has how each is written, in their order. `added` says
    /// which of the two it was.
    fn record_a_schedule(
        &self,
        kept: &mut Kept,
        schedule: &schedules::Schedule,
        places: &[String],
        who: &Identity,
        added: bool,
    ) {
        let what = if added {
            "schedules.added"
        } else {
            "schedules.removed"
        };
        let value = Self::schedule_in_the_record(schedule);
        let (from, to) = if added {
            (Value::Null, value)
        } else {
            (value, Value::Null)
        };
        let change = Change {
            at: now(),
            by: By::User,
            who: who.user.clone(),
            what: what.to_owned(),
            from,
            to,
            reason: None,
        };
        (self.log)(&printable(
            &format!(
                "schedules: number {} {} by {}: {} at {}, {}",
                schedule.id,
                if added { "set" } else { "taken back" },
                change.who,
                schedule.days,
                schedule.at,
                Self::how_much(&schedule.what)
            ),
            SAID_CHARS,
        ));
        kept.write(&change, &self.log);
        let schedules::What::Folders(folders) = &schedule.what else {
            return;
        };
        for (folder, place) in folders.iter().zip(places) {
            let value = json!({
                "id": schedule.id,
                "as": exclusions::in_the_record(&folder.written),
                "place": place,
            });
            let (from, to) = if added {
                (Value::Null, value)
            } else {
                (value, Value::Null)
            };
            let line = Change {
                at: now(),
                by: By::User,
                who: who.user.clone(),
                what: format!("{what}.folder"),
                from,
                to,
                reason: None,
            };
            (self.log)(&printable(
                &format!("schedules: number {} names {place}", schedule.id),
                SAID_CHARS,
            ));
            kept.write(&line, &self.log);
        }
    }

    /// How each folder that `schedule` names is written for a person,
    /// as a line of the record has it, in their order. Asked of the
    /// system: never while the lock on the state is held.
    fn places_in_the_record(&self, what: &schedules::What) -> Vec<String> {
        match what {
            schedules::What::Everything => Vec::new(),
            schedules::What::Folders(folders) => folders
                .iter()
                .map(|folder| exclusions::in_the_record(&self.system.written(&folder.place())))
                .collect(),
        }
    }

    /// Sets a scan for a time of day, for a caller that may.
    fn schedule<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        (days, at): (Days, TimeOfDay),
        what: &ToScan,
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        if !self.may_change(who) {
            return caller.refuse(
                id,
                ErrorCode::NeedsAdministrator,
                "setting a scan for a time of day takes an administrator's rights, and this \
                 caller has none; nothing was changed",
            );
        }
        // A service whose schedules cannot be changed as they stand
        // says so before it opens anything: one that keeps nothing, or
        // whose file of them could not be read. And so does one that
        // has as many schedules as there can be.
        {
            let kept = self.kept();
            let standing = kept.schedules.can_be_set();
            let full = kept.schedules.get().schedules().len() >= schedules::MAX_SCHEDULES;
            drop(kept);
            if let Err(error) = standing {
                return self.schedules_not_changed(caller, id, &error, "");
            }
            if full {
                return caller.refuse(id, ErrorCode::BadRequest, &NotSet::Full.to_string());
            }
        }
        let what = match what {
            ToScan::Everything => {
                if !self.system.has_drives() {
                    return caller.refuse(
                        id,
                        ErrorCode::BadRequest,
                        "on this system a schedule names the folders that it scans: the \
                         service knows of no drives here that \"everything\" could mean; \
                         nothing was set",
                    );
                }
                schedules::What::Everything
            }
            ToScan::Folders(paths) => {
                // More paths than a schedule has folders are not
                // opened to see whether some of them are one place.
                if paths.len() > schedules::MAX_FOLDERS {
                    return caller.refuse(
                        id,
                        ErrorCode::BadRequest,
                        &NotSet::TooManyFolders.to_string(),
                    );
                }
                // The paths are the caller's, and each is opened as the
                // caller: a drive letter means what it means to that
                // user, and nothing is opened that the caller could not
                // open.
                let rights: Option<&dyn Rights> = match reading {
                    Reading::AsItself => None,
                    Reading::As(rights) => Some(&**rights),
                    Reading::Refused(code, _) => {
                        return caller.refuse(
                            id,
                            *code,
                            "the service opens a folder that a schedule is to name with the \
                             caller's own rights, and this caller's are not to be had; \
                             nothing was opened with the service's rights instead",
                        );
                    }
                };
                let mut folders = Vec::with_capacity(paths.len());
                for path in paths {
                    match self.folder_of_a_schedule(path, rights) {
                        Ok(folder) => folders.push(folder),
                        Err((code, why)) => return caller.refuse(id, code, &why),
                    }
                }
                schedules::What::Folders(schedules::each_once(folders))
            }
        };
        // The schedule counts as served up to this moment: the last one
        // that it names and that the clock has reached. Its first scan
        // is at its next time, and one that is set a moment before its
        // time runs at that time.
        let read = self.clock.look();
        let not_local = read.and_then(|read| read.not_local);
        let Some(served_up_to) =
            read.and_then(|read| schedules::last_reached(days, at, read.local))
        else {
            return caller.refuse(
                id,
                ErrorCode::Unavailable,
                "the clock of this computer shows no time that a schedule could go by; \
                 nothing was set",
            );
        };
        // How each folder is written, before the lock: that is asked of
        // the system.
        let places = self.places_in_the_record(&what);
        let outcome = {
            let mut kept = self.kept();
            self.set_a_schedule(&mut kept, (days, at), what, served_up_to, &places, who)
                .map(|number| {
                    (
                        number,
                        kept.schedules.get().schedules().to_vec(),
                        kept.served_now(),
                        self.schedule_notes(&kept, who),
                    )
                })
        };
        match outcome {
            Ok((number, set, served, mut notes)) => {
                // A schedule goes by the clock of this computer, and
                // whoever sets one is told when that clock's local time
                // is not what the schedules go by.
                if let Some(why) = not_local {
                    let said = scheduled::not_local_in_words(why);
                    (self.log)(&format!("schedules: {said}"));
                    notes.push(format!("{}{}", said[..1].to_uppercase(), &said[1..]));
                }
                let answer =
                    self.schedules_answer(id, &set, &served, Some(number), None, notes, who);
                caller.say(&answer)
            }
            Err(NotScheduled::NotSet(why)) => {
                caller.refuse(id, ErrorCode::BadRequest, &why.to_string())
            }
            Err(NotScheduled::NotChanged(error, more)) => {
                self.schedules_not_changed(caller, id, &error, more)
            }
        }
    }

    /// The part of setting a schedule that is done while the lock on
    /// the state is held: the two files are written, the notes first,
    /// and the record of changes has what was done. Returns the number
    /// that the schedule got.
    fn set_a_schedule(
        &self,
        kept: &mut Kept,
        (days, at): (Days, TimeOfDay),
        what: schedules::What,
        served_up_to: Moment,
        places: &[String],
        who: &Identity,
    ) -> Result<u64, NotScheduled> {
        // Looked at again now that nobody else can change them: whether
        // there is room. That the schedules can be written at all was
        // looked at before anything was opened, and schedules that can
        // be changed do not become ones that cannot while the service
        // runs: so nothing is written about a schedule here that could
        // not be written itself for how its file stands.
        let (after, number) = kept
            .schedules
            .get()
            .with(days, at, what, &now(), &who.user)
            .map_err(NotScheduled::NotSet)?;
        // What is remembered about the number, first and anew: see
        // `Served::anew`. A scan on a schedule starts only once its
        // start is written to these notes, so a schedule is not set
        // where they cannot be written.
        let remembered = kept
            .served
            .get()
            .agreeing_with(kept.schedules.get())
            .0
            .anew(number, served_up_to, SERVICE_VERSION);
        let noted = kept.served.set(remembered).map_err(|error| {
            NotScheduled::NotChanged(
                error,
                ". A scan on a schedule starts only once its start is written there, so no \
                 schedule was set",
            )
        })?;
        // What became of files of the notes by this is written down
        // now, whatever becomes of the schedule.
        self.before_the_change(kept, &noted, who, &SERVED, Value::Null);
        self.after_the_change(kept, &noted, who, &SERVED);
        let done = match kept.schedules.set(after) {
            Ok(done) => done,
            Err(error) => {
                // What was written about the number is about no
                // schedule now.
                self.drop_what_no_schedule_has(kept);
                return Err(NotScheduled::NotChanged(error, ""));
            }
        };
        let count = kept.schedules.get().schedules().len();
        self.before_the_change(kept, &done, who, &SCHEDULES, json!(count));
        if let Some(set) = kept.schedules.get().get(number).cloned() {
            self.record_a_schedule(kept, &set, places, who, true);
        }
        self.after_the_change(kept, &done, who, &SCHEDULES);
        Ok(number)
    }

    /// Takes a schedule back, for a caller that may.
    fn unschedule<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        number: u64,
        who: &Identity,
    ) -> Result<(), Gone> {
        if !self.may_change(who) {
            return caller.refuse(
                id,
                ErrorCode::NeedsAdministrator,
                "taking back a scan that is set for a time of day takes an administrator's \
                 rights, and this caller has none; nothing was changed",
            );
        }
        // Schedules that could not be read are not said to lack a
        // number: what is said is why nothing can be changed.
        let standing = self.kept().schedules.can_be_set();
        if let Err(error) = standing {
            return self.schedules_not_changed(caller, id, &error, "");
        }
        let outcome = loop {
            // The schedule that has the number now, and the lock let
            // go: how its places are written is asked of the system,
            // which is not done while everybody else waits for the
            // state.
            let looked_up = self.kept().schedules.get().get(number).cloned();
            let Some(looked_up) = looked_up else {
                break Err(None);
            };
            let places = self.places_in_the_record(&looked_up.what);
            let mut kept = self.kept();
            break match kept.schedules.get().without(number) {
                None => Err(None),
                // As for a folder of the list: a number is given out
                // once, so nothing brings this about as the service is
                // written, and no test comes here.
                Some((_, schedule)) if schedule != looked_up => continue,
                Some((after, schedule)) => match kept.schedules.set(after) {
                    Ok(done) => {
                        let count = kept.schedules.get().schedules().len();
                        self.before_the_change(&mut kept, &done, who, &SCHEDULES, json!(count));
                        self.record_a_schedule(&mut kept, &schedule, &places, who, false);
                        self.after_the_change(&mut kept, &done, who, &SCHEDULES);
                        // What the service remembered about it goes
                        // with it: now if the notes can be written, and
                        // when they next are otherwise.
                        self.write_the_notes_anew(&mut kept, who);
                        Ok((
                            schedule,
                            kept.schedules.get().schedules().to_vec(),
                            kept.served_now(),
                            self.schedule_notes(&kept, who),
                        ))
                    }
                    Err(error) => Err(Some(error)),
                },
            };
        };
        match outcome {
            Ok((schedule, set, served, mut notes)) => {
                // A scan of it that runs is not stopped by this: it
                // runs on to its end, which is in the history, and
                // whoever took the schedule back is told so.
                if self.running_schedule.load(Ordering::SeqCst) == schedule.id
                    && let Some(scan) = self.jobs.scheduled()
                {
                    (self.log)(&format!(
                        "schedules: number {} was taken back while its scan runs, as scan \
                         {scan}; that scan runs on to its end",
                        schedule.id
                    ));
                    notes.push(format!(
                        "A scan of this schedule runs at this moment, as scan {scan}. Taking \
                         the schedule back does not stop it: it runs on to its end, which the \
                         history has. A caller with administrator rights stops it by its \
                         number"
                    ));
                }
                let answer =
                    self.schedules_answer(id, &set, &served, None, Some(&schedule), notes, who);
                caller.say(&answer)
            }
            Err(None) => caller.refuse(
                id,
                ErrorCode::NotFound,
                &format!("no schedule has the number {number}; nothing was changed"),
            ),
            Err(Some(error)) => self.schedules_not_changed(caller, id, &error, ""),
        }
    }

    /// The list as it is now, and how its folders stand at this
    /// moment: what a scan that starts now leaves out.
    fn left_out_now(&self) -> (Vec<exclusions::Folder>, exclusions::Held) {
        // The lock is let go before the folders are looked at, which
        // opens each of them.
        let folders = self.kept().exclusions.get().folders().to_vec();
        let held = exclusions::held(&*self.system, &folders);
        (folders, held)
    }

    /// Takes out of the list the entries that a look found to be over:
    /// the folder that was named was gone from a volume that is there,
    /// or something else was at its place. `looked_at` is the list as
    /// that look had it, and `when` says when it was, as the words
    /// after "when". Returns how many entries were taken out.
    ///
    /// An entry is for one folder. Once that folder is seen to be gone
    /// or replaced, the entry never counts again, whatever is put at
    /// its place later and whatever that is made to look like: so it
    /// does not stay in the list to be found there. This is the one
    /// change of the list that no administrator makes. It is made for
    /// whatever scan happens to see it, a user's too, it only ever
    /// leads to more being scanned, and the record of changes has it as
    /// the service's own, with what an administrator needs to name the
    /// folder again.
    ///
    /// If the shorter list cannot be written, the entries stay and
    /// rest, the log says so, and the next look tries again.
    fn take_out(
        &self,
        looked_at: &[exclusions::Folder],
        over: &[(u64, String)],
        when: &str,
    ) -> u64 {
        if over.is_empty() {
            return 0;
        }
        // How each place is written is asked of the system before the
        // lock is taken, as for a folder that somebody takes back.
        let written: Vec<(u64, String)> = looked_at
            .iter()
            .filter(|folder| over.iter().any(|(id, _)| *id == folder.id))
            .map(|folder| {
                (
                    folder.id,
                    exclusions::in_the_record(&self.system.written(&folder.place())),
                )
            })
            .collect();
        let mut kept = self.kept();
        // A list that could not be used has no folders, and is not the
        // service's to write anew by itself.
        if !matches!(kept.exclusions.standing(), Standing::Sound) {
            return 0;
        }
        let (after, ended) = kept.exclusions.get().without_the_ended(looked_at, over);
        if ended.is_empty() {
            return 0;
        }
        let numbers: Vec<u64> = ended.iter().map(|(folder, _)| folder.id).collect();
        let done = match kept.exclusions.set_by_the_service(after) {
            Ok(done) => done,
            Err(error) => {
                (self.log)(&printable(
                    &format!(
                        "exclusions: {} of the list {} over when {when}, and could not be taken \
                         out of it: {error}. Nothing is left out for {}, and it is tried again \
                         at the next look",
                        exclusions::numbered(&numbers),
                        if numbers.len() == 1 { "was" } else { "were" },
                        if numbers.len() == 1 { "it" } else { "them" }
                    ),
                    SAID_CHARS,
                ));
                return 0;
            }
        };
        if let Some(why) = &done.not_through {
            (self.log)(&printable(
                &format!(
                    "the exclusions were changed, and the folder could not be written through \
                     to the disk ({why}): the change holds, and may not outlast the power \
                     going at this moment"
                ),
                SAID_CHARS,
            ));
        }
        for (folder, why) in &ended {
            let place = written
                .iter()
                .find(|(id, _)| *id == folder.id)
                .map(|(_, place)| place.clone())
                .unwrap_or_default();
            (self.log)(&printable(
                &format!(
                    "exclusions: number {} taken out of the list by the service: {place}: when \
                     {when}, {why}",
                    folder.id
                ),
                SAID_CHARS,
            ));
            // What an administrator needs to name the folder again: as
            // what it was named, by whom and when. The reason begins
            // with what was seen, which is what is left of it if the
            // line is long.
            let line = Change {
                at: now(),
                by: By::Service,
                who: String::new(),
                what: "exclusions.ended".to_owned(),
                from: json!({
                    "id": folder.id,
                    "as": exclusions::in_the_record(&folder.written),
                    "place": place,
                    "named_by": printable(&folder.by, 100),
                    "named_at": printable(&folder.at, 64),
                }),
                to: Value::Null,
                reason: Some(format!(
                    "when {when}, {why}. An entry is for the folder that was named and for no \
                     other, so the service took it out of the list; nobody asked for that. \
                     What is at that place is scanned. To leave a folder there out, name it"
                )),
            };
            kept.write(&line, &self.log);
        }
        ended.len() as u64
    }

    /// Looks at the folders of the list once more when the scan with
    /// the number `number` has ended: `list` and `held` are what the
    /// scan left out, as it was settled when the scan started. What is
    /// over by now leaves the list at once, and not only when the next
    /// scan starts; `taken_out` counts those. Returns the entries, by
    /// their numbers, that were left out and are no longer the folder
    /// that was named, at the place where it was: what stood at such a
    /// place while the scan ran was left out with it.
    fn look_at_the_list_after(
        &self,
        number: u64,
        list: &[exclusions::Folder],
        held: &exclusions::Held,
        taken_out: &mut u64,
    ) -> Vec<u64> {
        let at_the_end = self.list_at_the_end(list, held);
        self.settle_the_list_after(number, list, held, at_the_end, taken_out)
    }

    /// The first half of
    /// [`look_at_the_list_after`](Self::look_at_the_list_after): what
    /// the system says of the folders of the list when a scan has
    /// ended, if the scan left any out. Nothing is changed by this. It
    /// asks the system about folders, as a scan does, so it can wait
    /// as long as a scan can.
    fn list_at_the_end(
        &self,
        list: &[exclusions::Folder],
        held: &exclusions::Held,
    ) -> Option<exclusions::Held> {
        (!held.folders.is_empty()).then(|| exclusions::held(&*self.system, list))
    }

    /// The second half: what is over leaves the list, and what moved
    /// is returned.
    fn settle_the_list_after(
        &self,
        number: u64,
        list: &[exclusions::Folder],
        held: &exclusions::Held,
        at_the_end: Option<exclusions::Held>,
        taken_out: &mut u64,
    ) -> Vec<u64> {
        let Some(at_the_end) = at_the_end else {
            return Vec::new();
        };
        *taken_out += self.take_out(list, &at_the_end.over, &format!("scan {number} ended"));
        held.not_as_in(&at_the_end)
    }

    /// Says in the log which entries of the list
    /// [`look_at_the_list_after`](Self::look_at_the_list_after) found
    /// moved: whoever set the list finds out here.
    fn say_what_moved(&self, number: u64, moved: &[u64]) {
        if moved.is_empty() {
            return;
        }
        (self.log)(&format!(
            "scan {number}: {} of the list {} left out when the scan started, and when it \
             ended {} no longer the folder that was named, at the place where it was: what \
             stood at that place in between was not scanned",
            exclusions::numbered(moved),
            if moved.len() == 1 { "was" } else { "were" },
            if moved.len() == 1 {
                "it was"
            } else {
                "they were"
            }
        ));
    }

    /// Says in the log, once for a scan and however many files it was,
    /// that the system did not say where files are: folders that were
    /// to be left out were scanned then, and whoever set them finds out
    /// here.
    fn say_what_was_not_told(&self, number: u64, report: &ScanReport) {
        if report.stats.places_not_told == 0 {
            return;
        }
        (self.log)(&printable(
            &format!(
                "scan {number}: the system did not say where {} {}, and nothing of that was \
                 left out; the first time: {}",
                report.stats.places_not_told,
                if report.stats.places_not_told == 1 {
                    "file or folder is"
                } else {
                    "files or folders are"
                },
                report
                    .place_not_told_because
                    .as_deref()
                    .unwrap_or("no reason was given")
            ),
            SAID_CHARS,
        ));
    }

    /// Runs one scan for a caller: the request is checked, the scan gets
    /// its number, runs, and its report goes back in parts.
    fn scan<S: Read + Write + Send + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        roots: &[String],
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        // Before anything is done with what the caller named: without
        // the rights to scan with, not even the question whether a path
        // is there is asked. Whose scan it is, is said by how the
        // service reads for this caller, and by nothing else.
        let whose = match reading.whose() {
            Ok(whose) => whose,
            Err((code, why)) => return caller.refuse(id, code, why),
        };
        let asked = roots;
        let roots = match request::roots(roots) {
            Ok(roots) => roots,
            Err(why) => return caller.refuse(id, ErrorCode::BadRequest, &why),
        };
        let job = match self.jobs.start(who) {
            Ok(job) => job,
            Err(Refusal::Busy { limit }) => {
                let why = format!(
                    "the service runs {limit} {} already, which is as many as it runs at a time",
                    if limit == 1 { "scan" } else { "scans" }
                );
                return caller.refuse(id, ErrorCode::Busy, &why);
            }
            Err(Refusal::Share { limit }) => {
                let why = format!(
                    "the service runs {limit} {} of this user already, which is as many as one user may have at a time",
                    if limit == 1 { "scan" } else { "scans" }
                );
                return caller.refuse(id, ErrorCode::Busy, &why);
            }
            Err(Refusal::Closing) => {
                return caller.refuse(id, ErrorCode::Busy, "the service is stopping");
            }
        };
        let number = job.number();
        // The settings as they are now, for the whole of this scan: one
        // that is changed while it runs is for the next.
        let settings = self.settings();
        // Which of the service's ways to ask about a signature this
        // scan goes, if the service has two.
        let ours = self.scanner_under(settings);
        let own = (!settings.archives && ours.options().archives.enabled).then(|| {
            let mut options = ours.options().clone();
            options.archives.enabled = false;
            ours.with_options(options)
        });
        let scanner = own.as_ref().unwrap_or(ours);
        // And the folders that scans leave out, as they are now: each
        // is looked at once, and only one that is there and is the
        // folder that was named counts. One that is named or taken back
        // while this scan runs is for the next.
        let (list, held) = self.left_out_now();
        let leave_out = held.places();
        let resting = held.resting as u64;
        // An entry whose folder is gone, or is not the folder that was
        // named, is over: it leaves the list here, where it was seen.
        let mut taken_out = self.take_out(&list, &held.over, &format!("scan {number} started"));
        // The line about its start is in the history, and on the disk,
        // before the scan begins: one that the end of the service cuts
        // off is then there as one that did not finish. If the line
        // cannot be written, the scan runs all the same.
        let asked_for = ScanStart {
            asked: Asked::User,
            read_as: if whose.rights().is_some() {
                ReadAs::Caller
            } else {
                ReadAs::Service
            },
            archives: scanner.options().archives.unpacks(),
            roots: asked.to_vec(),
            roots_more: 0,
            schedule: None,
        };
        match self.history.started(number, &now(), who, &asked_for) {
            Ok(None) => {}
            Ok(Some(why)) => (self.log)(&printable(
                &format!(
                    "scan {number}: its start is in the history, and could not be written \
                     through to the disk: {why}"
                ),
                SAID_CHARS,
            )),
            Err(why) => (self.log)(&printable(
                &format!("scan {number}: its start could not be written to the history: {why}"),
                SAID_CHARS,
            )),
        }
        // From here on the scan is in the history as one that runs, and
        // whatever way it leaves this function, its end is written.
        let mut in_history = InHistory {
            server: self,
            number,
            who,
            ended: false,
        };
        if let Err(gone) = caller.say(&ServerMessage::Accepted { id, job: number }) {
            in_history.end(
                How::Stopped,
                &nothing_ran("its caller was gone before it began"),
            );
            (self.log)(&format!("scan {number}: not begun, its caller was gone"));
            return Err(gone);
        }
        (self.log)(&format!(
            "scan {number}: started, {} {}{}{}{}{}",
            roots.len(),
            if roots.len() == 1 { "path" } else { "paths" },
            if whose.rights().is_some() {
                ", with the caller's rights"
            } else {
                ""
            },
            if scanner.options().archives.unpacks() {
                ""
            } else {
                ", archives not unpacked"
            },
            // Into how many of them somebody other than an
            // administrator can write is said with it: a folder that is
            // not scanned and that others can write into is a place to
            // hide.
            match (leave_out.len(), held.open) {
                (0, _) => String::new(),
                (1, 0) => ", leaving out 1 folder".to_owned(),
                (1, _) => ", leaving out 1 folder, into which others can write".to_owned(),
                (more, 0) => format!(", leaving out {more} folders"),
                (more, open) =>
                    format!(", leaving out {more} folders, into {open} of which others can write"),
            },
            resting_in_words(resting)
        ));

        let (events, queue) = mpsc::sync_channel::<(ServerMessage, usize)>(EVENT_QUEUE);
        let queued = AtomicUsize::new(0);
        let cancel = job.cancel_token().clone();
        let (outcome, caller_is_there, moved) = thread::scope(|scope| {
            // Writes what the scan says while it runs.
            let writer = scope.spawn(|| {
                for (message, size) in queue {
                    let sent = caller.say(&message);
                    queued.fetch_sub(size, Ordering::SeqCst);
                    if sent.is_err() {
                        // Nobody is left to scan for.
                        cancel.cancel();
                        return false;
                    }
                }
                true
            });
            let mut forward = Forward {
                id,
                events: &events,
                queued: &queued,
            };
            let outcome = scan_on_what_is_open(
                &*self.system,
                scanner,
                &roots,
                &mut forward,
                job.cancel_token(),
                whose,
                &leave_out,
            );
            // What the scan left out was settled when it started. The
            // folders are looked at once more now that it has ended,
            // before the line about its end is written: that line says
            // how many entries the service took out of the list for
            // this scan.
            let moved = match &outcome {
                Ok(_) => self.look_at_the_list_after(number, &list, &held, &mut taken_out),
                Err(_) => Vec::new(),
            };
            // The line about its end, while the scan still has its
            // place. A scan that the status counts as ended is then in
            // the history as ended, a caller that has its report and
            // asks for the history at once finds it so, and a service
            // that is told to stop, and waits for its scans, has
            // written how each one ended before it goes.
            let (how, ended) = match &outcome {
                Ok(report) => (
                    if report.cancelled {
                        How::Stopped
                    } else {
                        How::Finished
                    },
                    as_an_end(report, resting),
                ),
                Err(error) => (How::Failed, nothing_ran(&chain(error))),
            };
            in_history.end(
                how,
                &ScanEnd {
                    list_taken_out: taken_out,
                    ..ended
                },
            );
            // The scan has ended, whatever becomes of its report: its
            // place is free for the next one.
            drop(job);
            // No more events: the writer sends what is queued and ends.
            drop(events);
            // A writer that panicked has not delivered.
            let caller_is_there = writer.join().unwrap_or(false);
            (outcome, caller_is_there, moved)
        });

        match outcome {
            Ok(report) => {
                (self.log)(&format!(
                    "scan {number}: {}, {} files, {} detected, {:.2} s{}{}{}",
                    if report.cancelled {
                        "stopped"
                    } else {
                        "finished"
                    },
                    report.stats.files_scanned,
                    report.stats.detections,
                    report.duration.as_secs_f64(),
                    left_out_in_words(&report),
                    resting_in_words(resting),
                    if caller_is_there {
                        ""
                    } else {
                        ", and its caller is gone"
                    }
                ));
                self.say_what_moved(number, &moved);
                self.say_what_was_not_told(number, &report);
                if !caller_is_there {
                    return Err(Gone);
                }
                caller.send_report(id, report, resting, taken_out)
            }
            Err(error) => {
                let why = chain(&error);
                (self.log)(&format!(
                    "scan {number}: not run: {}",
                    printable(&why, LOGGED_CHARS)
                ));
                if !caller_is_there {
                    return Err(Gone);
                }
                caller.refuse(id, code_of(&error), &why)
            }
        }
    }
}

/// A place among the callers that are being answered out of the
/// history. Dropping it gives the place back.
struct Asking<'a> {
    readers: &'a Mutex<Vec<Option<String>>>,
    /// The user whose place it is. None for a caller with an
    /// administrator's rights, who is in no user's share.
    user: Option<String>,
}

impl<'a> Asking<'a> {
    /// Takes a place for `who`, or says why there is none.
    fn begin(
        readers: &'a Mutex<Vec<Option<String>>>,
        who: &Identity,
    ) -> Result<Self, &'static str> {
        let user = (!who.administrator).then(|| who.user.clone());
        // The look and the taking are one step, so two callers cannot
        // both be the last one in.
        let mut reading = readers.lock().unwrap_or_else(PoisonError::into_inner);
        if reading.len() >= HISTORY_READERS {
            return Err(
                "the service is answering as many questions about its history as it answers at \
                 a time; asking again in a moment can work",
            );
        }
        if user.is_some()
            && reading.iter().filter(|reader| **reader == user).count()
                >= HISTORY_READERS_OF_ONE_USER
        {
            return Err(
                "the service is answering as many questions about its history for this user as \
                 it answers for one user at a time; asking again in a moment can work",
            );
        }
        reading.push(user.clone());
        Ok(Self { readers, user })
    }
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        let mut reading = self.readers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(place) = reading.iter().position(|reader| *reader == self.user) {
            reading.swap_remove(place);
        }
    }
}

/// What a line of the log says about what a scan left out: nothing, if
/// it left nothing out. A folder that was passed over is never given a
/// number of files: nobody counted what is in it.
fn left_out_in_words(report: &ScanReport) -> String {
    let (folders, files) = (report.stats.folders_left_out, report.stats.files_left_out);
    if folders + files == 0 {
        return String::new();
    }
    let counted = |count: u64, one: &str, more: &str| {
        format!("{count} {}", if count == 1 { one } else { more })
    };
    let what = match (folders, files) {
        (folders, 0) => counted(folders, "folder", "folders"),
        (0, files) => counted(files, "file", "files"),
        (folders, files) => format!(
            "{} and {}",
            counted(folders, "folder", "folders"),
            counted(files, "file", "files")
        ),
    };
    format!(
        ", left out: {what}{}",
        if report.nothing_was_scanned() {
            ", so nothing was scanned"
        } else {
            ""
        }
    )
}

/// A scan of `roots`, as every scan through the service is made: it
/// walks on what is open. Each path that the caller named is opened
/// once, with the rights of the scan on, and from there on the scan
/// lists through what is open and opens every folder and every file by
/// its one name. So it does not wait where a program holds a folder or
/// a file, which a scan by paths does, and it reads what it listed.
///
/// A path that cannot be opened is an error of the request, before
/// anything is read: it is the path that the caller named, and a scan
/// that left it out would be another scan than the one asked for.
///
/// `whose` says with whose rights the scan reads, and with that
/// whether anything in it may go by a name: see [`Whose`]. Every scan
/// that a caller asks for reads with the rights of that caller.
pub(crate) fn scan_on_what_is_open(
    system: &dyn System,
    scanner: &Scanner,
    roots: &[PathBuf],
    observer: &mut dyn ScanObserver,
    cancel: &CancelToken,
    whose: Whose<'_>,
    leave_out: &[Place],
) -> Result<ScanReport, ScanError> {
    let rights = whose.rights();
    let mut starts = Vec::with_capacity(roots.len());
    for root in roots {
        // An opening can take long where another computer decides how
        // long, and a request can name many paths. A scan that was
        // told to stop opens no further start: it ends with what it
        // has, as a scan that was cut short, and reads nothing. The
        // first start is always opened, so that there is a scan to
        // cut short.
        if !starts.is_empty() && cancel.is_cancelled() {
            break;
        }
        let named = |source| ScanError::Root {
            path: root.clone(),
            source,
        };
        let exact = warden_path::exact(root).map_err(named)?;
        // With the rights of the scan: opened with the service's own,
        // the answer would tell a caller about places that are closed
        // to it, and the scan would start where its caller may not go.
        let started = warden_engine::rights::with(rights, || system.start(&exact))
            .map_err(ScanError::Rights)?
            .map_err(|why| named(why.into_error()))?;
        starts.push(match started {
            Started::Folder(open) => Start::Folder {
                open,
                shown: root.clone(),
            },
            Started::File(open) => Start::File {
                open,
                shown: root.clone(),
            },
        });
    }
    let opened = starts.len();
    let tree: &dyn Tree = system;
    let places: &dyn Places = system;
    let mut report = scanner.scan_open_folders_as(
        starts,
        tree,
        observer,
        cancel,
        whose,
        (!leave_out.is_empty()).then_some(LeaveOut {
            folders: leave_out,
            places,
        }),
        DEEPEST,
    )?;
    if opened < roots.len() {
        // Told to stop while its starts were being opened. The report
        // names every path that the scan was asked for, as the report
        // of a scan by paths that is cut short does, and not only the
        // ones that it came to open: the engine knows of those alone.
        report.roots = roots
            .iter()
            .map(|root| {
                warden_path::exact(root).map_or_else(|_| root.clone(), warden_path::into_shown)
            })
            .collect();
    }
    Ok(report)
}

/// What a line of the log says about the folders of the list that a
/// scan did not leave out: nothing, if it left all of them out.
fn resting_in_words(resting: u64) -> String {
    match resting {
        0 => String::new(),
        1 => ", 1 folder of the list not: it is not there, or is not the folder that was named"
            .to_owned(),
        more => format!(
            ", {more} folders of the list not: they are not there, or are not the folders \
             that were named"
        ),
    }
}

/// What the history has about the end of a scan that came to a report:
/// its counts, a few of the files that it reported, and how many
/// folders of the list it did not leave out.
fn as_an_end(report: &ScanReport, list_resting: u64) -> ScanEnd {
    let (found, found_more) = named_in_the_history(&report.detections);
    ScanEnd {
        files: report.stats.files_scanned,
        detected: report.stats.detections,
        milliseconds: u64::try_from(report.duration.as_millis()).unwrap_or(u64::MAX),
        found,
        found_more,
        folders_left_out: report.stats.folders_left_out,
        files_left_out: report.stats.files_left_out,
        list_resting,
        why: None,
        places_not_scanned: 0,
        not_scanned: Vec::new(),
        passed_over: Vec::new(),
        list_taken_out: 0,
    }
}

/// The files of a report that the history names, and how many it does
/// not name: the worst first, and among files of one verdict in the
/// order of the report, which is by their paths. A report has them by
/// path alone, and the one file that is malicious, after eight that
/// are only suspicious, is the file that somebody opens the history
/// for.
fn named_in_the_history(detections: &[Detection]) -> (Vec<Found>, u64) {
    let mut worst_first: Vec<&Detection> = detections.iter().collect();
    worst_first.sort_by_key(|detection| std::cmp::Reverse(detection.verdict));
    let found = worst_first
        .iter()
        .take(history::NAMED)
        .map(|detection| Found {
            path: detection.path.to_string_lossy().into_owned(),
            verdict: serde_json::to_value(detection.verdict)
                .ok()
                .and_then(|word| word.as_str().map(str::to_owned))
                .unwrap_or_default(),
            name: detection
                .findings
                .first()
                .map(|finding| finding.name.clone())
                .unwrap_or_default(),
        })
        .collect();
    (
        found,
        detections.len().saturating_sub(history::NAMED) as u64,
    )
}

/// What the history has about the end of a scan of which nothing ran.
fn nothing_ran(why: &str) -> ScanEnd {
    ScanEnd {
        files: 0,
        detected: 0,
        milliseconds: 0,
        found: Vec::new(),
        found_more: 0,
        folders_left_out: 0,
        files_left_out: 0,
        list_resting: 0,
        why: Some(why.to_owned()),
        places_not_scanned: 0,
        not_scanned: Vec::new(),
        passed_over: Vec::new(),
        list_taken_out: 0,
    }
}

/// A scan whose start is in the history. An end that nobody wrote would
/// leave the scan there as one that runs, for as long as the service
/// does: if this is dropped without one, as it is when the scan's
/// thread is taken down by a fault, it writes one itself.
struct InHistory<'a> {
    server: &'a Server,
    number: u64,
    who: &'a Identity,
    ended: bool,
}

impl InHistory<'_> {
    /// Writes down that the scan ended, and how. If the line cannot be
    /// written, the service's log says so.
    fn end(&mut self, how: How, end: &ScanEnd) {
        self.ended = true;
        let said = match self
            .server
            .history
            .ended(self.number, &now(), self.who, how, end)
        {
            Ok(None) => return,
            Ok(Some(why)) => format!(
                "scan {}: its end is in the history, and could not be written through to the \
                 disk: {why}",
                self.number
            ),
            Err(why) => format!(
                "scan {}: its end could not be written to the history: {why}",
                self.number
            ),
        };
        (self.server.log)(&printable(&said, SAID_CHARS));
    }
}

impl Drop for InHistory<'_> {
    fn drop(&mut self) {
        if !self.ended {
            self.end(
                How::Failed,
                &nothing_ran("the scan was cut off by a fault in the service"),
            );
        }
    }
}

/// A place that a caller has, by who the caller is. Dropping it gives
/// the place back.
struct Seat<'a> {
    server: &'a Server,
    /// The user in whose share it counts. None for a caller with an
    /// administrator's rights, which is in no share.
    counted: Option<String>,
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        let Some(user) = &self.counted else {
            return;
        };
        let mut seats = self.server.seats();
        seats.common = seats.common.saturating_sub(1);
        if let Some(has) = seats.of.get_mut(user) {
            *has = has.saturating_sub(1);
            if *has == 0 {
                seats.of.remove(user);
            }
        }
    }
}

/// A caller that was counted in. Dropping it counts the caller out.
pub(crate) struct Admitted(Arc<Server>);

impl Admitted {
    /// The service that the caller was counted in at.
    pub(crate) fn server(&self) -> &Server {
        &self.0
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Hands what a scan says on to the queue for its caller. Never waits: if
/// the queue is full or its reader is gone, the message is dropped.
struct Forward<'a> {
    id: u64,
    events: &'a SyncSender<(ServerMessage, usize)>,
    /// Bytes in the queue, about.
    queued: &'a AtomicUsize,
}

impl Forward<'_> {
    fn hand_on(&mut self, message: ServerMessage, size: usize) {
        if self.queued.load(Ordering::SeqCst) + size > EVENT_QUEUE_BYTES {
            return;
        }
        // Counted before it is queued: the writer counts it out again the
        // moment it has it, and must not get there first.
        self.queued.fetch_add(size, Ordering::SeqCst);
        if self.events.try_send((message, size)).is_err() {
            self.queued.fetch_sub(size, Ordering::SeqCst);
        }
    }
}

impl ScanObserver for Forward<'_> {
    fn on_detection(&mut self, detection: &Detection) {
        if let Some((detection, size)) = fit(detection) {
            let id = self.id;
            self.hand_on(ServerMessage::Detection { id, detection }, size);
        }
    }

    fn on_progress(&mut self, progress: &Progress) {
        let message = ServerMessage::Progress {
            id: self.id,
            progress: warden_ipc::Progress {
                files_scanned: progress.files_scanned,
                bytes_scanned: progress.bytes_scanned,
                files_skipped: progress.files_skipped,
                detections: progress.detections,
                elapsed_ms: millis(progress.elapsed),
            },
        };
        self.hand_on(message, PROGRESS_BYTES);
    }
}

/// A duration in thousandths of a second, as far as 64 bits go.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The connection to one caller, and how long the caller is given to take
/// a message.
struct Line<S> {
    connection: Connection<S>,
    answer: Duration,
}

impl<S: Read + Write + Timeouts> Line<S> {
    fn new(stream: S, answer: Duration) -> Self {
        Self {
            connection: Connection::new(stream),
            answer,
        }
    }

    /// Waits for the caller's next message: `wait` for it to begin, and
    /// `whole` from there for all of it.
    fn hear(&mut self, wait: Duration, whole: Duration) -> Result<ClientMessage, Error> {
        self.connection.receive_within(wait, whole)
    }

    /// Sends one message. A caller that does not take it in its time
    /// counts as gone.
    fn say(&mut self, message: &ServerMessage) -> Result<(), Gone> {
        self.connection.send_within(message, self.answer)?;
        Ok(())
    }

    /// Answers a request with an error. The conversation goes on.
    fn refuse(&mut self, id: u64, code: ErrorCode, message: &str) -> Result<(), Gone> {
        self.say(&ServerMessage::Error {
            id,
            code,
            message: message.to_owned(),
        })
    }

    /// Before a connection is given up for what arrived on it, the caller
    /// is told why, if there still is a caller.
    fn say_why_it_ends(&mut self, error: &Error) {
        if error.is_closed() {
            return;
        }
        // The texts of these errors are the service's own, with numbers
        // in them and nothing of what the caller sent.
        let _ = self.refuse(0, ErrorCode::Protocol, &error.to_string());
    }
}

/// An error and what caused it, in one line.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        text.push_str(": ");
        text.push_str(&inner.to_string());
        cause = inner.source();
    }
    text
}

/// What kind of failure a scan that could not start is, for the caller.
pub(crate) fn code_of(error: &ScanError) -> ErrorCode {
    match error {
        ScanError::NoRoots => ErrorCode::BadRequest,
        ScanError::Root { source, .. } => match source.kind() {
            // The path is written in a way that no scan starts at,
            // whatever is on the disk: the service refused it itself,
            // without asking the system, or the system says that a
            // name is no name.
            io::ErrorKind::InvalidInput if source.raw_os_error().is_none() => ErrorCode::BadRequest,
            io::ErrorKind::InvalidFilename => ErrorCode::BadRequest,
            // What it names cannot be scanned: nothing is there, it is
            // closed to the caller, another program holds it, or it is
            // neither a folder nor a file. Also where the system calls
            // a question wrong that was asked of what is there: that
            // is not about how the path is written.
            _ => ErrorCode::NotFound,
        },
        _ => ErrorCode::Internal,
    }
}

/// An entry of one of a report's lists.
trait Entry: Serialize + Clone {
    /// Makes the entry smaller, if there is anything about it that can
    /// go. Returns whether there was.
    fn shrink(&mut self) -> bool;
}

impl Entry for Detection {
    fn shrink(&mut self) -> bool {
        halve(&mut self.findings, &mut self.findings_omitted)
    }
}

impl Entry for Recorded {
    fn shrink(&mut self) -> bool {
        halve(&mut self.findings, &mut self.findings_omitted)
    }
}

impl Entry for Skipped {
    fn shrink(&mut self) -> bool {
        false
    }
}

impl Entry for PartialScan {
    fn shrink(&mut self) -> bool {
        false
    }
}

impl Entry for LeftOut {
    fn shrink(&mut self) -> bool {
        false
    }
}

/// Drops the weaker half of a file's findings and counts them as left
/// out, the way the engine counts the ones it does not list. The verdict
/// rests on the strongest, so those stay.
fn halve(findings: &mut Vec<Finding>, omitted: &mut u64) -> bool {
    if findings.is_empty() {
        return false;
    }
    // Stable: among findings of the same strength the earlier ones stay.
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.confidence));
    let keep = findings.len() / 2;
    let dropped = findings.len() - keep;
    findings.truncate(keep);
    *omitted = omitted.saturating_add(dropped as u64);
    true
}

/// Counts the bytes that are written to it.
struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0 += buffer.len();
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// How many bytes a value takes as JSON.
fn encoded_len(value: &Value) -> Option<usize> {
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).ok()?;
    Some(counter.0)
}

/// An entry as JSON that fits a message, and its size. An entry that is
/// too large is cut down first. `None` if nothing makes it fit.
fn fit<T: Entry>(entry: &T) -> Option<(Value, usize)> {
    let value = serde_json::to_value(entry).ok()?;
    let size = encoded_len(&value)?;
    if size <= MAX_ENTRY {
        return Some((value, size));
    }
    let mut smaller = entry.clone();
    while smaller.shrink() {
        let value = serde_json::to_value(&smaller).ok()?;
        let size = encoded_len(&value)?;
        if size <= MAX_ENTRY {
            return Some((value, size));
        }
    }
    None
}

impl<S: Read + Write + Timeouts> Line<S> {
    /// Sends one list of a report, in as many parts as it takes. Returns
    /// how many entries could not be sent.
    fn send_list<T: Entry>(
        &mut self,
        id: u64,
        list: ReportList,
        entries: Vec<T>,
    ) -> Result<u64, Gone> {
        let mut omitted = 0;
        let mut items = Vec::new();
        let mut bytes = 0;
        for entry in entries {
            let Some((value, size)) = fit(&entry) else {
                omitted += 1;
                continue;
            };
            // Free the entry before the next is turned into JSON: a list
            // can be long.
            drop(entry);
            if !items.is_empty() && bytes + size > PART_BYTES {
                let part = std::mem::take(&mut items);
                self.say(&ServerMessage::ReportPart {
                    id,
                    list,
                    items: part,
                })?;
                bytes = 0;
            }
            // One more for the comma between two entries.
            bytes += size + 1;
            items.push(value);
        }
        if !items.is_empty() {
            self.say(&ServerMessage::ReportPart { id, list, items })?;
        }
        Ok(omitted)
    }

    /// Sends a report: its five lists in parts, then the rest.
    fn send_report(
        &mut self,
        id: u64,
        mut report: ScanReport,
        list_resting: u64,
        list_taken_out: u64,
    ) -> Result<(), Gone> {
        let detections = std::mem::take(&mut report.detections);
        let recorded = std::mem::take(&mut report.recorded);
        let skipped = std::mem::take(&mut report.skipped);
        let partially_scanned = std::mem::take(&mut report.partially_scanned);
        let left_out = std::mem::take(&mut report.left_out);

        let mut omitted = 0;
        omitted += self.send_list(id, ReportList::Detections, detections)?;
        omitted += self.send_list(id, ReportList::Recorded, recorded)?;
        omitted += self.send_list(id, ReportList::Skipped, skipped)?;
        omitted += self.send_list(id, ReportList::PartiallyScanned, partially_scanned)?;
        omitted += self.send_list(id, ReportList::LeftOut, left_out)?;

        match serde_json::to_value(&report) {
            Ok(report) => self.say(&ServerMessage::Finished {
                id,
                report,
                omitted,
                list_resting,
                list_taken_out,
            }),
            Err(_) => self.refuse(id, ErrorCode::Internal, "the report could not be written"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use warden_engine::{Confidence, SkipReason, ThreatCategory, Verdict};
    use warden_ipc::{Ending, memory};

    use super::*;

    /// A connection that answers the question for its caller's rights
    /// in one of the three ways that there are.
    enum Lends {
        Rights,
        NothingBecauseOfTheCaller,
        NothingBecauseOfTheSystem,
    }

    impl Known for Lends {
        fn who(&mut self) -> io::Result<Identity> {
            Ok(crate::who::this_process())
        }

        fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld> {
            match self {
                Self::Rights => Ok(Arc::new(crate::Own)),
                Self::NothingBecauseOfTheCaller => Err(Withheld::ByTheCaller),
                Self::NothingBecauseOfTheSystem => {
                    Err(Withheld::BySystem(io::Error::other("the stand-in refuses")))
                }
            }
        }
    }

    /// Whose scan a scan is, is said by how the service reads for its
    /// caller, and what it may do by a name follows from that. The
    /// service that is installed for a computer reads with its callers'
    /// rights or not at all. So it never says of a scan that it reads
    /// with the program's own rights and that those are the caller's:
    /// that word is for the service in a terminal, whose rights are its
    /// user's. And no caller's scan is one that goes by no name.
    #[test]
    fn only_a_service_with_its_callers_rights_says_that_its_own_are_theirs() {
        let whose = |config: Config, mut connection: Lends| {
            let server = Server::new(Scanner::builder().build(), config, Box::new(|_| {}));
            match server.reading(&mut connection).whose() {
                Ok(Whose::Theirs(_)) => "theirs",
                Ok(Whose::OwnAndTheirs) => "its own, which are theirs",
                Ok(Whose::Own) => "its own",
                Err(_) => "no scan",
            }
        };
        let each = |config: fn() -> Config| {
            [
                Lends::Rights,
                Lends::NothingBecauseOfTheCaller,
                Lends::NothingBecauseOfTheSystem,
            ]
            .map(|connection| whose(config(), connection))
        };

        assert_eq!(each(Config::installed), ["theirs", "no scan", "no scan"]);
        assert_eq!(each(Config::default), ["its own, which are theirs"; 3]);
    }

    #[test]
    fn a_reason_that_is_too_long_for_a_line_of_the_record_is_shortened_with_a_mark() {
        let change = |who: &str, reason: Option<String>| Change {
            at: "2026-12-22T16:00:00Z".to_owned(),
            by: By::Service,
            who: who.to_owned(),
            what: "record".to_owned(),
            from: Value::Null,
            to: Value::Null,
            reason,
        };
        let as_json = |change: &Change| serde_json::to_string(change).unwrap();

        // Characters of one, two, three and four bytes, and three that
        // JSON writes with more bytes than they have.
        for filler in ["x", "\u{e9}", "\u{62d2}", "\u{1f600}", "\"", "\\", "\u{1}"] {
            let in_json = as_json(&change("", Some(filler.to_owned()))).len()
                - as_json(&change("", Some(String::new()))).len();
            for characters in [0, 1, 100, 339, 340, 500, 1000, 1956, 1957, 2042, 2043, 5000] {
                let whole = change("", Some(filler.repeat(characters)));
                let line = as_a_record_line(&whole).unwrap();
                assert!(line.len() <= MAX_DATA_LINE, "{filler:?} {characters}");
                let back: Change = serde_json::from_str(&line).unwrap();
                let reason = back.reason.clone().unwrap();
                if as_json(&whole).len() <= MAX_DATA_LINE {
                    // As it is, if it fits.
                    assert_eq!(back, whole, "{filler:?} {characters}");
                    continue;
                }
                // Cut between two characters, marked, and nothing else
                // is changed.
                let kept = reason
                    .strip_suffix(CUT)
                    .unwrap_or_else(|| panic!("no mark: {filler:?} {characters}"));
                assert!(filler.repeat(characters).starts_with(kept));
                assert_eq!(kept.len() % filler.len(), 0);
                assert_eq!(
                    change("", None),
                    Change {
                        reason: None,
                        ..back
                    }
                );
                // And no shorter than it has to be: one character more
                // would not fit.
                assert!(
                    line.len() + in_json > MAX_DATA_LINE,
                    "{filler:?} {characters}: {} bytes",
                    line.len()
                );
            }
        }

        // A line that is too long for another reason is not the
        // reason's to make fit: it comes back as it is, for the file to
        // refuse.
        let nameless = "S-1-5-21-".to_owned() + &"7".repeat(3000);
        for reason in [None, Some(String::new()), Some("a reason".to_owned())] {
            let too_long = change(&nameless, reason);
            assert_eq!(as_a_record_line(&too_long).unwrap(), as_json(&too_long));
        }
    }

    fn finding(confidence: Confidence, reason_bytes: usize) -> Finding {
        Finding::new(
            "test",
            "Test.Large",
            ThreatCategory::Malware,
            confidence,
            vec!["r".repeat(reason_bytes)],
        )
    }

    fn detection(findings: Vec<Finding>) -> Detection {
        Detection {
            path: PathBuf::from("/somewhere/file.bin"),
            size: 1,
            sha256: "00".repeat(32),
            verdict: Verdict::Malicious,
            trust: None,
            findings,
            findings_omitted: 0,
        }
    }

    fn skipped(name: &str, detail_bytes: usize) -> Skipped {
        Skipped {
            path: PathBuf::from(name),
            folder: false,
            reason: SkipReason::AccessDenied,
            detail: "d".repeat(detail_bytes),
        }
    }

    /// Everything that `send` puts on a connection, read back.
    fn sent(send: impl FnOnce(&mut Line<memory::Stream>)) -> Vec<ServerMessage> {
        let (near, far) = memory::pair();
        let mut service = Line::new(far, Duration::from_secs(5));
        send(&mut service);
        drop(service);
        let mut caller = Connection::new(near);
        let mut messages = Vec::new();
        loop {
            match caller.receive::<ServerMessage>() {
                Ok(message) => messages.push(message),
                Err(error) if error.is_closed() => return messages,
                Err(error) => panic!("{error}"),
            }
        }
    }

    const SOMEBODY: &str = "S-1-5-21-7-7-7-1001";

    fn somebody() -> Identity {
        Identity {
            user: SOMEBODY.to_owned(),
            administrator: false,
        }
    }

    /// A service that scans with nothing and keeps its state in `dir`.
    fn keeping(dir: &std::path::Path) -> Server {
        Server::new(
            Scanner::builder().build(),
            Config::default(),
            Box::new(|_| {}),
        )
        .keeping_state_in(dir)
    }

    #[test]
    fn only_so_many_callers_are_answered_out_of_the_history_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let server = keeping(dir.path());
        let who = somebody();
        let other = |number: usize| Some(format!("S-1-5-21-7-7-7-{}", 2000 + number));
        // The callers that are being answered at this moment. The test
        // says who they are: callers that really are in the middle of
        // an answer cannot be had when a test wants them.
        let set = |readers: Vec<Option<String>>| {
            *server.reading_history.lock().unwrap() = readers;
        };
        let now = || {
            let mut readers = server.reading_history.lock().unwrap().clone();
            readers.sort();
            readers
        };
        let ask = |who: &Identity| {
            let mut messages = sent(|caller| {
                assert!(server.history(caller, 7, 0, who).is_ok());
            });
            assert_eq!(messages.len(), 1, "{messages:?}");
            messages.remove(0)
        };

        // As many as are answered at a time, each another user: one
        // more is turned away, and told that asking again can work.
        let full: Vec<Option<String>> = (0..HISTORY_READERS).map(other).collect();
        set(full.clone());
        let ServerMessage::Error { id, code, message } = ask(&who) else {
            panic!("answered");
        };
        assert_eq!((id, code), (7, ErrorCode::Busy));
        assert!(
            message.contains("as it answers at a time; asking again in a moment can work"),
            "{message}"
        );
        // Whoever was turned away has no place, and nobody lost one.
        assert_eq!(now(), full);
        // Not a caller with an administrator's rights either: the
        // places are all there are.
        let administrator = Identity {
            user: SOMEBODY.to_owned(),
            administrator: true,
        };
        assert!(matches!(ask(&administrator), ServerMessage::Error { .. }));

        // With one of them gone, the next is answered, and has given
        // its place back after that.
        let three: Vec<Option<String>> = (0..HISTORY_READERS - 1).map(other).collect();
        set(three.clone());
        let ServerMessage::History { id: 7, history } = ask(&who) else {
            panic!("turned away");
        };
        assert_eq!(history, warden_ipc::History::default());
        assert!(!history.of_everybody);
        assert_eq!(now(), three);

        // One user has as many places as one user gets. That user's
        // next question is turned away, with words of its own, while
        // another user and an administrator are answered: one user who
        // asks without end does not make the others hear "busy".
        let own: Vec<Option<String>> = (0..HISTORY_READERS_OF_ONE_USER)
            .map(|_| Some(SOMEBODY.to_owned()))
            .collect();
        set(own.clone());
        let ServerMessage::Error { code, message, .. } = ask(&who) else {
            panic!("answered");
        };
        assert_eq!(code, ErrorCode::Busy);
        assert!(message.contains("for this user"), "{message}");
        assert_eq!(now(), own);
        let somebody_else = Identity {
            user: "S-1-5-21-7-7-7-1002".to_owned(),
            administrator: false,
        };
        assert!(matches!(ask(&somebody_else), ServerMessage::History { .. }));
        // The same user with an administrator's rights is in no user's
        // share.
        assert!(matches!(ask(&administrator), ServerMessage::History { .. }));
        assert_eq!(now(), own);
    }

    #[test]
    fn of_what_a_scan_reported_the_history_names_the_worst() {
        let at = |path: &str, verdict: Verdict| Detection {
            path: PathBuf::from(path),
            verdict,
            ..detection(vec![finding(Confidence::High, 10)])
        };
        // Eight files that are suspicious, and after them by their
        // paths, as a report has them, two that are malicious.
        let mut detections: Vec<Detection> = (0..8)
            .map(|number| at(&format!("/a/{number}.bin"), Verdict::Suspicious))
            .collect();
        detections.push(at("/z/1.bin", Verdict::Malicious));
        detections.push(at("/z/2.bin", Verdict::Malicious));

        let (found, more) = named_in_the_history(&detections);
        assert_eq!(found.len(), history::NAMED);
        assert_eq!(more, 2);
        let named: Vec<(&str, &str)> = found
            .iter()
            .map(|found| (found.path.as_str(), found.verdict.as_str()))
            .collect();
        // The malicious ones first, and each kind in the order of the
        // report.
        assert_eq!(named[0], ("/z/1.bin", "malicious"));
        assert_eq!(named[1], ("/z/2.bin", "malicious"));
        let rest: Vec<String> = (0..6).map(|number| format!("/a/{number}.bin")).collect();
        for (named, expected) in named[2..].iter().zip(&rest) {
            assert_eq!(*named, (expected.as_str(), "suspicious"));
        }
        assert_eq!(found[0].name, "Test.Large");

        // A few are all named, and nothing is counted beside them.
        let (found, more) = named_in_the_history(&detections[..3]);
        assert_eq!((found.len(), more), (3, 0));
        assert_eq!(named_in_the_history(&[]), (Vec::new(), 0));
    }

    #[test]
    fn a_scan_that_leaves_without_an_end_is_given_one() {
        let dir = tempfile::tempdir().unwrap();
        let server = keeping(dir.path());
        let who = somebody();
        let start = ScanStart {
            asked: Asked::User,
            read_as: ReadAs::Service,
            archives: true,
            roots: vec!["/somewhere".to_owned()],
            roots_more: 0,
            schedule: None,
        };

        // A scan whose thread a fault takes down: nobody writes its
        // end. It would be in the history as one that runs for as long
        // as the service does.
        server.history.started(3, &now(), &who, &start).unwrap();
        drop(InHistory {
            server: &server,
            number: 3,
            who: &who,
            ended: false,
        });
        // One whose end was written is not given a second one.
        server.history.started(4, &now(), &who, &start).unwrap();
        let mut in_history = InHistory {
            server: &server,
            number: 4,
            who: &who,
            ended: false,
        };
        in_history.end(
            How::Finished,
            &ScanEnd {
                files: 5,
                ..nothing_ran("")
            },
        );
        drop(in_history);

        let told = server.history.read(&who, 0);
        let endings: Vec<Ending> = told.scans.iter().map(|scan| scan.ending).collect();
        assert_eq!(endings, [Ending::Failed, Ending::Finished]);
        assert_eq!(
            told.scans[0].end.as_ref().unwrap().why.as_deref(),
            Some("the scan was cut off by a fault in the service")
        );
        assert_eq!(told.scans[1].end.as_ref().unwrap().files, 5);
        let lines = fs::read_to_string(dir.path().join(history::USERS_FILE)).unwrap();
        assert_eq!(lines.lines().count(), 4);
    }

    #[test]
    fn an_entry_that_fits_goes_as_it_is() {
        let entry = detection(vec![finding(Confidence::High, 100)]);
        let (value, size) = fit(&entry).unwrap();
        assert_eq!(value, serde_json::to_value(&entry).unwrap());
        assert_eq!(size, serde_json::to_vec(&entry).unwrap().len());
    }

    #[test]
    fn an_entry_that_is_too_large_keeps_its_strongest_findings_and_counts_the_rest() {
        // A hundred findings of twenty kilobytes each: two megabytes. Ten
        // of them are certain, and they are not at the front.
        let mut findings: Vec<Finding> =
            (0..90).map(|_| finding(Confidence::Low, 20_000)).collect();
        for index in 0..10 {
            findings.insert(index * 9 + 5, finding(Confidence::Definitive, 20_000));
        }
        let entry = detection(findings);
        assert!(serde_json::to_vec(&entry).unwrap().len() > 2 * MAX_ENTRY - 200_000);

        let (value, size) = fit(&entry).unwrap();
        assert!(size <= MAX_ENTRY, "{size}");
        let smaller: Detection = serde_json::from_value(value).unwrap();
        // The file, its verdict and every finding that the verdict rests
        // on are still there, and what went is counted.
        assert_eq!(smaller.path, entry.path);
        assert_eq!(smaller.verdict, Verdict::Malicious);
        assert_eq!(
            smaller.findings.len() as u64 + smaller.findings_omitted,
            100
        );
        assert!(smaller.findings_omitted > 0);
        let certain = smaller
            .findings
            .iter()
            .filter(|finding| finding.confidence == Confidence::Definitive)
            .count();
        assert_eq!(certain, 10);
    }

    #[test]
    fn a_large_entry_with_nothing_to_drop_is_counted_and_the_others_are_sent() {
        let entries = vec![
            skipped("/one", 10),
            skipped("/huge", MAX_ENTRY + 1),
            skipped("/three", 10),
        ];
        assert!(fit(&entries[1]).is_none());

        let mut omitted = None;
        let messages = sent(|caller| {
            omitted = caller.send_list(4, ReportList::Skipped, entries).ok();
        });
        assert_eq!(omitted, Some(1));
        let [ServerMessage::ReportPart { id: 4, list, items }] = messages.as_slice() else {
            panic!("{} messages", messages.len());
        };
        assert_eq!(*list, ReportList::Skipped);
        let paths: Vec<&str> = items
            .iter()
            .map(|item| item["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, ["/one", "/three"]);
    }

    #[test]
    fn a_list_is_cut_into_parts_and_keeps_its_order() {
        // Ten entries of a hundred kilobytes: two fit a part, a third
        // does not.
        let entries: Vec<Skipped> = (0..10)
            .map(|index| skipped(&format!("/{index}"), 100_000))
            .collect();
        let messages = sent(|caller| {
            assert!(
                caller
                    .send_list(1, ReportList::Skipped, entries)
                    .is_ok_and(|n| n == 0)
            );
        });
        assert_eq!(messages.len(), 5);
        let mut order = Vec::new();
        for message in &messages {
            let ServerMessage::ReportPart { items, .. } = message else {
                panic!("not a part: {message:?}");
            };
            assert_eq!(items.len(), 2);
            let bytes = serde_json::to_vec(message).unwrap().len();
            assert!(bytes <= PART_BYTES + 1024, "{bytes}");
            order.extend(
                items
                    .iter()
                    .map(|item| item["path"].as_str().unwrap().to_owned()),
            );
        }
        let expected: Vec<String> = (0..10).map(|index| format!("/{index}")).collect();
        assert_eq!(order, expected);
    }

    #[test]
    fn an_empty_list_is_no_message() {
        let messages = sent(|caller| {
            assert!(
                caller
                    .send_list::<Skipped>(1, ReportList::Skipped, Vec::new())
                    .is_ok()
            );
        });
        assert!(messages.is_empty());
    }

    #[test]
    fn a_time_is_said_the_way_a_person_would() {
        assert_eq!(in_words(Duration::from_secs(10)), "10 s");
        assert_eq!(in_words(Duration::from_secs(90)), "90 s");
        assert_eq!(in_words(Duration::from_secs(600)), "10 min");
        assert_eq!(in_words(Duration::from_millis(1500)), "1.5 s");
        assert_eq!(in_words(Duration::from_millis(200)), "0.2 s");
    }

    #[test]
    fn what_can_happen_very_often_is_written_down_for_the_first_the_tenth_the_hundredth() {
        let written: Vec<u64> = (0..=1200)
            .filter(|&count| is_a_power_of_ten(count))
            .collect();
        assert_eq!(written, [1, 10, 100, 1000]);
        assert!(is_a_power_of_ten(10_000_000_000_000_000_000));
        assert!(!is_a_power_of_ten(u64::MAX));
    }

    #[test]
    fn the_cause_of_an_error_is_in_its_one_line() {
        let error = ScanError::Root {
            path: PathBuf::from("/nowhere"),
            source: io::Error::new(io::ErrorKind::NotFound, "no such folder"),
        };
        assert_eq!(chain(&error), "cannot scan /nowhere: no such folder");
        assert_eq!(code_of(&error), ErrorCode::NotFound);
        assert_eq!(code_of(&ScanError::NoRoots), ErrorCode::BadRequest);
    }

    /// A scan that was told to stop before it has opened anything is
    /// still a scan, which was cut short: it opens its first start and
    /// no other, and reads nothing. Without a start there would be no
    /// scan to cut short, and the caller would be told that it asked
    /// for nothing.
    #[test]
    fn a_scan_that_is_told_to_stop_before_it_began_is_one_that_was_cut_short() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file.bin");
        fs::write(&file, "what is in the file").unwrap();
        let system = places::of_this_computer();
        let scan = |cancel: &CancelToken| {
            scan_on_what_is_open(
                &*system,
                &Scanner::builder().build(),
                &[dir.path().to_path_buf(), file.clone()],
                &mut warden_engine::NoObserver,
                cancel,
                Whose::OwnAndTheirs,
                &[],
            )
            .unwrap()
        };

        let told_to_stop = CancelToken::new();
        told_to_stop.cancel();
        let report = scan(&told_to_stop);
        assert!(report.cancelled);
        assert_eq!(report.stats.files_scanned, 0);
        // The report names both paths that were asked for, and not
        // only the one that the scan came to open.
        assert_eq!(report.roots, [dir.path().to_path_buf(), file.clone()]);

        // Not told to stop: both paths, and the file read once for
        // each.
        let report = scan(&CancelToken::new());
        assert!(!report.cancelled);
        assert_eq!(report.stats.files_scanned, 2);
        assert_eq!(report.roots, [dir.path().to_path_buf(), file.clone()]);
    }

    #[test]
    fn a_path_that_cannot_be_scanned_and_a_path_that_is_written_wrongly_are_told_apart() {
        let with = |source: io::Error| {
            code_of(&ScanError::Root {
                path: PathBuf::from("/somewhere"),
                source,
            })
        };
        // What is at the path cannot be scanned, or nothing is there:
        // closed to the caller, held or in use by another program,
        // neither a folder nor a file, and whatever else the system
        // says of it.
        for kind in [
            io::ErrorKind::NotFound,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotADirectory,
            io::ErrorKind::Other,
        ] {
            assert_eq!(with(io::Error::from(kind)), ErrorCode::NotFound, "{kind:?}");
        }
        assert_eq!(
            with(crate::places::NotStarted::Held.into_error()),
            ErrorCode::NotFound
        );
        assert_eq!(
            with(crate::places::NotStarted::Other("a pipe").into_error()),
            ErrorCode::NotFound
        );
        // What Windows says of a file that a program has open and
        // shares with nobody: an error that has no kind of its own.
        assert_eq!(with(io::Error::from_raw_os_error(32)), ErrorCode::NotFound);
        // The path itself is not one that a scan starts at.
        for kind in [io::ErrorKind::InvalidInput, io::ErrorKind::InvalidFilename] {
            assert_eq!(
                with(io::Error::from(kind)),
                ErrorCode::BadRequest,
                "{kind:?}"
            );
        }
        // The system's word for a question that it does not take is
        // an error of the same kind, and is not about the path: it is
        // what a whole volume answers when it is asked what it is.
        let not_taken = || io::Error::from_raw_os_error(if cfg!(windows) { 87 } else { 22 });
        assert_eq!(not_taken().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(with(not_taken()), ErrorCode::NotFound);
        let unanswered = crate::places::NotStarted::does_not_say(&not_taken()).into_error();
        assert!(
            unanswered
                .to_string()
                .starts_with("what was opened does not say whether it is a folder or a file: "),
            "{unanswered}"
        );
        assert_eq!(with(unanswered), ErrorCode::NotFound);
        // What a start that cannot be scanned is told in.
        assert_eq!(
            crate::places::NotStarted::Held.into_error().to_string(),
            "another program holds it back, and the service does not wait for that"
        );
        assert_eq!(
            crate::places::NotStarted::Other("a pipe")
                .into_error()
                .to_string(),
            "there is a pipe, and a scan starts at a folder or a file"
        );
    }
}
