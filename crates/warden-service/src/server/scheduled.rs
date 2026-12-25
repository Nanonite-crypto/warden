//! Scans on a schedule: the look at the clock, and the scan that a look
//! starts.
//!
//! [`schedules`] has what a schedule is, the rule by
//! which one is due, and what the service remembers about each. This is
//! what goes by them: once a minute the program that runs the service
//! calls [`Server::look_at_the_clock`], and a schedule that is due gets
//! its scan.
//!
//! # One scan at a time, in turn
//!
//! A scan on a schedule has a place of its own beside the callers'
//! scans ([`Jobs::start_scheduled`](crate::jobs::Jobs::start_scheduled)),
//! and the service runs one of them at a time. A look that finds
//! something due starts a thread, which runs what is due in the order
//! of the schedules' numbers, one scan after the other, and ends when
//! nothing is due any more. A look that comes while it runs starts
//! nothing. If a moment of the schedule whose scan runs comes in that
//! time, that moment counts as served by the scan that runs.
//!
//! # What is written, and when
//!
//! Before a scan starts, the service's notes say that it starts: the
//! moment counts as served, the scan has no end, and it is counted among
//! the scans without one. If that cannot be written, the scan does not
//! start: a scan whose start is not on the disk could be started again
//! after every end of the service. When the scan has ended, its end is
//! written to the same notes, if they still are about that scan: a
//! schedule that was taken back while its scan ran leaves nothing
//! there.
//!
//! The scan is in the history like any other, among the scans of the
//! administrators: nobody asked for it, and its start line says which
//! schedule did.
//!
//! # Each place by itself
//!
//! A caller's scan fails as a whole when one of its paths cannot be
//! opened. A scan on a schedule has nobody there to tell, so it opens
//! each place that its schedule names by itself, from the top of its
//! volume and through no link, and scans what it could open. A place
//! that another program holds is tried once more, when the others are
//! open. A place that was not scanned is said as loudly as a finding:
//! in the log, in the history, and to every caller who asks how the
//! schedules stand.
//!
//! # A scan that does not end
//!
//! After any end of the service, the notes say what was going on, and
//! the rule of [`schedules::turn`] says what follows. What this module
//! adds is the finding: at a look at which no scan on a schedule runs,
//! a last scan without an end is one under which the service ended.
//! The look writes that down once, with the time, and the rule goes on
//! from there: the scan is run once more, or its schedule rests, and
//! after two such scans within a day no scan on a schedule starts for
//! a day.
//!
//! An end that cannot be written to the notes when its scan has ended
//! is kept and written with the next thing that is. Until then the
//! service goes by the notes as they would be with it, so nothing is
//! found or started that the end would have kept from being so.
//!
//! # A scan that does not move
//!
//! A scan can come to a call of the system that does not come back:
//! every later moment of its schedule would count as served by it, and
//! every other schedule would wait behind it. So a watch is kept over
//! a scan on a schedule, by the looks at the clock. The scan counts its
//! steps ([`CancelToken::steps`](warden_engine::CancelToken::steps)): a
//! name listed, a file begun, a piece read, a result counted. A look
//! that finds the count where the look before left it counts one, and
//! after [`WATCH_LOOKS`] of them in a row the scan is given up. Looks
//! are counted and not time: a computer that slept for a night has
//! made one look when it wakes, and a scan that went on is not given up
//! for the night.
//!
//! A scan that is given up is told to stop, has its end in the history
//! and in the notes, with the files that it was at, and has no place
//! any more: the next schedule has its turn. Nothing reaches into the
//! call that it waits in. If its thread never comes back, it is left
//! behind until the service ends, and the log says so. It holds no
//! lock and no place among the scans. What it has open, it keeps open:
//! the folders that it was in, which nobody is refused for that. If it
//! does come back, or a fault ends it, nothing of it is used: it writes
//! no second end, and changes neither the notes nor the history nor
//! what the looks keep. After [`LEFT_BEHIND_AT_MOST`] scans that were
//! left behind and have not come back, no scan on a schedule starts
//! until one of them does, or the service is started anew, or the
//! computer: a thread in a call that does not come back may keep the
//! service's process from going.
//!
//! Who has a scan is settled by one word that both sides change in one
//! step each ([`Run`]): the thread of the scan takes it before
//! everything that it writes, and the look takes it to give the scan
//! up. Whichever of the two is second finds that it is.
//!
//! Nothing here writes to notes that cannot be used as they stand.
//! Notes that could not be read when the service started are read
//! again with every look, a file of them that is in the way is tried
//! to be put aside again with every look, and until one of the two has
//! worked no scan on a schedule starts.
//!
//! [`schedules`]: crate::schedules

use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use warden_engine::text::printable;
use warden_engine::{
    CancelToken, Detection, LeaveOut, NetworkUse, Progress, ScanObserver, ScanReport, SkipReason,
    Start, TrustAnswer, Whose,
};
use warden_ipc::{
    Asked, Found, LastRun, NotScanned, PassedOver, ReadAs, RunEnd, Runs, ScanEnd, ScanStart,
    ScheduleRuns,
};

use super::{
    InHistory, Kept, KeptEnd, SAID_CHARS, SERVICE_VERSION, Server, as_an_end, chain,
    is_a_power_of_ten, left_out_in_words, nothing_ran, now, resting_in_words,
};
use crate::clock::{self, Began, NotLocal, Wait};
use crate::exclusions;
use crate::history::{self, PASSED_OVER_NAMED};
use crate::jobs::Job;
use crate::places::{DEEPEST, NotOpened, Place, Places, Tree};
use crate::schedules::{self, Again, End, Moment, Remembered, Schedule, Served, Turn, What};
use crate::state::{Standing, Vetting};
use crate::who::Identity;

/// How long after its first try a scan on a schedule tries what another
/// program holds once more: a place of its schedule, and a folder or a
/// file in one. Nobody waits for such a scan, so whoever holds
/// something for an honest reason is given longer to let go than in a
/// scan that a caller waits for.
pub const SECOND_TRY: Duration = Duration::from_secs(2);

/// How often a program that runs the service looks at the clock.
pub const LOOK_EVERY: Duration = Duration::from_secs(60);

/// How long after its last look at the clock a service that is to
/// look every [`LOOK_EVERY`] says to every caller that it has not
/// looked since. A look that waits somewhere, for whatever reason,
/// makes no line in the log and starts no scan: without this, a
/// service whose looks have stopped would be one in which schedules
/// are set and nothing says why none runs.
pub const NO_LOOK_SAID_AFTER: Duration = Duration::from_secs(5 * 60);

/// How often the folders that scans leave out are looked at without a
/// scan: an entry whose folder is gone leaves the list within this
/// time, also on a computer on which no scan runs for days. The look
/// opens every folder of the list, so a disk that sleeps and has one
/// on it is woken as often.
pub const LIST_EVERY: Duration = Duration::from_secs(60 * 60);

/// How many looks at the clock in a row may find that a scan on a
/// schedule has taken no step before the scan is given up: half an
/// hour of a computer that is awake. Counted in looks and not in time,
/// so that a computer which slept has not given a scan up by sleeping.
pub const WATCH_LOOKS: u32 = 30;

/// How many of the files that a scan was at when it was given up are
/// named.
const AT_WORK_NAMED: usize = 3;

/// How many scans that were given up may be left behind, their threads
/// waiting in a call that has not come back, before no scan on a
/// schedule starts any more: until one of them comes back, or the
/// service or the computer is started anew. Each holds a thread or two
/// and what a scan has open, and a service that left one behind every
/// night would run out of something.
pub const LEFT_BEHIND_AT_MOST: u32 = 2;

/// Where a scan on a schedule stands, as its own thread and the looks
/// at the clock both see it: the word by which the two settle whose
/// the scan is.
mod phase {
    /// Its thread reads what it needs: the settings, the drives, the
    /// list. Nothing was written yet but that it starts. A look may
    /// give it up.
    pub(super) const PREPARING: u8 = 0;
    /// Its thread writes that it has started. No look gives it up.
    pub(super) const WRITING: u8 = 1;
    /// Its places are opened and read. A look may give it up.
    pub(super) const RUNNING: u8 = 2;
    /// It has come back, and its thread writes how it ended. No look
    /// gives it up.
    pub(super) const ENDING: u8 = 3;
    /// A look gave it up. Its thread writes nothing from here on.
    pub(super) const GIVEN_UP: u8 = 4;
}

/// A scan on a schedule that runs, as its own thread and the looks at
/// the clock share it.
#[derive(Debug)]
pub(super) struct Run {
    /// Its schedule's number.
    id: u64,
    /// Its own number.
    number: u64,
    /// When it started, as the notes have it.
    started: OffsetDateTime,
    /// What it is told to stop by, and what counts its steps.
    cancel: CancelToken,
    /// Where it stands: one of [`phase`].
    phase: AtomicU8,
    /// What it has come to so far, for the line about its end if it is
    /// given up.
    so_far: Mutex<SoFar>,
}

/// What a scan has come to so far.
#[derive(Debug, Default)]
struct SoFar {
    /// Files read and checked.
    files: u64,
    /// Files that it reported.
    detected: u64,
    /// The first few of them, in the order in which they came.
    found: Vec<Found>,
    /// How many of the places that its schedule names it did not
    /// scan, once that is known.
    places_not_scanned: u64,
}

impl Run {
    /// Takes the scan from `from` to `to`, if it stands at `from`.
    fn takes(&self, from: u8, to: u8) -> bool {
        self.phase
            .compare_exchange(from, to, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn is_given_up(&self) -> bool {
        self.phase.load(Ordering::SeqCst) == phase::GIVEN_UP
    }

    /// Whether the scan is its thread's to end when a fault takes that
    /// thread down, asked by the thread on its way out. It is, unless
    /// a look gave the scan up before. It is asked by taking the scan,
    /// so that no look gives it up after the answer.
    fn is_its_threads_at_a_fault(&self) -> bool {
        self.takes(phase::RUNNING, phase::ENDING)
            || self.takes(phase::PREPARING, phase::ENDING)
            || !self.is_given_up()
    }

    fn so_far(&self) -> MutexGuard<'_, SoFar> {
        self.so_far.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a scan on a schedule tells of itself while it runs: kept for
/// the line about its end, should it be given up.
struct Counting<'a>(&'a Run);

impl ScanObserver for Counting<'_> {
    fn on_detection(&mut self, detection: &Detection) {
        let mut so_far = self.0.so_far();
        so_far.detected += 1;
        if so_far.found.len() < history::NAMED {
            so_far.found.push(Found {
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
            });
        }
    }

    fn on_progress(&mut self, progress: &Progress) {
        self.0.so_far().files = progress.files_scanned;
    }
}

/// What the looks at the clock keep between them.
#[derive(Debug, Default)]
pub(super) struct Scheduler {
    /// The wait after a start of the service and after a jump of its
    /// clock.
    wait: Wait,
    /// Whether a thread runs what is due: from the look that starts it
    /// until that thread has found nothing more to start.
    busy: bool,
    /// What the clock said of its local time when the log last had a
    /// line about that.
    local_time: Option<Option<NotLocal>>,
    /// Whether the log says that the clock shows no time.
    shows_nothing: bool,
    /// The count of time at which the folders of the list were last
    /// looked at for no scan, or at which the first look was made.
    list_looked_at: Option<Duration>,
    /// Until when no scan on a schedule starts, as the log last said
    /// it: after two scans without an end within a day.
    none_until: Option<OffsetDateTime>,
    /// The scan on a schedule that runs, if one does.
    running: Option<Arc<Run>>,
    /// How many steps that scan had taken at the last look, if a look
    /// was made since it started, and how many looks in a row have
    /// found it there.
    steps_seen: Option<u64>,
    looks_without_a_step: u32,
}

/// A scan on a schedule that is about to run: its start is in the
/// service's notes, and it has its number.
struct Next<'a> {
    schedule: Schedule,
    moment: Moment,
    /// Why it is run once more for a moment that was served, if it is.
    again: Option<Again>,
    /// When it started, as the notes have it: what its end is written
    /// to.
    started: OffsetDateTime,
    job: Job<'a>,
    /// The same scan, as the looks at the clock see it.
    run: Arc<Run>,
}

/// Why a scan is run once more, as the words after "once more: ".
const fn again_in_words(why: Again) -> &'static str {
    match why {
        Again::StoppedWithTheService => "the scan before it was stopped with the service",
        Again::CutOff => "the scan before it has no end",
    }
}

/// The thread that runs what is due, for as long as it does. If it
/// ends in any other way than by finding nothing more to start, which
/// is to say by a fault, this says that it has ended.
struct Through<'a> {
    server: &'a Server,
    in_order: bool,
    /// The scan that the thread is in, or was in last. One that has
    /// ended in order is no scan that was given up, so it says of a
    /// fault what no scan at all would say.
    run: Option<Arc<Run>>,
}

impl Drop for Through<'_> {
    fn drop(&mut self) {
        if self.in_order {
            return;
        }
        // If the scan that this thread was in had been given up, the
        // look that gave it up has set free what the looks keep, and by
        // now that may be about another scan, which runs. This thread
        // says that it is gone, and touches none of it.
        if let Some(run) = &self.run
            && !run.is_its_threads_at_a_fault()
        {
            let left = self.server.one_fewer_left_behind();
            (self.server.log)(&format!(
                "scan {}: it was given up, and its thread was ended by a fault in the service \
                 where it waited. Nothing of it is used: its end is written, and it changes \
                 nothing. {left}",
                run.number
            ));
            self.server.scheduler_idle.notify_all();
            return;
        }
        {
            let mut scheduler = self.server.scheduler();
            scheduler.busy = false;
            scheduler.running = None;
        }
        self.server.running_schedule.store(0, Ordering::SeqCst);
        self.server.scheduler_idle.notify_all();
        (self.server.log)(
            "schedules: the thread that runs scans on a schedule was ended by a fault in the \
             service. The next look at the clock starts what is due",
        );
    }
}

/// The line about a scan on a schedule in the history, for the thread
/// that runs the scan. If a fault takes that thread down, the line gets
/// an end that says so ([`InHistory`]), unless the scan was given up
/// before: then a look wrote its end, and a second one would say of
/// one scan that it ended twice.
struct OwnHistory<'a> {
    in_history: InHistory<'a>,
    run: &'a Run,
}

impl<'a> std::ops::Deref for OwnHistory<'a> {
    type Target = InHistory<'a>;

    fn deref(&self) -> &Self::Target {
        &self.in_history
    }
}

impl std::ops::DerefMut for OwnHistory<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.in_history
    }
}

impl Drop for OwnHistory<'_> {
    fn drop(&mut self) {
        if !self.in_history.ended && !self.run.is_its_threads_at_a_fault() {
            self.in_history.ended = true;
        }
    }
}

/// How many characters of what the check of who signed a file said of
/// one file are put into the log, and how many the line about a scan
/// has at most: room for every reason that the check has, each with
/// what was said of one file, within what a line of the log holds.
const SIGNATURE_SAID_CHARS: usize = 200;
const SIGNATURES_SAID_CHARS: usize = 2000;

/// What the check of who signed a file said in a scan, as the words
/// that follow "scan N: " in the log: how many files it was asked
/// about, how many it vouched for, and for the files that the scan
/// reports why it did not vouch for them. That is by the check's own
/// word for the reason, the reason of the most files first, each with
/// what the check said of the first such file in the report. Nothing
/// for a scan that asked about no file.
///
/// A caller's scan has a report in which every finding says this. A
/// scan on a schedule has no report that anybody is handed: without
/// this line, whoever reads that a night's scan reported the files of
/// a signed program could not find out why the signature did not
/// count. What the check says of a file names who signed it and no
/// place.
fn signatures_in_words(report: &ScanReport) -> Option<String> {
    let asked = report.stats.trust_checks;
    if asked == 0 {
        return None;
    }
    let mut why_not: Vec<(&str, u64, &str)> = Vec::new();
    for detection in &report.detections {
        let Some(TrustAnswer::NotTrusted { reason, detail }) = &detection.trust else {
            continue;
        };
        match why_not
            .iter_mut()
            .find(|(word, ..)| *word == reason.as_ref())
        {
            Some((_, files, _)) => *files += 1,
            None => why_not.push((reason.as_ref(), 1, detail)),
        }
    }
    why_not.sort_by(|one, other| other.1.cmp(&one.1).then_with(|| one.0.cmp(other.0)));
    let mut said = format!(
        "the check of who signed a file was asked about {asked} {} and vouched for {}",
        if asked == 1 { "file" } else { "files" },
        report.stats.files_trusted
    );
    // Which check this scan had, by whom that check asks: the service's
    // setting as it was when the scan started. It is said as what the
    // check does, and not as what came of it. Whether a list came, the
    // numbers before this and the reasons after it say: a night without
    // a network has a check that asks, and no file that it vouched for.
    said.push_str(
        match report.trust_check.as_ref().map(|check| check.network) {
            Some(NetworkUse::Never) => {
                "; it asks nobody about a certificate, and goes by what Windows has stored"
            }
            Some(NetworkUse::ListedSigners) => {
                "; it asks for the issuer's list of revoked certificates where Windows has \
                 nothing stored about a certificate of a listed publisher"
            }
            Some(NetworkUse::AsTheSystemSeesFit) => {
                "; it leaves it to Windows to ask about a certificate, as Windows sees fit"
            }
            Some(NetworkUse::NotSaid) | None => "",
        },
    );
    for (index, (word, files, first)) in why_not.iter().enumerate() {
        said.push_str(if index == 0 {
            ". Why not, for those that are reported: "
        } else {
            "; "
        });
        said.push_str(&format!(
            "{files} {word} (the first: {})",
            printable(first, SIGNATURE_SAID_CHARS)
        ));
    }
    Some(said)
}

/// What came of opening the places of a schedule, each by its index
/// among them and in their order.
struct Tried {
    /// The places that were opened, to be listed.
    opened: Vec<(usize, File)>,
    /// The places that were not, each with why.
    not_opened: Vec<(usize, String)>,
}

/// Whom a scan on a schedule is written down for in the history: nobody
/// asked for it. It is among the scans of the administrators, and its
/// start line says which schedule started it.
fn nobody() -> Identity {
    Identity {
        user: String::new(),
        administrator: true,
    }
}

/// A point in time as an answer has one.
fn in_utc(at: OffsetDateTime) -> String {
    at.format(&Rfc3339)
        .unwrap_or_else(|_| "at an unknown time".to_owned())
}

/// The place in a row as a word: the second, the third, the 4th.
fn nth(count: u32) -> String {
    match count {
        2 => "second".to_owned(),
        3 => "third".to_owned(),
        other => format!("{other}th"),
    }
}

/// Why a wait began, as a line of the log.
fn began_in_words(began: Began) -> String {
    let wait = clock::WAIT.as_secs() / 60;
    match began {
        Began::Started => format!(
            "schedules: the service has just looked at its clock for the first time, and does \
             nothing about a schedule for {wait} minutes"
        ),
        Began::LookedLate(passed) => format!(
            "schedules: this look at the clock comes {} s after the one before it, as after a \
             sleep of the computer; nothing is done about a schedule for {wait} minutes",
            passed.as_secs()
        ),
        Began::ClockMoved(seconds) => format!(
            "schedules: the clock was set {} by {} s between two looks at it; nothing is done \
             about a schedule for {wait} minutes",
            if seconds > 0 { "forward" } else { "back" },
            seconds.unsigned_abs()
        ),
    }
}

/// Why the local time of the clock is not gone by, as a sentence that
/// says what is gone by in its place.
pub(super) fn not_local_in_words(why: NotLocal) -> &'static str {
    match why {
        NotLocal::NotTold => {
            "this computer does not tell its local time, so the schedules go by the time in UTC"
        }
        NotLocal::NotBelieved => {
            "this computer tells a local time that no zone of the world has, more than 14 hours \
             ahead of UTC or more than 12 behind it, so the schedules go by the time in UTC"
        }
    }
}

/// Why the folder at a place of a schedule was not opened, as the words
/// after the place and a colon.
fn why_not(not_opened: &NotOpened) -> String {
    match not_opened {
        NotOpened::NotThere => "nothing is there".to_owned(),
        NotOpened::NoVolume => "the drive that it is on is not there".to_owned(),
        NotOpened::NoFolder(what) => format!("there is {what} at its place, and no folder"),
        NotOpened::Failed(error) => error.to_string(),
    }
}

/// Waits until `until`, in short steps, unless the scan is told to stop
/// first. Whether it waited to the end.
fn waited_until(until: Instant, cancel: &CancelToken) -> bool {
    loop {
        if cancel.is_cancelled() {
            return false;
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        thread::sleep(left.min(Duration::from_millis(20)));
    }
}

/// Whether `inner` lies in `outer`: on the same volume, below it.
fn lies_in(inner: &Place, outer: &Place) -> bool {
    inner.volume == outer.volume
        && inner.names.len() > outer.names.len()
        && inner.names[..outer.names.len()] == outer.names[..]
}

/// What a scan on a schedule passed over inside the places that it
/// scanned, a kind each: folders that lay too deep, files that another
/// program held back, folders and files that are in use, folders
/// whose content is not on this disk, and files that are larger than
/// a scan reads. Each with its number and the first path or two.
///
/// The numbers are the report's own counts where it has one for the
/// kind. Where it counts files and folders together, the folders are
/// counted in its list of what was skipped, which names the first ten
/// thousand of a scan.
fn passed_over(report: &ScanReport) -> Vec<PassedOver> {
    let by_reason = |reason: SkipReason| {
        report
            .stats
            .skipped_by_reason
            .get(&reason)
            .copied()
            .unwrap_or(0)
    };
    let listed = |reason: SkipReason, folders: bool| {
        report
            .skipped
            .iter()
            .filter(move |skipped| skipped.reason == reason && skipped.folder == folders)
    };
    let in_use = by_reason(SkipReason::InUse);
    let folders_in_use = report.stats.folders_held.min(in_use);
    let kinds = [
        (SkipReason::TooDeep, true, by_reason(SkipReason::TooDeep)),
        (SkipReason::HeldBack, false, by_reason(SkipReason::HeldBack)),
        (SkipReason::InUse, true, folders_in_use),
        (SkipReason::InUse, false, in_use - folders_in_use),
        (
            SkipReason::CloudPlaceholder,
            true,
            listed(SkipReason::CloudPlaceholder, true).count() as u64,
        ),
        (
            SkipReason::TooLargeToRead,
            false,
            by_reason(SkipReason::TooLargeToRead),
        ),
    ];
    kinds
        .into_iter()
        .filter(|(.., count)| *count > 0)
        .map(|(reason, folders, count)| PassedOver {
            why: reason.as_str().to_owned(),
            folders,
            count,
            paths: listed(reason, folders)
                .take(PASSED_OVER_NAMED)
                .map(|skipped| exclusions::shown(&skipped.path.to_string_lossy()))
                .collect(),
        })
        .collect()
}

/// What a scan passed over inside its places, in the words of a line
/// of the log: nothing, if it passed nothing over.
fn passed_over_in_words(kinds: &[PassedOver]) -> String {
    if kinds.is_empty() {
        return String::new();
    }
    let said: Vec<String> = kinds
        .iter()
        .map(|kind| {
            let what = match (kind.why.as_str(), kind.folders, kind.count == 1) {
                ("too_deep", _, true) => "folder that lay too deep",
                ("too_deep", _, false) => "folders that lay too deep",
                ("held_back", _, true) => "file that another program held back",
                ("held_back", _, false) => "files that another program held back",
                ("in_use", true, true) => "folder that another program held",
                ("in_use", true, false) => "folders that another program held",
                ("in_use", false, true) => "file that is in use",
                ("in_use", false, false) => "files that are in use",
                ("too_large_to_read", _, true) => "file that is larger than a scan reads",
                ("too_large_to_read", _, false) => "files that are larger than a scan reads",
                (_, true, true) => "folder that is not on this disk",
                (_, true, false) => "folders that are not on this disk",
                (_, false, true) => "file",
                (_, false, false) => "files",
            };
            format!("{} {what}", kind.count)
        })
        .collect();
    format!(", passed over: {}", said.join(", "))
}

impl Server {
    pub(super) fn scheduler(&self) -> MutexGuard<'_, Scheduler> {
        // What the lock guards is whole after every statement.
        self.scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// One look at the clock: what the service does about its schedules
    /// goes by this call, and by nothing else.
    ///
    /// A program that runs the service makes it once a minute
    /// ([`look_at_the_clock_beside_the_callers`](Self::look_at_the_clock_beside_the_callers)),
    /// and a test makes it after it has turned a clock of its own. The
    /// call returns at once: a scan that is due is started on a thread
    /// of its own, and
    /// [`wait_for_the_schedules`](Self::wait_for_the_schedules) waits
    /// for it.
    ///
    /// For each schedule, in the order of their numbers, the rule of
    /// [`schedules::due`] says whether it is due. Nothing is done about
    /// any of them while the wait runs that begins with the first look
    /// and with every jump of the clock ([`clock::Wait`]), and nothing
    /// is started while a scan on a schedule runs.
    ///
    /// Once in [`LIST_EVERY`], the same call looks at the folders that
    /// scans leave out, as the look when the service starts does.
    pub fn look_at_the_clock(self: &Arc<Self>) {
        if self.is_stopping() {
            return;
        }
        let any = !self.kept().schedules.get().schedules().is_empty();
        let Some(reading) = self.clock.look() else {
            let mut scheduler = self.scheduler();
            if any && !scheduler.shows_nothing {
                scheduler.shows_nothing = true;
                (self.log)(
                    "schedules: the clock of this computer shows no time that a schedule could \
                     go by; no scan on a schedule starts until it does",
                );
            }
            return;
        };
        // Said before anything that this look does: if it waits
        // somewhere, a caller is told how long ago it began.
        *self
            .last_look
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(reading.steady);
        if self.look_for_what_is_due(&reading, any) {
            // After the lock on what the looks keep is let go: this
            // opens every folder of the list.
            self.look_at_the_list_when(
                "the service looked at its list, as it does once an hour without a scan",
            );
        }
    }

    /// The part of a look that is about the schedules. Returns whether
    /// the folders of the list are to be looked at with this look.
    fn look_for_what_is_due(self: &Arc<Self>, reading: &clock::Reading, any: bool) -> bool {
        let mut scheduler = self.scheduler();
        // Counted from the first look: the program that runs the
        // service has looked at the list when it started.
        let list_is_due = match scheduler.list_looked_at {
            None => {
                scheduler.list_looked_at = Some(reading.steady);
                false
            }
            Some(before) if reading.steady.saturating_sub(before) >= LIST_EVERY => {
                scheduler.list_looked_at = Some(reading.steady);
                true
            }
            Some(_) => false,
        };
        if any {
            if std::mem::take(&mut scheduler.shows_nothing) {
                (self.log)("schedules: the clock of this computer shows a time again");
            }
            // What the clock says of its local time is said when it
            // changes, and not with every look.
            if scheduler.local_time != Some(reading.not_local) {
                match (reading.not_local, scheduler.local_time) {
                    (Some(why), _) => {
                        (self.log)(&format!("schedules: {}", not_local_in_words(why)))
                    }
                    (None, Some(Some(_))) => (self.log)(
                        "schedules: this computer tells a local time again, and the schedules \
                         go by it",
                    ),
                    (None, _) => {}
                }
                scheduler.local_time = Some(reading.not_local);
            }
        }
        let (waiting, began) = scheduler.wait.look(reading);
        if let (true, Some(began)) = (any, began) {
            (self.log)(&began_in_words(began));
        }
        if waiting {
            return list_is_due;
        }
        if scheduler.busy {
            // One scan on a schedule at a time. Whatever else is due
            // has its turn when the thread that runs is through, or
            // when the scan that runs is given up. The scan is watched
            // also when no schedule is left: one whose schedule was
            // taken back runs on, and can wait in a call like any
            // other.
            self.served_by_the_scan_that_runs(reading);
            self.watch_the_scan_that_runs(&mut scheduler, reading);
            return list_is_due;
        }
        if !any {
            return list_is_due;
        }
        {
            let mut kept = self.kept();
            // No scan on a schedule runs: a last scan without an end
            // is one under which the service ended.
            if !self.settle(&mut scheduler, &mut kept, reading)
                || self.first_due(&mut kept, reading).is_none()
            {
                return list_is_due;
            }
        }
        scheduler.busy = true;
        let server = Arc::clone(self);
        let begun = thread::Builder::new()
            .name("warden-schedule".to_owned())
            .spawn(move || server.run_what_is_due());
        if let Err(error) = begun {
            scheduler.busy = false;
            self.scheduler_idle.notify_all();
            (self.log)(&format!(
                "schedules: a scan is due, and the thread that runs it could not be begun \
                 ({error}). The next look at the clock tries again"
            ));
        }
        list_is_due
    }

    /// Waits until no scan on a schedule runs and none is being
    /// started by a look that was made, for at most `patience`. Returns
    /// whether that came about.
    #[must_use]
    pub fn wait_for_the_schedules(&self, patience: Duration) -> bool {
        let deadline = Instant::now() + patience;
        let mut scheduler = self.scheduler();
        while scheduler.busy {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            scheduler = self
                .scheduler_idle
                .wait_timeout(scheduler, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    /// Looks at the clock every [`LOOK_EVERY`] on a thread of its own,
    /// until the service is stopped: what a program that serves callers
    /// does once it listens.
    pub fn look_at_the_clock_beside_the_callers(self: &Arc<Self>) {
        let server = Arc::clone(self);
        let begun = thread::Builder::new()
            .name("warden-clock".to_owned())
            .spawn(move || {
                while !server.is_stopping() {
                    server.look_at_the_clock();
                    // In short steps, so that a service which is told
                    // to stop does not wait for this thread.
                    let next = Instant::now() + LOOK_EVERY;
                    while Instant::now() < next {
                        if server.is_stopping() {
                            return;
                        }
                        thread::sleep(Duration::from_millis(200));
                    }
                }
            });
        if let Err(error) = begun {
            (self.log)(&format!(
                "schedules: the thread that looks at the clock could not be begun ({error}). \
                 No scan on a schedule starts in this run of the service"
            ));
        }
    }

    /// Writes `one` into the service's notes, in the place of whatever
    /// they had about its schedule. `one` is made from what is
    /// remembered at this moment ([`Kept::remembered`]), so an end of
    /// its schedule's last scan that was kept is in the notes with
    /// this, and is kept no longer.
    ///
    /// # Errors
    ///
    /// As [`write_the_notes`](Self::write_the_notes).
    fn remember(&self, kept: &mut Kept, one: Remembered) -> Result<(), String> {
        let id = one.id;
        let after = kept.served.get().with(one, SERVICE_VERSION);
        self.write_the_notes(kept, after)?;
        kept.ends_kept.retain(|end| end.id != id);
        Ok(())
    }

    /// Makes `after` the service's notes on its schedules, on the disk
    /// first.
    ///
    /// # Errors
    ///
    /// If the notes cannot be used as they stand, which nothing here
    /// writes over; or if they could not be written, with why. That is
    /// counted, and the log says it the first time, the tenth, the
    /// hundredth: a look comes once a minute.
    fn write_the_notes(&self, kept: &mut Kept, after: Served) -> Result<(), String> {
        if !matches!(kept.served.standing(), Standing::Sound) {
            return Err(
                "the service's notes on its schedules cannot be used as they stand".to_owned(),
            );
        }
        match kept.served.set_by_the_service(after) {
            Ok(done) => {
                if let Some(why) = &done.not_through {
                    (self.log)(&printable(
                        &format!(
                            "the service's notes on its schedules were written, and the \
                             folder could not be written through to the disk ({why})"
                        ),
                        SAID_CHARS,
                    ));
                }
                Ok(())
            }
            Err(error) => {
                let why = error.to_string();
                let times = self.notes_not_written.fetch_add(1, Ordering::SeqCst) + 1;
                if is_a_power_of_ten(times) {
                    (self.log)(&printable(
                        &format!(
                            "schedules: the service's notes on its schedules could not be \
                             written ({why}); {times} {} since the service started",
                            if times == 1 { "time" } else { "times" }
                        ),
                        SAID_CHARS,
                    ));
                }
                Err(why)
            }
        }
    }

    /// What a look does before it asks what is due, and what the
    /// thread of the scheduler does before it starts its next scan.
    /// Returns whether a scan on a schedule may start now.
    ///
    /// Whoever calls this holds the lock on what the looks keep, and
    /// no scan on a schedule runs.
    fn settle(&self, scheduler: &mut Scheduler, kept: &mut Kept, reading: &clock::Reading) -> bool {
        if !self.the_notes_can_be_used(kept) {
            return false;
        }
        self.write_the_ends_that_were_kept(kept);
        self.find_the_scans_without_an_end(kept, reading);
        // No more threads are left behind than that: see
        // `LEFT_BEHIND_AT_MOST`. Every caller is told.
        !self.none_starts(scheduler, kept, reading)
            && self.left_behind.load(Ordering::SeqCst) < LEFT_BEHIND_AT_MOST
    }

    /// Whether the service's notes on its schedules can be used: read,
    /// and written. Notes that could not be read when the service
    /// started are read again by this, and a file of them that is in
    /// the way is tried to be put aside again. Nothing here writes over
    /// such a file: until it is read or gone, no scan on a schedule
    /// starts, and every caller is told so.
    fn the_notes_can_be_used(&self, kept: &mut Kept) -> bool {
        match kept.served.standing() {
            Standing::Sound => return true,
            // Kept nowhere, or a newer program's: neither changes
            // while the service runs.
            Standing::NotKept | Standing::Newer(_) => return false,
            Standing::Unreadable(_) | Standing::InTheWay(_) => {}
        }
        let was_in_the_way = matches!(kept.served.standing(), Standing::InTheWay(_));
        let vet = self.vet.as_deref().map(|vet| vet as &Vetting<'_>);
        if !kept.served.read_again(vet) {
            return false;
        }
        if !matches!(kept.served.standing(), Standing::Sound) {
            // It stands otherwise, and is no more to be used: what is
            // said of it to whoever looks after the computer is said
            // anew.
            for note in kept.served.notes() {
                (self.log)(&printable(&note, SAID_CHARS));
            }
            return false;
        }
        if kept.served.just_put_aside().is_none() {
            (self.log)(if was_in_the_way {
                "schedules: the file that was in the way of the service's notes on its \
                 schedules is gone; scans on a schedule start again"
            } else {
                "schedules: the service's notes on its schedules could be read now; scans on \
                 a schedule start again"
            });
        }
        // As when the service starts: what they say about no schedule
        // is dropped, and the rests of another version are lifted.
        self.settle_the_notes(kept);
        true
    }

    /// Writes the ends of scans that could not be written when the
    /// scans ended, where the notes still are about those scans.
    fn write_the_ends_that_were_kept(&self, kept: &mut Kept) {
        for end in std::mem::take(&mut kept.ends_kept) {
            let (id, scan, started) = (end.id, end.scan, end.started);
            let with_its_end = kept
                .served
                .get()
                .of(id)
                .and_then(|noted| noted.with_its_end(started, end.end.clone()));
            match with_its_end {
                // The schedule was taken back or set anew meanwhile,
                // or its notes were: this end is about nothing that is
                // remembered.
                None => (self.log)(&format!(
                    "scan {scan}: its end, which could not be written to the service's notes \
                     when it ended, is about no scan that they remember any more"
                )),
                Some(with_its_end) => {
                    // Back first: `remember` takes it out when the
                    // notes are written.
                    kept.ends_kept.push(end);
                    if self.remember(kept, with_its_end).is_ok() {
                        (self.log)(&format!(
                            "scan {scan}: its end is in the service's notes on its schedules \
                             now"
                        ));
                    }
                }
            }
        }
    }

    /// Finds the scans under which the service ended: at a look at
    /// which no scan on a schedule runs, a last scan without an end is
    /// such a one. It is marked as found, the time is among those at
    /// which scans had no end, and a schedule whose second scan in a
    /// row it is rests, all in one writing of the notes. So a scan is
    /// found once, whatever becomes of the service after this.
    fn find_the_scans_without_an_end(&self, kept: &mut Kept, reading: &clock::Reading) {
        let numbers: Vec<u64> = kept
            .schedules
            .get()
            .schedules()
            .iter()
            .map(|schedule| schedule.id)
            .collect();
        for id in numbers {
            let Some(remembered) = kept.remembered(id) else {
                continue;
            };
            let Some(found) = remembered.found_cut_off(reading.utc) else {
                continue;
            };
            let Some(started) = remembered.last.as_ref().map(|scan| scan.started) else {
                continue;
            };
            let after = kept
                .served
                .get()
                .with(found.clone(), SERVICE_VERSION)
                .with_no_end_at(reading.utc, SERVICE_VERSION);
            // If this cannot be written, nothing was found: the next
            // look finds it. No scan starts meanwhile, since its start
            // could not be written either.
            if self.write_the_notes(kept, after).is_err() {
                continue;
            }
            kept.ends_kept.retain(|end| end.id != id);
            let follows = match (found.rests_at(reading.utc), found.again()) {
                (Some(until), _) if remembered.without_end >= 2 => format!(
                    "It is the {} scan of that schedule in a row without an end: the schedule \
                     rests until {}, and has one scan after that",
                    nth(remembered.without_end),
                    in_utc(until)
                ),
                (_, Some(_)) => format!("It is run once more for {}", found.moment),
                _ => format!(
                    "It was the second scan for {}, and no third is run for a moment",
                    found.moment
                ),
            };
            (self.log)(&format!(
                "schedules: the scan of number {id} that started {} has no end: the service \
                 ended under it. {follows}",
                in_utc(started)
            ));
        }
    }

    /// Whether no scan on a schedule starts at this look because two
    /// such scans had no end within a day ([`Served::none_until`]).
    /// The log says when that begins and when it is over.
    fn none_starts(
        &self,
        scheduler: &mut Scheduler,
        kept: &Kept,
        reading: &clock::Reading,
    ) -> bool {
        let until = kept.served.get().none_until(reading.utc);
        if until != scheduler.none_until {
            match until {
                Some(until) => (self.log)(&format!(
                    "schedules: two scans on a schedule had no end within a day: no scan on a \
                     schedule starts until {}",
                    in_utc(until)
                )),
                None => (self.log)(
                    "schedules: a day has passed since the second of two scans on a schedule \
                     that had no end: such scans start again",
                ),
            }
            scheduler.none_until = until;
        }
        until.is_some()
    }

    /// The first schedule, in the order of their numbers, that gets a
    /// scan at `reading`, by the rule of [`schedules::turn`]: with the
    /// moment that the scan is for, with what is remembered about the
    /// schedule, and with why if the scan is one "once more". Nothing
    /// is started by this.
    ///
    /// On the way, what a look does about a schedule that gets none:
    /// one about which nothing is remembered counts as served up to
    /// now, and one whose served moment a wrong clock left far ahead
    /// counts as served up to the last moment before now. Both are
    /// written to the notes, and the log says so.
    fn first_due(
        &self,
        kept: &mut Kept,
        reading: &clock::Reading,
    ) -> Option<(Schedule, Moment, Remembered, Option<Again>)> {
        let set = kept.schedules.get().schedules().to_vec();
        for schedule in set {
            let id = schedule.id;
            let Some(remembered) = kept.remembered(id) else {
                let Some(reached) =
                    schedules::last_reached(schedule.days, schedule.at, reading.local)
                else {
                    continue;
                };
                // Nothing is made up, and nothing runs twice.
                if self
                    .remember(kept, Remembered::served_up_to(id, reached))
                    .is_ok()
                {
                    (self.log)(&format!(
                        "schedules: nothing was remembered about number {id}; it counts as \
                         served up to {reached}, and its next scan is at its next time"
                    ));
                }
                continue;
            };
            match schedules::turn(
                schedule.days,
                schedule.at,
                &remembered,
                reading.local,
                reading.utc,
            ) {
                Turn::Nothing | Turn::Rests(_) => {}
                Turn::RestOfAWrongClock(until) => {
                    if self.remember(kept, remembered.without_its_rest()).is_ok() {
                        (self.log)(&format!(
                            "schedules: number {id} was to rest until {}, which lies further \
                             ahead of the clock than a rest lasts: a clock that was wrong \
                             left that, or the clock is wrong now. The schedule does not rest \
                             any more",
                            in_utc(until)
                        ));
                    }
                }
                Turn::ServedByAWrongClock(reached) => {
                    let before = remembered.moment;
                    if self.remember(kept, remembered.served_also(reached)).is_ok() {
                        (self.log)(&format!(
                            "schedules: number {id} counted as served up to {before}, which \
                             lies further ahead of the clock than a schedule can be served: \
                             a clock that was wrong left that. It counts as served up to \
                             {reached} now, and its next scan is at its next time"
                        ));
                    }
                }
                Turn::Scan(moment) => return Some((schedule, moment, remembered, None)),
                Turn::OnceMore(moment, why) => {
                    return Some((schedule, moment, remembered, Some(why)));
                }
            }
        }
        None
    }

    /// A moment of the schedule whose scan runs that has come while it
    /// runs counts as served by that scan: the schedule gets no second
    /// scan for it.
    fn served_by_the_scan_that_runs(&self, reading: &clock::Reading) {
        let id = self.running_schedule.load(Ordering::SeqCst);
        if id == 0 {
            return;
        }
        let mut kept = self.kept();
        let Some(schedule) = kept.schedules.get().get(id).cloned() else {
            return;
        };
        let Some(remembered) = kept.remembered(id) else {
            return;
        };
        // Only for as long as its scan is one without an end: its end
        // is written, or kept, under the same lock.
        if !remembered
            .last
            .as_ref()
            .is_some_and(|scan| scan.ended.is_none())
        {
            return;
        }
        if let schedules::Due::Moment(moment) =
            schedules::due(schedule.days, schedule.at, remembered.moment, reading.local)
        {
            let before = remembered.moment;
            if self
                .remember(&mut kept, remembered.served_also(moment))
                .is_ok()
            {
                (self.log)(&format!(
                    "schedules: the moment {moment} of number {id} came while its scan for \
                     {before} still runs; it counts as served by that scan, and no second \
                     scan is started for it"
                ));
            }
        }
    }

    /// What the thread of the scheduler does: the scans that are due,
    /// one after the other in the order of their schedules' numbers,
    /// until nothing is due.
    fn run_what_is_due(self: &Arc<Self>) {
        // If a fault takes this thread down, the service is not left
        // as one in which a scan on a schedule runs for ever: the next
        // look at the clock starts a thread again.
        let mut through = Through {
            server: self,
            in_order: false,
            run: None,
        };
        loop {
            let next = {
                let mut scheduler = self.scheduler();
                // The scan before this one has ended.
                scheduler.running = None;
                let Some(next) = self.next_to_start(&mut scheduler) else {
                    // Found and said under one lock: a look that comes
                    // now either starts a thread of its own, or came
                    // before this one looked.
                    scheduler.busy = false;
                    through.in_order = true;
                    drop(scheduler);
                    self.scheduler_idle.notify_all();
                    return;
                };
                next
            };
            through.run = Some(Arc::clone(&next.run));
            if !self.run_scheduled(next) {
                // The scan was given up while this thread was in it,
                // and the thread has come back from where it waited.
                // It is the scheduler's thread no longer: whatever is
                // due since has a thread of its own, and nothing that
                // the looks keep is this thread's to change.
                through.in_order = true;
                return;
            }
            self.running_schedule.store(0, Ordering::SeqCst);
        }
    }

    /// The next scan on a schedule, started as far as the notes and the
    /// registry of scans go: its start is written down, and it has its
    /// number. `None` if nothing is due, if the service is stopping, if
    /// the wait runs, if no scan on a schedule may start now, or if the
    /// start could not be written down.
    fn next_to_start(&self, scheduler: &mut Scheduler) -> Option<Next<'_>> {
        if self.is_stopping() {
            return None;
        }
        let reading = self.clock.look()?;
        if scheduler.wait.runs(&reading) {
            return None;
        }
        // The choice and the line about the start under one lock: a
        // schedule that is taken back in between is not started.
        let (schedule, moment, again, started) = {
            let mut kept = self.kept();
            // The scan before this one has ended, and no other runs.
            if !self.settle(scheduler, &mut kept, &reading) {
                return None;
            }
            let (schedule, moment, remembered, again) = self.first_due(&mut kept, &reading)?;
            let started = reading.utc;
            // Before the scan starts, and through to the disk: a scan
            // whose start is not written could be started again after
            // every end of the service.
            if let Err(why) =
                self.remember(&mut kept, remembered.with_a_scan_started(moment, started))
            {
                drop(kept);
                let times = self.not_started.fetch_add(1, Ordering::SeqCst) + 1;
                if is_a_power_of_ten(times) {
                    (self.log)(&printable(
                        &format!(
                            "schedules: the scan of number {} for {moment} was not started: \
                             that it starts could not be written down ({why}). It is tried \
                             again with every look at the clock; {times} {} since the service \
                             started",
                            schedule.id,
                            if times == 1 { "time" } else { "times" }
                        ),
                        SAID_CHARS,
                    ));
                }
                return None;
            }
            (schedule, moment, again, started)
        };
        // A place of its own beside the callers': see
        // `Jobs::start_scheduled`. A service on its way out starts
        // none, and the scan that was written down as started is
        // written down as stopped with the service: it is, and without
        // that it would read as one under which the service ended.
        let Ok(job) = self.jobs.start_scheduled("") else {
            let mut kept = self.kept();
            let stopped = kept.remembered(schedule.id).and_then(|remembered| {
                remembered.with_its_end(
                    started,
                    End {
                        at: started,
                        how: schedules::How::WithTheService,
                        not_scanned: 0,
                        nothing_scanned: true,
                    },
                )
            });
            if let Some(stopped) = stopped {
                // If this cannot be written either, the scan reads as
                // one without an end.
                let _ = self.remember(&mut kept, stopped);
            }
            return None;
        };
        self.running_schedule.store(schedule.id, Ordering::SeqCst);
        let run = Arc::new(Run {
            id: schedule.id,
            number: job.number(),
            started,
            cancel: job.cancel_token().clone(),
            phase: AtomicU8::new(phase::PREPARING),
            so_far: Mutex::default(),
        });
        scheduler.running = Some(Arc::clone(&run));
        // The first look at this scan begins the count of the watch.
        scheduler.steps_seen = None;
        Some(Next {
            schedule,
            moment,
            again,
            started,
            job,
            run,
        })
    }

    /// Opens the places of a schedule, each by itself: from the top of
    /// its volume and through no link, to be listed.
    ///
    /// A place that another program holds is put aside and tried once
    /// more, when the others are open and no sooner than
    /// `second_try` after its first try. Held again, it is not
    /// scanned. Whoever holds a folder decides for how long, and a scan
    /// on a schedule does not wait for that.
    fn open_the_places(
        &self,
        places: &[Place],
        second_try: Duration,
        cancel: &CancelToken,
    ) -> Tried {
        let mut opened = Vec::new();
        let mut not_opened = Vec::new();
        let mut aside = Vec::new();
        for (index, place) in places.iter().enumerate() {
            match self.system.open_to_list(place) {
                Ok(open) => opened.push((index, open)),
                Err(why) if why.is_held() => aside.push((index, Instant::now())),
                Err(why) => not_opened.push((index, why_not(&why))),
            }
            // A place that was tried is a step of the scan, for the
            // watch over it.
            cancel.step();
        }
        for (index, first_try) in aside {
            if !waited_until(first_try + second_try, cancel) {
                not_opened.push((
                    index,
                    "another program held it, and the scan was stopped before it was tried \
                     once more"
                        .to_owned(),
                ));
                continue;
            }
            match self.system.open_to_list(&places[index]) {
                Ok(open) => opened.push((index, open)),
                Err(why) if why.is_held() => not_opened.push((
                    index,
                    "another program held it, at the first try and at the one after the other \
                     places were opened; the scan does not wait for that"
                        .to_owned(),
                )),
                Err(why) => not_opened.push((index, why_not(&why))),
            }
        }
        opened.sort_by_key(|(index, _)| *index);
        not_opened.sort_by_key(|(index, _)| *index);
        Tried { opened, not_opened }
    }

    /// What the thread of a scan does when it finds that the scan was
    /// given up while the thread waited somewhere: nothing but say so.
    /// The look that gave the scan up wrote its end. Always `false`,
    /// which is what [`run_scheduled`](Self::run_scheduled) returns for
    /// such a scan.
    fn came_back_given_up(&self, number: u64) -> bool {
        let left = self.one_fewer_left_behind();
        (self.log)(&format!(
            "scan {number}: it was given up, and its thread has come back now from where it \
             waited. Nothing of it is used: its end is written, and it changes nothing. {left}"
        ));
        self.scheduler_idle.notify_all();
        false
    }

    /// Counts the thread of a scan that was given up out of those that
    /// are left behind, because it has come back or is gone, and says
    /// how many still are.
    fn one_fewer_left_behind(&self) -> String {
        let left = self
            .left_behind
            .fetch_sub(1, Ordering::SeqCst)
            .saturating_sub(1);
        match left {
            0 => "No thread of a scan that was given up is left behind".to_owned(),
            1 => "1 thread of a scan that was given up is still left behind".to_owned(),
            more => format!("{more} threads of scans that were given up are still left behind"),
        }
    }

    /// Runs one scan on a schedule, from the line about its start in
    /// the history to the line about its end in the service's notes.
    ///
    /// Returns `false` if the scan was given up while this ran
    /// ([`watch_the_scan_that_runs`](Self::watch_the_scan_that_runs)):
    /// then the thread that this is called on was left behind, and has
    /// changed nothing since.
    #[allow(clippy::too_many_lines)]
    fn run_scheduled(&self, next: Next<'_>) -> bool {
        let Next {
            schedule,
            moment,
            again,
            started,
            job,
            run,
        } = next;
        let number = job.number();
        let id = schedule.id;
        let nobody = nobody();
        let cancel = job.cancel_token();
        // The settings as they are now, for the whole of this scan, as
        // for a caller's. And whoever holds a file or a folder is given
        // longer to let go of it than in a scan that somebody waits
        // for.
        let settings = self.settings_in_force();
        // Which of the service's ways to ask about a signature this
        // scan goes, if the service has two.
        let ours = self.scanner_under(settings);
        let mut options = ours.options().clone();
        if !settings.archives {
            options.archives.enabled = false;
        }
        let second_try = self.config.scheduled_second_try;
        let scanner = ours.with_options(options).trying_again_after(second_try);
        // What it is to scan. The drives that "everything" means are
        // found anew for each scan.
        let places: Result<Vec<Place>, String> = match &schedule.what {
            What::Folders(folders) => Ok(folders.iter().map(schedules::Folder::place).collect()),
            What::Everything => self.system.drives().map_err(|error| {
                format!("the system did not say which drives this computer has: {error}")
            }),
        };
        let (places, no_places) = match places {
            // A scan of nothing must not read as a scan that found
            // nothing.
            Ok(places) if places.is_empty() => (
                places,
                Some(match &schedule.what {
                    What::Everything => "this computer has no drive that \"everything\" means: \
                                         no volume with a drive letter on a disk that is built \
                                         in"
                    .to_owned(),
                    What::Folders(_) => "the schedule names no folder".to_owned(),
                }),
            ),
            Ok(places) => (places, None),
            Err(why) => (Vec::new(), Some(why)),
        };
        cancel.step();
        let written: Vec<String> = places
            .iter()
            .map(|place| self.system.written(place))
            .collect();
        cancel.step();
        // The folders that scans leave out, as they are now: as for a
        // caller's scan.
        let (list, held) = self.left_out_now();
        let leave_out = held.places();
        let resting = held.resting as u64;
        cancel.step();
        // So far the thread has asked and read, each of which can wait
        // in the system. From here it writes: what the look at the list
        // found, and that the scan has started. If a look gave the scan
        // up meanwhile, it writes nothing.
        if !run.takes(phase::PREPARING, phase::WRITING) {
            return self.came_back_given_up(number);
        }
        let mut taken_out = self.take_out(&list, &held.over, &format!("scan {number} started"));
        // The line about its start is in the history, and on the disk,
        // before the scan begins.
        let asked_for = ScanStart {
            asked: Asked::Schedule,
            read_as: ReadAs::Service,
            archives: scanner.options().archives.unpacks(),
            roots: written
                .iter()
                .map(|place| exclusions::shown(place))
                .collect(),
            roots_more: 0,
            schedule: Some(id),
        };
        match self.history.started(number, &now(), &nobody, &asked_for) {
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
        let mut in_history = OwnHistory {
            in_history: InHistory {
                server: self,
                number,
                who: &nobody,
                ended: false,
            },
            run: &run,
        };
        (self.log)(&format!(
            "scan {number}: started by schedule {id} for {moment}{}, {}, with the service's \
             own rights{}{}{}",
            again.map_or_else(String::new, |why| format!(
                " once more ({})",
                again_in_words(why)
            )),
            match (&schedule.what, places.len()) {
                (What::Everything, 1) => "everything: 1 drive".to_owned(),
                (What::Everything, drives) => format!("everything: {drives} drives"),
                (What::Folders(_), 1) => "1 place".to_owned(),
                (What::Folders(_), named) => format!("{named} places"),
            },
            if scanner.options().archives.unpacks() {
                ""
            } else {
                ", archives not unpacked"
            },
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
        // Written. From here until it has come back, a look may give
        // the scan up.
        run.phase.store(phase::RUNNING, Ordering::SeqCst);

        // Each place by itself.
        let Tried {
            opened,
            not_opened: mut not_scanned,
        } = self.open_the_places(&places, second_try, cancel);
        run.so_far().places_not_scanned = not_scanned.len() as u64;
        // Opening can wait in the system for as long as reading can.
        // If the scan was given up meanwhile, its end is written, and
        // this thread says nothing more about its places.
        if run.is_given_up() {
            in_history.ended = true;
            return self.came_back_given_up(number);
        }
        // A place that lies in another place of the same schedule is
        // scanned with that one, if that one was opened. It was opened
        // all the same: a place that is not there is said, wherever it
        // lies.
        let covered: Vec<usize> = opened
            .iter()
            .map(|(index, _)| *index)
            .filter(|&inner| {
                opened
                    .iter()
                    .any(|(outer, _)| lies_in(&places[inner], &places[*outer]))
            })
            .collect();
        let mut starts = Vec::new();
        for (index, open) in opened {
            if covered.contains(&index) {
                (self.log)(&printable(
                    &format!(
                        "scan {number}: {} lies in another place that schedule {id} names, \
                         and is scanned with that one",
                        written[index]
                    ),
                    SAID_CHARS,
                ));
                continue;
            }
            starts.push(Start::Folder {
                open,
                shown: PathBuf::from(&written[index]),
            });
        }
        for (index, why) in &not_scanned {
            (self.log)(&printable(
                &format!(
                    "scan {number}: a place of schedule {id} was not scanned: {}: {why}",
                    written[*index]
                ),
                SAID_CHARS,
            ));
        }
        if let Some(why) = &no_places {
            (self.log)(&printable(
                &format!("scan {number}: nothing of schedule {id} was scanned: {why}"),
                SAID_CHARS,
            ));
        }

        // The scan itself, on what is open, with the service's own
        // rights and by no name.
        let tree: &dyn Tree = &*self.system;
        let where_files_are: &dyn Places = &*self.system;
        let outcome = if starts.is_empty() {
            None
        } else {
            Some(scanner.scan_open_folders_as(
                starts,
                tree,
                &mut Counting(&run),
                cancel,
                Whose::Own,
                (!leave_out.is_empty()).then_some(LeaveOut {
                    folders: &leave_out,
                    places: where_files_are,
                }),
                DEEPEST,
            ))
        };
        // The folders of the list once more, now that it has read what
        // it reads. They are asked about while a look may still give
        // the scan up: it is the system that is asked, about folders,
        // and such a call can wait as long as one of the scan's own.
        // Nothing is changed by the asking.
        let list_at_the_end = match &outcome {
            Some(Ok(_)) => self.list_at_the_end(&list, &held),
            _ => None,
        };
        // It has come back. From here its thread writes how it ended,
        // unless a look gave it up while it was away: then the look
        // wrote that, and nothing of this scan is used.
        if !run.takes(phase::RUNNING, phase::ENDING) {
            in_history.ended = true;
            return self.came_back_given_up(number);
        }
        let stopped = cancel.is_cancelled();
        // What is over leaves the list, now that the scan is this
        // thread's to end.
        let moved =
            self.settle_the_list_after(number, &list, &held, list_at_the_end, &mut taken_out);

        // How it ended: for the history, and for the service's notes.
        let places_not_scanned = not_scanned.len() as u64;
        let named: Vec<NotScanned> = std::mem::take(&mut not_scanned)
            .into_iter()
            .map(|(index, why)| NotScanned {
                place: exclusions::shown(&written[index]),
                why: printable(&why, SAID_CHARS),
            })
            .collect();
        let (how, in_the_notes, mut end) = match &outcome {
            Some(Ok(report)) if report.cancelled => (
                history::How::Stopped,
                if self.is_stopping() {
                    schedules::How::WithTheService
                } else {
                    schedules::How::Stopped
                },
                as_an_end(report, resting),
            ),
            Some(Ok(report)) => (
                history::How::Finished,
                schedules::How::Finished,
                as_an_end(report, resting),
            ),
            Some(Err(error)) => (
                history::How::Failed,
                schedules::How::Failed,
                nothing_ran(&chain(error)),
            ),
            // Nothing could be opened: it ran to its end, and nothing
            // was scanned.
            None if stopped => (
                history::How::Stopped,
                if self.is_stopping() {
                    schedules::How::WithTheService
                } else {
                    schedules::How::Stopped
                },
                nothing_ran("it was stopped before anything was scanned"),
            ),
            None => (
                match &no_places {
                    Some(_) => history::How::Failed,
                    None => history::How::Finished,
                },
                match &no_places {
                    Some(_) => schedules::How::Failed,
                    None => schedules::How::Finished,
                },
                match &no_places {
                    Some(why) => nothing_ran(why),
                    None => ScanEnd {
                        why: None,
                        ..nothing_ran("")
                    },
                },
            ),
        };
        end.places_not_scanned = places_not_scanned;
        end.not_scanned = named;
        end.list_taken_out = taken_out;
        if let Some(Ok(report)) = &outcome {
            end.passed_over = passed_over(report);
        }
        // A scan that read no file because it could open no place, or
        // because all of it was left out or passed over, has an end and
        // has not come to it like one that read something.
        let nothing_scanned = !matches!(outcome, Some(Ok(_))) || end.nothing_was_scanned();
        // The line about its end in the history, while the scan still
        // has its place.
        in_history.end(how, &end);

        match &outcome {
            Some(Ok(report)) => {
                (self.log)(&format!(
                    "scan {number}: {}, {} files, {} detected, {:.2} s{}{}{}{}",
                    if how == history::How::Stopped {
                        "stopped"
                    } else {
                        "finished"
                    },
                    report.stats.files_scanned,
                    report.stats.detections,
                    report.duration.as_secs_f64(),
                    left_out_in_words(report),
                    resting_in_words(resting),
                    passed_over_in_words(&end.passed_over),
                    places_in_words(places_not_scanned, places.len(), id),
                ));
                self.say_what_moved(number, &moved);
                self.say_what_was_not_told(number, report);
                if let Some(said) = signatures_in_words(report) {
                    (self.log)(&printable(
                        &format!("scan {number}: {said}"),
                        SIGNATURES_SAID_CHARS,
                    ));
                }
            }
            Some(Err(_)) => (self.log)(&printable(
                &format!(
                    "scan {number}: not run: {}",
                    end.why.as_deref().unwrap_or("no reason was given")
                ),
                SAID_CHARS,
            )),
            None => (self.log)(&printable(
                &format!(
                    "scan {number}: nothing was scanned{}{}",
                    end.why
                        .as_deref()
                        .map(|why| format!(": {why}"))
                        .unwrap_or_default(),
                    places_in_words(places_not_scanned, places.len(), id),
                ),
                SAID_CHARS,
            )),
        }
        // How many searches for a file's package ended before they came
        // to one: the way's count, which is this scan's, since no other
        // scan goes that way and one such scan runs at a time. The
        // thread of a scan that was given up, coming back meanwhile,
        // can add one of its own: see `ByWhereItIs::take_ended`.
        if let Some(way) = &self.way {
            let (ended, not_written) = way.take_ended();
            if ended > 0 {
                (self.log)(&format!(
                    "scan {number}: for {ended} {} the search for the file's package ended \
                     before it came to one, and a finding in such a file was not held against \
                     a package{}",
                    if ended == 1 { "file" } else { "files" },
                    match not_written {
                        0 => String::new(),
                        1 => "; why is in the lines above, but for 1 of them".to_owned(),
                        more => format!("; why is in the lines above, but for {more} of them"),
                    }
                ));
            }
        }

        // And the line about its end in the service's notes, if they
        // still are about this scan: a schedule that was taken back
        // while its scan ran leaves nothing there.
        let at = self.clock.look().map_or_else(
            || {
                OffsetDateTime::now_utc()
                    .replace_nanosecond(0)
                    .unwrap_or_else(|_| OffsetDateTime::now_utc())
            },
            |reading| reading.utc,
        );
        {
            let mut kept = self.kept();
            let end = End {
                at,
                how: in_the_notes,
                not_scanned: u32::try_from(places_not_scanned).unwrap_or(u32::MAX),
                nothing_scanned,
            };
            let ended = kept
                .served
                .get()
                .of(id)
                .and_then(|remembered| remembered.with_its_end(started, end.clone()));
            match ended {
                Some(ended) => {
                    if let Err(why) = self.remember(&mut kept, ended) {
                        // Kept, and written with the next thing that
                        // is written about this schedule, or at a
                        // later look at the clock.
                        kept.ends_kept.retain(|kept| kept.id != id);
                        kept.ends_kept.push(KeptEnd {
                            id,
                            scan: number,
                            started,
                            end,
                        });
                        (self.log)(&printable(
                            &format!(
                                "scan {number}: its end could not be written to the service's \
                                 notes on its schedules ({why}). It is kept, and written at a \
                                 later look at the clock; if the service ends before that, \
                                 the scan reads as one without an end"
                            ),
                            SAID_CHARS,
                        ));
                    }
                }
                None => (self.log)(&format!(
                    "scan {number}: schedule {id} was taken back, or set anew, while its scan \
                     ran: nothing of this scan is in the service's notes"
                )),
            }
        }
        // The scan has ended: its place is free for the next one.
        drop(job);
        true
    }

    /// The watch over the scan on a schedule that runs: what a look at
    /// the clock does about it while it runs.
    ///
    /// A look that finds the scan's count of steps where the look
    /// before left it counts one, and a look that finds it moved
    /// begins the count anew. Looks are counted, and not the time
    /// between them: after a sleep of the computer one look has been
    /// made, however long the sleep was. After [`WATCH_LOOKS`] in a
    /// row the scan is given up
    /// ([`give_up`](Self::give_up)).
    fn watch_the_scan_that_runs(&self, scheduler: &mut Scheduler, reading: &clock::Reading) {
        let Some(run) = scheduler.running.clone() else {
            return;
        };
        // The first look at a scan has no look before it to compare
        // with, whatever the scan has done by then. This is the one
        // place where the count begins anew.
        let steps = run.cancel.steps();
        if scheduler.steps_seen != Some(steps) {
            scheduler.steps_seen = Some(steps);
            scheduler.looks_without_a_step = 0;
            return;
        }
        scheduler.looks_without_a_step += 1;
        if scheduler.looks_without_a_step < WATCH_LOOKS {
            return;
        }
        // The word by which the look and the scan's thread settle
        // whose the scan is. If the thread has it, it writes what the
        // scan has come to: it has come back, or was never away, and
        // the scan is not given up by this look.
        if !run.takes(phase::RUNNING, phase::GIVEN_UP)
            && !run.takes(phase::PREPARING, phase::GIVEN_UP)
        {
            return;
        }
        self.give_up(scheduler, &run, reading);
    }

    /// Gives up a scan on a schedule that did not move, for the look
    /// that has just taken it from its thread.
    ///
    /// Its threads are told to stop. Its end is written to the history,
    /// with what it had come to and the files that its threads were at,
    /// and to the service's notes, as a scan that was given up: that
    /// is an end, and does not count towards a rest. Its place is free,
    /// and the next look starts what is due. Nothing reaches into the
    /// call that its thread waits in: the thread is left behind until
    /// it comes back or the service ends, and holds nothing that
    /// anybody else needs.
    fn give_up(&self, scheduler: &mut Scheduler, run: &Run, reading: &clock::Reading) {
        let (number, id) = (run.number, run.id);
        // Told to stop, and out of the registry of scans: no caller is
        // shown it as a scan that runs, and the end of the service
        // does not wait for it.
        self.jobs.give_up_scheduled(number);
        let left_behind = self.left_behind.fetch_add(1, Ordering::SeqCst) + 1;
        let at = run.cancel.at_work();
        let was_at = match at.as_slice() {
            [] => "It was at no file when it stopped moving".to_owned(),
            files => format!(
                "It was at {}{}",
                files
                    .iter()
                    .take(AT_WORK_NAMED)
                    .map(|path| exclusions::shown(&path.to_string_lossy()))
                    .collect::<Vec<_>>()
                    .join(", "),
                match files.len().saturating_sub(AT_WORK_NAMED) {
                    0 => String::new(),
                    more => format!(" and {more} more"),
                }
            ),
        };
        let why = format!(
            "it was given up: {WATCH_LOOKS} looks at the clock in a row, a minute apart, \
             found that it had not moved. {was_at}"
        );

        // The line about its end in the history.
        let (files, detected, places_not_scanned) = {
            let so_far = run.so_far();
            let end = ScanEnd {
                files: so_far.files,
                detected: so_far.detected,
                found: so_far.found.clone(),
                found_more: so_far.detected.saturating_sub(so_far.found.len() as u64),
                places_not_scanned: so_far.places_not_scanned,
                ..nothing_ran(&why)
            };
            let nobody = nobody();
            InHistory {
                server: self,
                number,
                who: &nobody,
                ended: false,
            }
            .end(history::How::Failed, &end);
            (so_far.files, so_far.detected, so_far.places_not_scanned)
        };
        (self.log)(&printable(
            &format!(
                "scan {number}: given up as a scan that does not move: {WATCH_LOOKS} looks at \
                 the clock in a row found it where the look before had left it. Its threads \
                 were told to stop. It had read {files} {} and reported {detected}. {was_at}",
                if files == 1 { "file" } else { "files" }
            ),
            SAID_CHARS,
        ));

        // And in the service's notes, if they still are about it.
        {
            let mut kept = self.kept();
            let end = End {
                at: reading.utc,
                how: schedules::How::GivenUp,
                not_scanned: u32::try_from(places_not_scanned).unwrap_or(u32::MAX),
                nothing_scanned: files == 0,
            };
            let ended = kept
                .remembered(id)
                .and_then(|remembered| remembered.with_its_end(run.started, end.clone()));
            if let Some(ended) = ended
                && let Err(why) = self.remember(&mut kept, ended)
            {
                kept.ends_kept.retain(|kept| kept.id != id);
                kept.ends_kept.push(KeptEnd {
                    id,
                    scan: number,
                    started: run.started,
                    end,
                });
                (self.log)(&printable(
                    &format!(
                        "scan {number}: its end could not be written to the service's notes \
                         on its schedules ({why}). It is kept, and written at a later look at \
                         the clock"
                    ),
                    SAID_CHARS,
                ));
            }
        }

        // The scan is nobody's any more, and the next look starts what
        // is due on a thread of its own.
        scheduler.running = None;
        scheduler.busy = false;
        self.running_schedule.store(0, Ordering::SeqCst);
        self.scheduler_idle.notify_all();
        (self.log)(&if left_behind >= LEFT_BEHIND_AT_MOST {
            format!(
                "schedules: {left_behind} scans that were given up have not come back, and \
                 each holds a thread of the service where it waits. No scan on a schedule \
                 starts until one of them comes back, or the service or the computer is \
                 started anew"
            )
        } else {
            format!(
                "schedules: the thread of scan {number} is left where it waits, until it \
                 comes back or the service ends. It holds no place among the scans, and \
                 what is due next has its turn"
            )
        });
    }

    /// How the scans of one schedule have gone, as every caller is
    /// told, from what the service remembers about it.
    pub(super) fn runs(&self, remembered: &Remembered) -> Runs {
        let running = self.running_schedule.load(Ordering::SeqCst) == remembered.id
            && remembered
                .last
                .as_ref()
                .is_some_and(|scan| scan.ended.is_none());
        Runs {
            served: remembered.moment.to_string(),
            running,
            last: remembered.last.as_ref().map(|scan| LastRun {
                started: in_utc(scan.started),
                ended: scan.ended.as_ref().map(|end| in_utc(end.at)),
                how: scan.ended.as_ref().map(|end| match end.how {
                    schedules::How::Finished => RunEnd::Finished,
                    schedules::How::Failed => RunEnd::Failed,
                    schedules::How::Stopped => RunEnd::Stopped,
                    schedules::How::GivenUp => RunEnd::GivenUp,
                    schedules::How::WithTheService => RunEnd::WithTheService,
                }),
                not_scanned: scan
                    .ended
                    .as_ref()
                    .map_or(0, |end| u64::from(end.not_scanned)),
                nothing_scanned: scan.ended.as_ref().is_some_and(|end| end.nothing_scanned),
            }),
            all_scanned: remembered.all_scanned.map(in_utc),
            rests_until: self
                .clock
                .look()
                .and_then(|reading| remembered.rests_at(reading.utc))
                .map(in_utc),
        }
    }

    /// How the scans of every schedule have gone, by the schedules'
    /// numbers: what `status` tells every caller.
    pub(super) fn runs_of_all(&self, kept: &Kept) -> Vec<ScheduleRuns> {
        kept.schedules
            .get()
            .schedules()
            .iter()
            .filter_map(|schedule| kept.remembered(schedule.id))
            .map(|remembered| ScheduleRuns {
                id: remembered.id,
                runs: self.runs(&remembered),
            })
            .collect()
    }

    /// What every caller is told where no scan on a schedule starts at
    /// all, a sentence if that is so and a schedule is set: the notes
    /// in which a scan's start is written down first cannot be used,
    /// or two such scans had no end within a day. Why the notes cannot
    /// be used is told to whoever looks after the computer, by what is
    /// said of their file.
    pub(super) fn none_starts_note(&self, kept: &Kept) -> Option<String> {
        if kept.schedules.get().schedules().is_empty() {
            return None;
        }
        if let Some(stopped_looking) = self.no_look_note() {
            return Some(stopped_looking);
        }
        match kept.served.standing() {
            Standing::Sound => {}
            // No schedule can be set at such a service.
            Standing::NotKept => return None,
            Standing::Unreadable(_) => {
                return Some(
                    "no scan on a schedule starts at present: the service could not read its \
                     notes on its schedules, in which the start of every such scan is \
                     written down first. It reads them again with every look at its clock"
                        .to_owned(),
                );
            }
            Standing::InTheWay(_) => {
                return Some(
                    "no scan on a schedule starts at present: a file is in the place of the \
                     service's notes on its schedules that the service can neither use nor \
                     put aside, and the start of every such scan is written down there \
                     first. The service tries to put it aside with every look at its clock"
                        .to_owned(),
                );
            }
            Standing::Newer(_) => {
                return Some(
                    "no scan on a schedule starts: the service's notes on its schedules were \
                     written by a newer Warden, and this one does not write over them"
                        .to_owned(),
                );
            }
        }
        let left_behind = self.left_behind.load(Ordering::SeqCst);
        if left_behind >= LEFT_BEHIND_AT_MOST {
            return Some(format!(
                "no scan on a schedule starts at present: {left_behind} such scans were given \
                 up as scans that did not move, and have not come back from where they wait. \
                 Scans start again when one of them comes back, or when the service or \
                 the computer is started anew"
            ));
        }
        let until = kept.served.get().none_until(self.clock.look()?.utc)?;
        Some(format!(
            "no scan on a schedule starts until {}: the service ended under two such scans \
             within a day",
            in_utc(until)
        ))
    }

    /// What every caller is told when the service has looked at its
    /// clock before and has not looked for longer than
    /// [`NO_LOOK_SAID_AFTER`]: nothing starts a scan on a schedule but
    /// a look, and a look that waits somewhere says nothing by itself.
    /// A service that nothing has ever made look says nothing here.
    ///
    /// The service cannot tell a look that waits from a computer that
    /// slept. Where the count of time goes on while a computer sleeps,
    /// a caller who asks in the minute after it has woken is told this
    /// though nothing is wrong, so the sentence says how to tell the
    /// two apart: by asking again a minute later.
    fn no_look_note(&self) -> Option<String> {
        let last = (*self
            .last_look
            .lock()
            .unwrap_or_else(PoisonError::into_inner))?;
        let since = self.clock.look()?.steady.saturating_sub(last);
        (since > NO_LOOK_SAID_AFTER).then(|| {
            format!(
                "no scan on a schedule starts at present: the service last looked at its \
                 clock {} minutes ago, and it is to look once a minute. If the computer has \
                 just woken from sleep, the next look comes within a minute; if this is \
                 still said after that, the service's looks have stopped",
                since.as_secs() / 60
            )
        })
    }

    /// What a caller who looks after the computer is told about ends
    /// of scans that are not in the service's notes yet.
    pub(super) fn ends_kept_note(kept: &Kept) -> Option<String> {
        let scans: Vec<String> = kept
            .ends_kept
            .iter()
            .map(|end| end.scan.to_string())
            .collect();
        let (the_end, is) = match scans.as_slice() {
            [] => return None,
            [one] => (format!("the end of scan {one}"), "is"),
            many => (format!("the ends of scans {}", many.join(", ")), "are"),
        };
        Some(format!(
            "{the_end} could not be written to the service's notes on its schedules, and \
             {is} written at a later look at the clock. If the service ends before that, \
             such a scan reads as one without an end"
        ))
    }

    /// What every caller is told about scans that were due and did not
    /// start, a sentence if there is something to tell.
    pub(super) fn not_started_note(&self) -> Option<String> {
        match self.not_started.load(Ordering::SeqCst) {
            0 => None,
            times => Some(format!(
                "{times} {} a scan that was due on a schedule did not start since the service \
                 started: that it starts could not be written down. The service's log says \
                 why",
                if times == 1 { "time" } else { "times" }
            )),
        }
    }
}

/// How many places of a schedule a scan did not scan, in the words of a
/// line of the log: nothing, if it scanned them all.
fn places_in_words(not_scanned: u64, of: usize, schedule: u64) -> String {
    match not_scanned {
        0 => String::new(),
        _ => format!(
            "; {not_scanned} of the {of} {} of schedule {schedule} {} not scanned",
            if of == 1 { "place" } else { "places" },
            if not_scanned == 1 { "was" } else { "were" }
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::Path;
    use std::sync::Mutex;

    use warden_engine::{NoObserver, Scanner, Skipped};

    use super::*;
    use crate::places;
    use crate::server::Config;

    fn place(volume: &str, names: &[&str]) -> Place {
        Place {
            volume: volume.to_owned(),
            names: names.iter().map(|&name| name.to_owned()).collect(),
        }
    }

    #[test]
    fn a_place_lies_in_another_if_it_is_below_it_on_the_same_volume() {
        let outer = place("v", &["a", "b"]);
        assert!(lies_in(&place("v", &["a", "b", "c"]), &outer));
        assert!(lies_in(&place("v", &["a", "b", "c", "d"]), &outer));
        // Not the place itself, not one beside it, not one above it,
        // and not the same names on another volume.
        assert!(!lies_in(&outer, &outer));
        assert!(!lies_in(&place("v", &["a", "bc", "c"]), &outer));
        assert!(!lies_in(&place("v", &["a"]), &outer));
        assert!(!lies_in(&place("w", &["a", "b", "c"]), &outer));
        // Everything on a volume lies in its top.
        assert!(lies_in(&place("v", &["a"]), &place("v", &[])));
        assert!(!lies_in(&place("v", &[]), &place("v", &[])));
    }

    #[test]
    fn why_a_place_was_not_opened_is_said_in_words() {
        assert_eq!(why_not(&NotOpened::NotThere), "nothing is there");
        assert_eq!(
            why_not(&NotOpened::NoVolume),
            "the drive that it is on is not there"
        );
        assert_eq!(
            why_not(&NotOpened::NoFolder("a link")),
            "there is a link at its place, and no folder"
        );
        assert_eq!(
            why_not(&NotOpened::Failed(io::Error::other("the system's words"))),
            "the system's words"
        );
        assert_eq!(
            why_not(&places::a_link_on_the_way(2, 5)),
            "there is a link on the way to it, at name 2 of 5 from the top, and the service \
             does not go through a link to see what is behind it"
        );
    }

    #[test]
    fn why_a_wait_began_is_said_in_words() {
        assert_eq!(
            began_in_words(Began::Started),
            "schedules: the service has just looked at its clock for the first time, and does \
             nothing about a schedule for 3 minutes"
        );
        assert_eq!(
            began_in_words(Began::LookedLate(Duration::from_secs(7200))),
            "schedules: this look at the clock comes 7200 s after the one before it, as after \
             a sleep of the computer; nothing is done about a schedule for 3 minutes"
        );
        assert_eq!(
            began_in_words(Began::ClockMoved(90)),
            "schedules: the clock was set forward by 90 s between two looks at it; nothing is \
             done about a schedule for 3 minutes"
        );
        assert_eq!(
            began_in_words(Began::ClockMoved(-86_400)),
            "schedules: the clock was set back by 86400 s between two looks at it; nothing is \
             done about a schedule for 3 minutes"
        );
    }

    /// A report as a scan of an empty folder makes one, with `skipped`
    /// in it and counted as a scan counts.
    fn a_report_with(skipped: &[(&str, bool, SkipReason)]) -> ScanReport {
        let dir = tempfile::tempdir().unwrap();
        let mut report = Scanner::builder()
            .build()
            .scan(
                &[dir.path().to_path_buf()],
                &mut NoObserver,
                &CancelToken::new(),
            )
            .unwrap();
        for &(path, folder, reason) in skipped {
            report.skipped.push(Skipped {
                path: Path::new(path).to_path_buf(),
                folder,
                reason,
                detail: String::new(),
            });
            *report.stats.skipped_by_reason.entry(reason).or_insert(0) += 1;
            if folder && reason == SkipReason::InUse {
                report.stats.folders_held += 1;
            }
        }
        report
    }

    #[test]
    fn what_the_signature_check_said_is_counted_by_reason_with_the_first_of_each() {
        use warden_engine::Verdict;

        // A scan that asked about no file says nothing of the check.
        let mut report = a_report_with(&[]);
        assert_eq!(signatures_in_words(&report), None);

        let reported = |path: &str, trust: Option<TrustAnswer>| Detection {
            path: PathBuf::from(path),
            size: 0,
            sha256: String::new(),
            verdict: Verdict::Malicious,
            trust,
            findings: Vec::new(),
            findings_omitted: 0,
        };
        let not = |reason: &'static str, detail: &str| {
            Some(TrustAnswer::NotTrusted {
                reason: reason.into(),
                detail: detail.to_owned(),
            })
        };

        // Every file that it was asked about was vouched for.
        report.stats.trust_checks = 1;
        report.stats.files_trusted = 1;
        assert_eq!(
            signatures_in_words(&report).as_deref(),
            Some("the check of who signed a file was asked about 1 file and vouched for 1")
        );

        // The reason of the most files first, and two of as many by
        // their words; of each the first in the report. A file that
        // nobody was asked about and one that is reported though it
        // was vouched for are no file that the check did not vouch
        // for.
        report.stats.trust_checks = 6;
        report.detections = vec![
            reported("/a/1", not("revocation_unknown", "signed for A")),
            reported("/a/2", not("invalid", "not in the list")),
            reported("/a/3", not("revocation_unknown", "signed for C")),
            reported("/a/4", None),
            reported(
                "/a/5",
                Some(TrustAnswer::Trusted {
                    publisher: "Somebody".to_owned(),
                    route: "embedded".into(),
                    detail: "signed".to_owned(),
                }),
            ),
            reported("/a/6", not("invalid", "does not cover itself")),
            reported("/a/7", not("no_signature", "none was found")),
        ];
        assert_eq!(
            signatures_in_words(&report).as_deref(),
            Some(
                "the check of who signed a file was asked about 6 files and vouched for 1. Why \
                 not, for those that are reported: 2 invalid (the first: not in the list); 2 \
                 revocation_unknown (the first: signed for A); 1 no_signature (the first: none \
                 was found)"
            )
        );
        report
            .detections
            .push(reported("/a/8", not("revocation_unknown", "signed for D")));
        report.stats.trust_checks = 7;
        assert!(
            signatures_in_words(&report)
                .unwrap()
                .contains("reported: 3 revocation_unknown (the first: signed for A); 2 invalid (")
        );

        // What the check said of a file can have a name in it that
        // somebody else wrote: it is cut, and nothing in it moves a
        // line of the log.
        report.detections = vec![reported(
            "/a/1",
            not(
                "not_listed",
                &format!("signed for a\nb{}", "x".repeat(SIGNATURE_SAID_CHARS)),
            ),
        )];
        report.stats.trust_checks = 1;
        report.stats.files_trusted = 0;
        assert_eq!(
            signatures_in_words(&report).unwrap(),
            format!(
                "the check of who signed a file was asked about 1 file and vouched for 0. Why \
                 not, for those that are reported: 1 not_listed (the first: signed for \
                 a\u{fffd}b{}...)",
                "x".repeat(SIGNATURE_SAID_CHARS - "signed for a b".len())
            )
        );
    }

    #[test]
    fn what_a_scan_passed_over_is_counted_by_kind_with_a_path_or_two() {
        assert!(passed_over(&a_report_with(&[])).is_empty());
        assert_eq!(passed_over_in_words(&[]), "");
        // What is no kind of this: a file that was refused, one that is
        // gone, and a file whose content is not on this disk, which
        // every scan passes over.
        assert!(
            passed_over(&a_report_with(&[
                ("/a/refused", false, SkipReason::AccessDenied),
                ("/a/gone", false, SkipReason::NotFound),
                ("/a/elsewhere", false, SkipReason::CloudPlaceholder),
            ]))
            .is_empty()
        );

        let report = a_report_with(&[
            ("/a/deep", true, SkipReason::TooDeep),
            ("/a/held 1", false, SkipReason::HeldBack),
            ("/a/held 2", false, SkipReason::HeldBack),
            ("/a/held 3", false, SkipReason::HeldBack),
            ("/a/folder in use", true, SkipReason::InUse),
            ("/a/file in use 1", false, SkipReason::InUse),
            ("/a/file in use 2", false, SkipReason::InUse),
            ("/a/cloud folder", true, SkipReason::CloudPlaceholder),
            ("/a/cloud file", false, SkipReason::CloudPlaceholder),
            ("/a/image of a disk", false, SkipReason::TooLargeToRead),
        ]);
        let kinds = passed_over(&report);
        let said: Vec<(&str, bool, u64, Vec<&str>)> = kinds
            .iter()
            .map(|kind| {
                (
                    kind.why.as_str(),
                    kind.folders,
                    kind.count,
                    kind.paths.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                ("too_deep", true, 1, vec!["/a/deep"]),
                // Three of them, and the first two are named.
                ("held_back", false, 3, vec!["/a/held 1", "/a/held 2"]),
                // Folders and files that are in use are two kinds.
                ("in_use", true, 1, vec!["/a/folder in use"]),
                (
                    "in_use",
                    false,
                    2,
                    vec!["/a/file in use 1", "/a/file in use 2"]
                ),
                // Of what is not on this disk, the folders: a folder
                // hides whatever is in it.
                ("cloud_placeholder", true, 1, vec!["/a/cloud folder"]),
                // A file that is larger than a scan reads.
                ("too_large_to_read", false, 1, vec!["/a/image of a disk"]),
            ]
        );
        assert_eq!(
            passed_over_in_words(&kinds),
            ", passed over: 1 folder that lay too deep, 3 files that another program held \
             back, 1 folder that another program held, 2 files that are in use, 1 folder that \
             is not on this disk, 1 file that is larger than a scan reads"
        );
        // One of a kind is one, and many are many.
        let one = passed_over(&a_report_with(&[
            ("/a/held", false, SkipReason::HeldBack),
            ("/a/in use", false, SkipReason::InUse),
            ("/a/deep 1", true, SkipReason::TooDeep),
            ("/a/deep 2", true, SkipReason::TooDeep),
            ("/a/f1", true, SkipReason::InUse),
            ("/a/f2", true, SkipReason::InUse),
            ("/a/c1", true, SkipReason::CloudPlaceholder),
            ("/a/c2", true, SkipReason::CloudPlaceholder),
            ("/a/l1", false, SkipReason::TooLargeToRead),
            ("/a/l2", false, SkipReason::TooLargeToRead),
        ]));
        assert_eq!(
            passed_over_in_words(&one),
            ", passed over: 2 folders that lay too deep, 1 file that another program held \
             back, 2 folders that another program held, 1 file that is in use, 2 folders that \
             are not on this disk, 2 files that are larger than a scan reads"
        );
    }

    #[test]
    fn how_many_places_were_not_scanned_is_said_with_the_scans_end() {
        assert_eq!(places_in_words(0, 3, 7), "");
        assert_eq!(
            places_in_words(1, 1, 7),
            "; 1 of the 1 place of schedule 7 was not scanned"
        );
        assert_eq!(
            places_in_words(1, 3, 7),
            "; 1 of the 3 places of schedule 7 was not scanned"
        );
        assert_eq!(
            places_in_words(2, 3, 7),
            "; 2 of the 3 places of schedule 7 were not scanned"
        );
    }

    /// Nothing of the scheduler writes to notes that are not as they
    /// should be. A look finds that out before it writes, so this is
    /// the one place where the refusal itself can be seen: a file of
    /// the notes that is in the way is what it was after a write was
    /// asked for, and one that is as it should be is written.
    #[test]
    fn the_scheduler_does_not_write_over_notes_that_are_in_the_way() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("served.json");
        let server = |open_to_others: bool| {
            Server::new(
                Scanner::builder().build(),
                Config::default(),
                Box::new(|_| {}),
            )
            .keeping_closed_state_in(
                dir.path(),
                Arc::new(move |path: &Path| {
                    Ok(
                        if open_to_others
                            && path.file_name().is_some_and(|name| name == "served.json")
                        {
                            Err("the test says that others can write it".to_owned())
                        } else {
                            Ok(())
                        },
                    )
                }),
            )
        };
        let moment = Moment::new(2026, 12, 24, warden_ipc::TimeOfDay::new(3, 0).unwrap()).unwrap();
        let noted = Served::default().with(Remembered::served_up_to(1, moment), "0.1.0");
        // As they should be: written.
        {
            let sound = server(false);
            let mut kept = sound.kept();
            sound.write_the_notes(&mut kept, noted.clone()).unwrap();
        }
        let there = std::fs::read(&file).unwrap();
        // In the way, and not to be put aside: the last number for a
        // file that is put aside is taken.
        std::fs::write(
            dir.path().join(format!("served.json.broken-{}", u32::MAX)),
            "",
        )
        .unwrap();
        let in_the_way = server(true);
        let mut kept = in_the_way.kept();
        assert!(matches!(kept.served.standing(), Standing::InTheWay(_)));
        let other = noted.with(Remembered::served_up_to(2, moment), "0.1.0");
        assert_eq!(
            in_the_way.write_the_notes(&mut kept, other).unwrap_err(),
            "the service's notes on its schedules cannot be used as they stand"
        );
        assert_eq!(std::fs::read(&file).unwrap(), there);
        // And that was no write that failed: nothing is counted.
        assert_eq!(in_the_way.notes_not_written.load(Ordering::SeqCst), 0);
    }

    /// A fault that takes the scheduler's thread down does not leave
    /// the service as one in which a scan on a schedule runs for ever:
    /// whoever waits for the schedules is let go, the log says what
    /// happened, and the next look can start a thread again. A thread
    /// that ended in order says nothing.
    #[test]
    fn a_fault_in_the_schedulers_thread_does_not_leave_the_service_busy() {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let server = Server::new(
            Scanner::builder().build(),
            Config::default(),
            Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
        );
        server.scheduler().busy = true;
        server.running_schedule.store(4, Ordering::SeqCst);
        assert!(!server.wait_for_the_schedules(Duration::from_millis(50)));
        drop(Through {
            server: &server,
            in_order: false,
            run: None,
        });
        assert!(server.wait_for_the_schedules(Duration::from_millis(50)));
        assert_eq!(server.running_schedule.load(Ordering::SeqCst), 0);
        assert_eq!(
            *lines.lock().unwrap(),
            [
                "schedules: the thread that runs scans on a schedule was ended by a fault in the \
              service. The next look at the clock starts what is due"
            ]
        );

        // In order: nothing is touched, and nothing is said.
        server.scheduler().busy = true;
        drop(Through {
            server: &server,
            in_order: true,
            run: None,
        });
        assert!(server.scheduler().busy);
        assert_eq!(lines.lock().unwrap().len(), 1);

        // A fault in a thread whose scan was given up before: what the
        // looks keep is about another scan by then, and none of it is
        // touched. The thread is counted out of those left behind.
        let a_scan_at = |at: u8| {
            Arc::new(Run {
                id: 4,
                number: 9,
                started: OffsetDateTime::UNIX_EPOCH,
                cancel: CancelToken::new(),
                phase: AtomicU8::new(at),
                so_far: Mutex::default(),
            })
        };
        server.running_schedule.store(5, Ordering::SeqCst);
        server.left_behind.store(1, Ordering::SeqCst);
        drop(Through {
            server: &server,
            in_order: false,
            run: Some(a_scan_at(phase::GIVEN_UP)),
        });
        assert!(server.scheduler().busy);
        assert_eq!(server.running_schedule.load(Ordering::SeqCst), 5);
        assert_eq!(server.left_behind.load(Ordering::SeqCst), 0);
        assert_eq!(
            lines.lock().unwrap().last().unwrap(),
            "scan 9: it was given up, and its thread was ended by a fault in the service where \
             it waited. Nothing of it is used: its end is written, and it changes nothing. No \
             thread of a scan that was given up is left behind"
        );
        assert_eq!(lines.lock().unwrap().len(), 2);

        // A fault in a thread whose scan is still its own, wherever
        // the scan stands: the scheduler is set free as above, and the
        // thread has taken the scan on its way out, so that no look
        // gives it up after that.
        for at in [
            phase::PREPARING,
            phase::WRITING,
            phase::RUNNING,
            phase::ENDING,
        ] {
            let its_own = a_scan_at(at);
            server.scheduler().busy = true;
            drop(Through {
                server: &server,
                in_order: false,
                run: Some(Arc::clone(&its_own)),
            });
            assert!(!server.scheduler().busy, "{at}");
            assert_eq!(server.running_schedule.load(Ordering::SeqCst), 0, "{at}");
            assert!(!its_own.takes(phase::RUNNING, phase::GIVEN_UP), "{at}");
            assert!(!its_own.takes(phase::PREPARING, phase::GIVEN_UP), "{at}");
            assert!(!its_own.is_given_up(), "{at}");
        }
        assert_eq!(server.left_behind.load(Ordering::SeqCst), 0);
    }
}
