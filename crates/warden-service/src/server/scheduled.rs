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
//! [`schedules`]: crate::schedules

use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use warden_engine::text::printable;
use warden_engine::{CancelToken, LeaveOut, NoObserver, ScanReport, SkipReason, Start, Whose};
use warden_ipc::{
    Asked, LastRun, NotScanned, PassedOver, ReadAs, RunEnd, Runs, ScanEnd, ScanStart, ScheduleRuns,
};

use super::{
    InHistory, Kept, SAID_CHARS, SERVICE_VERSION, Server, as_an_end, chain, is_a_power_of_ten,
    left_out_in_words, nothing_ran, now, resting_in_words,
};
use crate::clock::{self, Began, NotLocal, Wait};
use crate::exclusions;
use crate::history::{self, PASSED_OVER_NAMED};
use crate::jobs::Job;
use crate::places::{DEEPEST, NotOpened, Place, Places, Tree};
use crate::schedules::{self, Due, End, Moment, Remembered, Schedule, What};
use crate::who::Identity;

/// How long after its first try a scan on a schedule tries what another
/// program holds once more: a place of its schedule, and a folder or a
/// file in one. Nobody waits for such a scan, so whoever holds
/// something for an honest reason is given longer to let go than in a
/// scan that a caller waits for.
pub const SECOND_TRY: Duration = Duration::from_secs(2);

/// How often a program that runs the service looks at the clock.
pub const LOOK_EVERY: Duration = Duration::from_secs(60);

/// How often the folders that scans leave out are looked at without a
/// scan: an entry whose folder is gone leaves the list within this
/// time, also on a computer on which no scan runs for days. The look
/// opens every folder of the list, so a disk that sleeps and has one
/// on it is woken as often.
pub const LIST_EVERY: Duration = Duration::from_secs(60 * 60);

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
}

/// A scan on a schedule that is about to run: its start is in the
/// service's notes, and it has its number.
struct Next<'a> {
    schedule: Schedule,
    moment: Moment,
    /// When it started, as the notes have it: what its end is written
    /// to.
    started: OffsetDateTime,
    job: Job<'a>,
}

/// The thread that runs what is due, for as long as it does. If it
/// ends in any other way than by finding nothing more to start, which
/// is to say by a fault, this says that it has ended.
struct Through<'a> {
    server: &'a Server,
    in_order: bool,
}

impl Drop for Through<'_> {
    fn drop(&mut self) {
        if self.in_order {
            return;
        }
        self.server.scheduler().busy = false;
        self.server.running_schedule.store(0, Ordering::SeqCst);
        self.server.scheduler_idle.notify_all();
        (self.server.log)(
            "schedules: the thread that runs scans on a schedule was ended by a fault in the \
             service. The next look at the clock starts what is due",
        );
    }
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
/// program held back, folders and files that are in use, and folders
/// whose content is not on this disk. Each with its number and the
/// first path or two.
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
        if waiting || !any {
            return list_is_due;
        }
        if scheduler.busy {
            // One scan on a schedule at a time. Whatever else is due
            // has its turn when the thread that runs is through.
            self.served_by_the_scan_that_runs(reading);
            return list_is_due;
        }
        if self.first_due(&mut self.kept(), reading).is_none() {
            return list_is_due;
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
    /// they had about its schedule.
    ///
    /// # Errors
    ///
    /// If the notes could not be written, with why. It is counted, and
    /// the log says it the first time, the tenth, the hundredth: a look
    /// comes once a minute.
    fn remember(&self, kept: &mut Kept, one: Remembered) -> Result<(), String> {
        let after = kept.served.get().with(one, SERVICE_VERSION);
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

    /// The first schedule, in the order of their numbers, that is due
    /// at `reading`: with its moment, and with what is remembered about
    /// it. Nothing is started by this.
    ///
    /// On the way, what a look does about a schedule that is not due:
    /// one about which nothing is remembered counts as served up to
    /// now, and one whose served moment a wrong clock left far ahead
    /// counts as served up to the last moment before now. Both are
    /// written to the notes, and the log says so.
    fn first_due(
        &self,
        kept: &mut Kept,
        reading: &clock::Reading,
    ) -> Option<(Schedule, Moment, Remembered)> {
        let set = kept.schedules.get().schedules().to_vec();
        for schedule in set {
            let id = schedule.id;
            let Some(reached) = schedules::last_reached(schedule.days, schedule.at, reading.local)
            else {
                continue;
            };
            let Some(remembered) = kept.served.get().of(id).cloned() else {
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
            match schedules::due(schedule.days, schedule.at, remembered.moment, reading.local) {
                Due::Nothing => {}
                Due::ServedByAWrongClock(reached) => {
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
                Due::Moment(moment) => return Some((schedule, moment, remembered)),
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
        let Some(remembered) = kept.served.get().of(id).cloned() else {
            return;
        };
        // Only for as long as the notes have its scan as one without
        // an end: its end is written under the same lock.
        if !remembered
            .last
            .as_ref()
            .is_some_and(|scan| scan.ended.is_none())
        {
            return;
        }
        if let Due::Moment(moment) =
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
        };
        loop {
            let next = {
                let mut scheduler = self.scheduler();
                let Some(next) = self.next_to_start(&scheduler) else {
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
            self.run_scheduled(next);
            self.running_schedule.store(0, Ordering::SeqCst);
        }
    }

    /// The next scan on a schedule, started as far as the notes and the
    /// registry of scans go: its start is written down, and it has its
    /// number. `None` if nothing is due, if the service is stopping, if
    /// the wait runs, or if the start could not be written down.
    fn next_to_start(&self, scheduler: &Scheduler) -> Option<Next<'_>> {
        if self.is_stopping() {
            return None;
        }
        let reading = self.clock.look()?;
        if scheduler.wait.runs(&reading) {
            return None;
        }
        // The choice and the line about the start under one lock: a
        // schedule that is taken back in between is not started.
        let (schedule, moment, started) = {
            let mut kept = self.kept();
            let (schedule, moment, remembered) = self.first_due(&mut kept, &reading)?;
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
            (schedule, moment, started)
        };
        // A place of its own beside the callers': see
        // `Jobs::start_scheduled`. A service on its way out starts
        // none. What the notes say then is a scan without an end, which
        // is what it is.
        let job = self.jobs.start_scheduled("").ok()?;
        self.running_schedule.store(schedule.id, Ordering::SeqCst);
        Some(Next {
            schedule,
            moment,
            started,
            job,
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

    /// Runs one scan on a schedule, from the line about its start in
    /// the history to the line about its end in the service's notes.
    #[allow(clippy::too_many_lines)]
    fn run_scheduled(&self, next: Next<'_>) {
        let Next {
            schedule,
            moment,
            started,
            job,
        } = next;
        let number = job.number();
        let id = schedule.id;
        let nobody = nobody();
        // The settings as they are now, for the whole of this scan, as
        // for a caller's. And whoever holds a file or a folder is given
        // longer to let go of it than in a scan that somebody waits
        // for.
        let settings = self.settings();
        let mut options = self.scanner.options().clone();
        if !settings.archives {
            options.archives.enabled = false;
        }
        let second_try = self.config.scheduled_second_try;
        let scanner = self
            .scanner
            .with_options(options)
            .trying_again_after(second_try);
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
        let written: Vec<String> = places
            .iter()
            .map(|place| self.system.written(place))
            .collect();
        // The folders that scans leave out, as they are now: as for a
        // caller's scan.
        let (list, held) = self.left_out_now();
        let leave_out = held.places();
        let resting = held.resting as u64;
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
        let mut in_history = InHistory {
            server: self,
            number,
            who: &nobody,
            ended: false,
        };
        (self.log)(&format!(
            "scan {number}: started by schedule {id} for {moment}, {}, with the service's own \
             rights{}{}{}",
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

        // Each place by itself.
        let cancel = job.cancel_token();
        let Tried {
            opened,
            not_opened: mut not_scanned,
        } = self.open_the_places(&places, second_try, cancel);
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
                &mut NoObserver,
                cancel,
                Whose::Own,
                (!leave_out.is_empty()).then_some(LeaveOut {
                    folders: &leave_out,
                    places: where_files_are,
                }),
                DEEPEST,
            ))
        };
        let stopped = cancel.is_cancelled();
        // The folders of the list once more, now that it has ended.
        let moved = match &outcome {
            Some(Ok(_)) => self.look_at_the_list_after(number, &list, &held, &mut taken_out),
            _ => Vec::new(),
        };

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
        // scan goes that way and one such scan runs at a time.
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
            let ended = kept.served.get().of(id).and_then(|remembered| {
                remembered.with_its_end(
                    started,
                    End {
                        at,
                        how: in_the_notes,
                        not_scanned: u32::try_from(places_not_scanned).unwrap_or(u32::MAX),
                        nothing_scanned,
                    },
                )
            });
            match ended {
                Some(ended) => {
                    if let Err(why) = self.remember(&mut kept, ended) {
                        (self.log)(&printable(
                            &format!(
                                "scan {number}: its end could not be written to the service's \
                                 notes on its schedules ({why})"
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
        }
    }

    /// How the scans of every schedule have gone, by the schedules'
    /// numbers: what `status` tells every caller.
    pub(super) fn runs_of_all(&self, kept: &Kept) -> Vec<ScheduleRuns> {
        kept.schedules
            .get()
            .schedules()
            .iter()
            .filter_map(|schedule| kept.served.get().of(schedule.id))
            .map(|remembered| ScheduleRuns {
                id: remembered.id,
                runs: self.runs(remembered),
            })
            .collect()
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

    use warden_engine::{Scanner, Skipped};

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
            ]
        );
        assert_eq!(
            passed_over_in_words(&kinds),
            ", passed over: 1 folder that lay too deep, 3 files that another program held \
             back, 1 folder that another program held, 2 files that are in use, 1 folder that \
             is not on this disk"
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
        ]));
        assert_eq!(
            passed_over_in_words(&one),
            ", passed over: 2 folders that lay too deep, 1 file that another program held \
             back, 2 folders that another program held, 1 file that is in use, 2 folders that \
             are not on this disk"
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
        });
        assert!(server.scheduler().busy);
        assert_eq!(lines.lock().unwrap().len(), 1);
    }
}
