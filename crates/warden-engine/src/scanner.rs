use std::any::Any;
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};
use time::OffsetDateTime;
use walkdir::WalkDir;

use crate::Name;
use crate::cancel::CancelToken;
use crate::detector::Detector;
use crate::error::ScanError;
use crate::file;
use crate::finding::Verdict;
use crate::observer::{Progress, ScanObserver};
use crate::options::ScanOptions;
use crate::paths::{self, ExcludeSet};
use crate::places::{LeaveOut, Place};
use crate::report::{
    Detection, LeftOut, PartialScan, Recorded, ScanReport, ScanStats, SkipReason, Skipped,
};
use crate::rights::{self, Rights, Taken, Whose};
use crate::session::{FileResult, Looked, ScanSession, Unanswered};
use crate::tree::{Kind, Listing, Tree, Unopened};
use crate::trust::{TrustCheck, TrustCheckInfo};
use crate::verdict::VerdictPolicy;
use crate::{ENGINE_VERSION, REPORT_SCHEMA};

/// How often the observer hears about progress.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
/// Queue slots per worker. Bounded queues give back-pressure: the walker
/// cannot run far ahead of the workers and fill memory with paths.
const QUEUE_SLOTS_PER_THREAD: usize = 64;
/// The most names that wait to be read in a scan that walks on what is
/// open, however many workers it has. Every name that waits keeps its
/// folder open, and an open folder costs something: a place among the
/// files that the program may have open at a time, and for as long as it
/// is open nobody can rename or move a folder above it on Windows. So
/// such a walk runs less far ahead of its readers than one that queues
/// paths, which cost nothing but their length.
///
/// With that, a scan has at most this many folders open at a time: one
/// for every level that the walk is in, from a start down, one for
/// every name that waits, and one for every worker that has taken a
/// name and not opened its file yet.
const NAMES_WAITING_AT_MOST: usize = 128;
/// How many names a scan that walks on what is open puts aside to try
/// them once more, because another program held their files back or
/// held the folders that they are of. A name that is put aside keeps
/// its folder open like one that waits, and whoever can hold one file
/// back can hold many: above this a file or a folder that is held is
/// named at once, without a second try.
const PUT_ASIDE_AT_MOST: usize = 64;
/// How long after its first try a file that was held back is tried
/// again at the earliest. The first try has told the program that holds
/// the file to let go of it, and a program that held it for an honest
/// reason does so when it is told, which takes it a moment. Everything
/// that was put aside waits out this time together, so a scan with
/// files that are held back lasts this much longer at the most, and not
/// this much for each of them.
const SECOND_TRY_AFTER: Duration = Duration::from_millis(500);

/// Configures and creates a [`Scanner`].
#[derive(Default)]
pub struct ScannerBuilder {
    detectors: Vec<Arc<dyn Detector>>,
    trust: Option<Arc<dyn TrustCheck>>,
    policy: VerdictPolicy,
    options: ScanOptions,
}

impl ScannerBuilder {
    /// Adds a detector. Detectors run in the order they are added.
    #[must_use]
    pub fn detector(mut self, detector: impl Detector + 'static) -> Self {
        self.detectors.push(Arc::new(detector));
        self
    }

    /// Adds a detector that is shared with other owners.
    #[must_use]
    pub fn shared_detector(mut self, detector: Arc<dyn Detector>) -> Self {
        self.detectors.push(detector);
        self
    }

    /// Sets what says whether a file comes from a trusted publisher.
    ///
    /// Without one, no finding yields to a signature. See
    /// [`VerdictPolicy::settle_with_trust`] for what changes with one.
    #[must_use]
    pub fn trust(mut self, check: impl TrustCheck + 'static) -> Self {
        self.trust = Some(Arc::new(check));
        self
    }

    /// Replaces the default verdict policy.
    #[must_use]
    pub fn policy(mut self, policy: VerdictPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Replaces the default options.
    #[must_use]
    pub fn options(mut self, options: ScanOptions) -> Self {
        self.options = options;
        self
    }

    /// Creates the scanner.
    #[must_use]
    pub fn build(self) -> Scanner {
        // Unpacking an archive needs its bytes just as a content detector
        // does.
        let needs_content = self.options.archives.enabled
            || self
                .detectors
                .iter()
                .any(|detector| detector.needs_content());
        // A check that cannot check anything here is described in the
        // report and never asked.
        let trust_info = self.trust.as_ref().map(|check| check.describe());
        let trust = self
            .trust
            .filter(|_| trust_info.as_ref().is_some_and(|info| info.available));
        Scanner {
            detectors: self.detectors,
            trust,
            trust_info,
            policy: self.policy,
            options: self.options,
            needs_content,
        }
    }
}

/// Runs detectors over files and collects the results.
///
/// A scanner is immutable and can be shared between threads. See the
/// [crate documentation](crate) for how a scan proceeds.
pub struct Scanner {
    pub(crate) detectors: Vec<Arc<dyn Detector>>,
    /// What is asked who signed a file. Absent also when there is a check
    /// that cannot work on this system.
    pub(crate) trust: Option<Arc<dyn TrustCheck>>,
    /// How the check describes itself, whether or not it can work here.
    trust_info: Option<TrustCheckInfo>,
    pub(crate) policy: VerdictPolicy,
    pub(crate) options: ScanOptions,
    /// Whether files are buffered: a detector reads content, or archives
    /// are unpacked.
    pub(crate) needs_content: bool,
}

impl std::fmt::Debug for Scanner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let detectors: Vec<&str> = self
            .detectors
            .iter()
            .map(|detector| detector.id())
            .collect();
        formatter
            .debug_struct("Scanner")
            .field("detectors", &detectors)
            .field("trust", &self.trust_info)
            .field("policy", &self.policy)
            .field("options", &self.options)
            .finish()
    }
}

impl Scanner {
    /// Starts configuring a scanner.
    #[must_use]
    pub fn builder() -> ScannerBuilder {
        ScannerBuilder::default()
    }

    /// The options this scanner was built with.
    #[must_use]
    pub fn options(&self) -> &ScanOptions {
        &self.options
    }

    /// What each detector says about itself, in the order in which the
    /// detectors run: what a scan's report has under `detectors`.
    #[must_use]
    pub fn detectors(&self) -> Vec<crate::detector::DetectorInfo> {
        self.detectors
            .iter()
            .map(|detector| detector.describe())
            .collect()
    }

    /// What the check of who signed a file says about itself, if this
    /// scanner has one: what a scan's report has under `trust_check`.
    #[must_use]
    pub fn trust_check(&self) -> Option<&TrustCheckInfo> {
        self.trust_info.as_ref()
    }

    /// The same scanner with other options.
    ///
    /// The detectors, the check of who signed a file and the verdict
    /// policy are shared with this scanner, so the new one costs nothing
    /// of what building those cost. It is how a program that keeps one
    /// scanner for a long time gives a single scan settings of its own.
    #[must_use]
    pub fn with_options(&self, options: ScanOptions) -> Self {
        // As in `build`: unpacking an archive needs its bytes just as a
        // content detector does.
        let needs_content = options.archives.enabled
            || self
                .detectors
                .iter()
                .any(|detector| detector.needs_content());
        Self {
            detectors: self.detectors.clone(),
            trust: self.trust.clone(),
            trust_info: self.trust_info.clone(),
            policy: self.policy,
            options,
            needs_content,
        }
    }

    /// Sets up one thread's working state: a session for every detector and
    /// buffers that are reused from file to file.
    ///
    /// Use this to check many buffers or files from one thread. [`scan`]
    /// does it for its own worker threads.
    ///
    /// [`scan`]: Scanner::scan
    #[must_use]
    pub fn session(&self) -> ScanSession<'_> {
        ScanSession::new(self)
    }

    /// Checks a buffer that is already in memory.
    ///
    /// This sets the detectors up for a single use. To check many buffers,
    /// keep a [`session`](Scanner::session) and call
    /// [`ScanSession::scan_bytes`] on it.
    #[must_use]
    pub fn scan_bytes(&self, bytes: &[u8]) -> FileResult {
        self.session().scan_bytes(bytes)
    }

    /// Scans files and directory trees.
    ///
    /// Blocks until the scan is finished or cancelled. `observer` is called
    /// on the calling thread.
    ///
    /// # Errors
    ///
    /// Fails only if the request as a whole cannot be carried out: no roots,
    /// or a root or exclusion that does not exist or cannot be resolved.
    /// Problems with individual files are recorded in the report instead.
    pub fn scan(
        &self,
        roots: &[PathBuf],
        observer: &mut dyn ScanObserver,
        cancel: &CancelToken,
    ) -> Result<ScanReport, ScanError> {
        self.scan_with(roots, observer, cancel, None, None)
    }

    /// [`scan`](Self::scan), reading with `rights` and not with those of
    /// the program: for a program that scans for somebody who has fewer
    /// rights than it has itself.
    ///
    /// Every folder is listed and every file is opened with `rights`, and
    /// so is the question whether a path to scan is there at all. What
    /// `rights` do not open is reported as what the program itself could
    /// not have opened would be: skipped, with the reason. See
    /// [`rights`](crate::rights) for where exactly they are taken on, and
    /// for what happens when they cannot be.
    ///
    /// It finds its files by their paths, as [`scan`](Self::scan) does.
    /// So it waits where another program holds a folder or a file, and
    /// it reads what a path leads to at the moment of each opening.
    /// Warden's service does not scan so: it uses
    /// [`scan_open_folders_as`](Self::scan_open_folders_as). This is
    /// kept for the tests, which hold the two walks against each other.
    ///
    /// # Errors
    ///
    /// As [`scan`](Self::scan), and [`ScanError::Rights`] if `rights`
    /// cannot be taken on before the scan has started.
    pub fn scan_as(
        &self,
        roots: &[PathBuf],
        observer: &mut dyn ScanObserver,
        cancel: &CancelToken,
        rights: &dyn Rights,
    ) -> Result<ScanReport, ScanError> {
        self.scan_with(roots, observer, cancel, Some(rights), None)
    }

    /// A scan that leaves out what lies in the folders of `leave_out`,
    /// by where it really is and whatever path the scan reaches it by,
    /// and that reads with `rights` if there are any: as
    /// [`scan_as`](Self::scan_as) with them, as [`scan`](Self::scan)
    /// without.
    ///
    /// What is left out is not read. The report names it, as the path by
    /// which the scan reached it: [`ScanReport::left_out`]. A scan that
    /// left something out and read nothing has not found anything, and
    /// has not looked either: [`ScanReport::nothing_was_scanned`].
    ///
    /// See [`places`](crate::places) for the rules. In short: a file is
    /// left out only on the system's own answer about the open file,
    /// and whatever the system does not answer is scanned.
    ///
    /// Like [`scan_as`](Self::scan_as), this goes by paths and is kept
    /// for the tests: Warden's service hands its folders to leave out
    /// to [`scan_open_folders_as`](Self::scan_open_folders_as).
    ///
    /// # Errors
    ///
    /// As [`scan_as`](Self::scan_as).
    pub fn scan_leaving_out(
        &self,
        roots: &[PathBuf],
        observer: &mut dyn ScanObserver,
        cancel: &CancelToken,
        rights: Option<&dyn Rights>,
        leave_out: LeaveOut<'_>,
    ) -> Result<ScanReport, ScanError> {
        self.scan_with(roots, observer, cancel, rights, Some(leave_out))
    }

    fn scan_with(
        &self,
        roots: &[PathBuf],
        observer: &mut dyn ScanObserver,
        cancel: &CancelToken,
        rights: Option<&dyn Rights>,
        leave_out: Option<LeaveOut<'_>>,
    ) -> Result<ScanReport, ScanError> {
        if roots.is_empty() {
            return Err(ScanError::NoRoots);
        }
        // Without folders to leave out, nothing is asked of any file.
        let leave_out = leave_out.filter(|leave_out| !leave_out.folders.is_empty());
        let mut exact_roots = Vec::with_capacity(roots.len());
        for root in roots {
            let root_error = |source| ScanError::Root {
                path: root.clone(),
                source,
            };
            // The form in which every name is taken as it is written:
            // what is walked and opened from here on is what a listing
            // shows, whatever Windows would make of its name.
            let exact = paths::exact(root).map_err(root_error)?;
            // Whether it is there is asked with the rights of the scan:
            // asked with the program's own, the answer would tell a
            // caller about places that are closed to it.
            rights::with(rights, || std::fs::metadata(&exact))
                .map_err(ScanError::Rights)?
                .map_err(root_error)?;
            exact_roots.push(exact);
        }
        let excludes = ExcludeSet::new(&self.options.exclude)
            .map_err(|(path, source)| ScanError::Root { path, source })?;

        let roots = &exact_roots;
        let excludes = &excludes;
        Ok(self.run(
            roots,
            observer,
            cancel,
            usize::MAX,
            move |jobs, outcomes| {
                walk_guarded(roots, excludes, leave_out, &jobs, &outcomes, cancel, rights);
            },
            |jobs, outcomes| self.work(&jobs, &outcomes, cancel, rights, leave_out),
        ))
    }

    /// A scan that walks on what is open: it is handed open folders
    /// and open files to start at and no path, lists each folder
    /// through what is open, and opens every folder and every file by
    /// its one name from the open folder that it was listed in. See
    /// [`tree`](crate::tree) for why, and for what `tree` has to do.
    ///
    /// It reads with the program's own rights, and as
    /// [`Whose::Own`] says: by no name at all. A program that has more
    /// rights than the people who can write where it scans has to scan
    /// so: such a scan must open what it listed and nothing else. A
    /// link is never gone through. What the report shows as a path is
    /// put together from the path that a start is to be shown under and
    /// the names that were listed below it.
    ///
    /// `max_depth` is how many folders below a start the scan goes.
    /// Every level that the scan is in is an open folder, so there is a
    /// bound, and a folder below it is in the report as one that was
    /// not scanned, with a reason of its own:
    /// [`SkipReason::TooDeep`].
    ///
    /// A file that another program holds back is not waited for, since
    /// whoever holds it decides how long that would be. Its name is put
    /// aside, and tried once more when everything else is read. If it
    /// is held back then as well, the file is in the report as one that
    /// was not scanned, with a reason of its own:
    /// [`SkipReason::HeldBack`]. A folder that another program holds
    /// is tried once more in the same way, before those files, and what
    /// is in it is walked then if it was let go of. Held again, it is in
    /// the report as a folder that is in use.
    ///
    /// `leave_out` is as for [`scan_leaving_out`](Self::scan_leaving_out).
    ///
    /// # Errors
    ///
    /// If there is no start, if a start's path to show cannot be made
    /// full, and if the scanner has paths to leave out: this scan has
    /// no paths to compare them with.
    pub fn scan_open_folders(
        &self,
        starts: Vec<Start>,
        tree: &dyn Tree,
        observer: &mut dyn ScanObserver,
        cancel: &CancelToken,
        leave_out: Option<LeaveOut<'_>>,
        max_depth: usize,
    ) -> Result<ScanReport, ScanError> {
        self.scan_open_folders_as(
            starts,
            tree,
            observer,
            cancel,
            Whose::Own,
            leave_out,
            max_depth,
        )
    }

    /// [`scan_open_folders`](Self::scan_open_folders) for whoever
    /// `whose` says.
    ///
    /// With rights that the scan is handed, those of whoever asked for
    /// it, it lists and opens folders and opens each file with them on.
    /// They are laid down before a file is asked where it is and read,
    /// as in [`scan_as`](Self::scan_as): what is open is read from with
    /// no further question, and the question where a file is, is the
    /// program's own.
    ///
    /// What checks who signed a file is handed each file as it was
    /// read, still open, and never opens it by its path. What it may do
    /// by a name besides, which is to look for the package that a file
    /// belongs to, follows from `whose`: with the rights of whoever
    /// asked for the scan it may, and with rights that can be more than
    /// theirs it goes by no name.
    ///
    /// What the scan starts at is open when it is handed over. With
    /// whose rights it was opened is for whoever hands it over to see
    /// to.
    ///
    /// # Errors
    ///
    /// As [`scan_open_folders`](Self::scan_open_folders).
    #[allow(clippy::too_many_arguments)]
    pub fn scan_open_folders_as(
        &self,
        starts: Vec<Start>,
        tree: &dyn Tree,
        observer: &mut dyn ScanObserver,
        cancel: &CancelToken,
        whose: Whose<'_>,
        leave_out: Option<LeaveOut<'_>>,
        max_depth: usize,
    ) -> Result<ScanReport, ScanError> {
        let rights = whose.rights();
        if starts.is_empty() {
            return Err(ScanError::NoRoots);
        }
        if !self.options.exclude.is_empty() {
            return Err(ScanError::PathsToLeaveOut(self.options.exclude.len()));
        }
        let leave_out = leave_out.filter(|leave_out| !leave_out.folders.is_empty());
        // The paths go into the report as those of a scan by paths do:
        // in the form in which every name is taken as it is written,
        // and shown in the form for people.
        let mut exact_roots = Vec::with_capacity(starts.len());
        let mut folders = Vec::with_capacity(starts.len());
        let mut files = Vec::new();
        for start in starts {
            let (open, shown, into) = match start {
                Start::Folder { open, shown } => (open, shown, &mut folders),
                Start::File { open, shown } => (open, shown, &mut files),
            };
            let exact = paths::exact(&shown).map_err(|source| ScanError::Root {
                path: shown.clone(),
                source,
            })?;
            into.push((open, exact.clone()));
            exact_roots.push(exact);
        }
        let aside = Aside::default();
        let aside = &aside;
        Ok(self.run(
            &exact_roots,
            observer,
            cancel,
            NAMES_WAITING_AT_MOST,
            move |jobs, outcomes| {
                walk_open_guarded(
                    folders,
                    files,
                    &OpenWalk {
                        tree,
                        rights,
                        leave_out,
                        max_depth,
                        jobs: &jobs,
                        outcomes: &outcomes,
                        cancel,
                        aside,
                    },
                );
            },
            |jobs, outcomes| {
                self.work_open(&jobs, &outcomes, cancel, tree, whose, leave_out, aside);
            },
        ))
    }

    /// The threads of a scan and its tally. `walk` finds what is to be
    /// read, on a thread of its own; the workers read it, each with
    /// `work`; and the calling thread counts what comes of it and tells
    /// the observer. No more than `waiting_at_most` of what was found
    /// wait to be read at a time.
    fn run<Job: Send>(
        &self,
        roots: &[PathBuf],
        observer: &mut dyn ScanObserver,
        cancel: &CancelToken,
        waiting_at_most: usize,
        walk: impl FnOnce(Sender<Job>, Sender<Outcome>) + Send,
        work: impl Fn(Receiver<Job>, Sender<Outcome>) + Sync,
    ) -> ScanReport {
        let threads = self.options.effective_threads();
        let queue_slots = threads * QUEUE_SLOTS_PER_THREAD;
        let (job_sender, job_receiver) = bounded::<Job>(queue_slots.min(waiting_at_most));
        let (outcome_sender, outcome_receiver) = bounded::<Outcome>(queue_slots);

        let started_at = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let mut tally = Tally::new(self.options.max_recorded_skips, roots);

        thread::scope(|scope| {
            let walker_outcomes = outcome_sender.clone();
            scope.spawn(move || walk(job_sender, walker_outcomes));
            let work = &work;
            for _ in 0..threads {
                let jobs = job_receiver.clone();
                let outcomes = outcome_sender.clone();
                scope.spawn(move || work(jobs, outcomes));
            }
            // Only the spawned threads may keep the channels open, otherwise
            // the loop below would never see them close.
            drop(job_receiver);
            drop(outcome_sender);

            let mut last_progress = Instant::now();
            loop {
                match outcome_receiver.recv_timeout(PROGRESS_INTERVAL) {
                    Ok(outcome) => tally.record(outcome, observer),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                if last_progress.elapsed() >= PROGRESS_INTERVAL {
                    observer.on_progress(&tally.progress(clock.elapsed()));
                    last_progress = Instant::now();
                }
            }
        });

        let duration = clock.elapsed();
        observer.on_progress(&tally.progress(duration));
        tally.into_report(ReportContext {
            started_at,
            duration,
            cancelled: cancel.is_cancelled(),
            roots: roots.iter().cloned().map(warden_path::into_shown).collect(),
            threads,
            detectors: self.detectors(),
            trust_check: self.trust_info.clone(),
            archives: self.options.archives.unpacks(),
        })
    }

    /// Worker thread body: takes paths until the queue closes.
    fn work(
        &self,
        jobs: &Receiver<PathBuf>,
        outcomes: &Sender<Outcome>,
        cancel: &CancelToken,
        rights: Option<&dyn Rights>,
        leave_out: Option<LeaveOut<'_>>,
    ) {
        // The detectors are set up with the program's own rights, before
        // any file is opened with others.
        let mut session = ScanSession::for_scan(self, cancel, rights, leave_out);
        for path in jobs {
            if cancel.is_cancelled() {
                // Keep draining so the walker is never blocked on a full queue.
                continue;
            }
            // A panic in a detector must not take the scan down with it. The
            // file is reported as skipped and the worker carries on.
            let attempt = panic::catch_unwind(AssertUnwindSafe(|| {
                session.scan_file_unless_cancelled(&path)
            }));
            if attempt.is_err() {
                // Whatever the detectors were in the middle of is gone;
                // start them afresh for the next file.
                session = ScanSession::for_scan(self, cancel, rights, leave_out);
            }
            if !came_of_it(path, attempt, outcomes) {
                return;
            }
        }
    }

    /// Worker thread body of a scan that walks on what is open: takes
    /// names in open folders until the queue closes, and then tries
    /// once more what was put aside.
    #[allow(clippy::too_many_arguments)]
    fn work_open(
        &self,
        jobs: &Receiver<OpenJob>,
        outcomes: &Sender<Outcome>,
        cancel: &CancelToken,
        tree: &dyn Tree,
        whose: Whose<'_>,
        leave_out: Option<LeaveOut<'_>>,
        aside: &Aside,
    ) {
        let rights = whose.rights();
        // The session is told whose scan it is too: what checks who
        // signed a file opens the file once more with the rights of
        // the scan, and goes by a name only where the scan may. Made in
        // one place, for the first session of this worker and for
        // every one after a fault.
        let a_session = || ScanSession::on_what_is_open(self, cancel, whose, leave_out);
        let mut session = a_session();
        for job in jobs {
            if cancel.is_cancelled() {
                // Keep draining so the walker is never blocked on a full queue.
                continue;
            }
            match try_one(&mut session, tree, rights, job, Some(aside), outcomes) {
                After::GoOn => {}
                After::Panicked => session = a_session(),
                After::NobodyListens => return,
            }
        }
        // Everything that was listed has been read, or is being read by
        // another worker. Now the names that were put aside, each once
        // more and no sooner than a moment after its first try. A
        // worker that is still reading may put one more aside, and
        // comes here itself when it is done.
        while let Some((job, first_try)) = aside.take() {
            if !waited_until(first_try + SECOND_TRY_AFTER, cancel) {
                // Cancelled: left, like the files that were never
                // reached.
                continue;
            }
            match try_one(&mut session, tree, rights, job, None, outcomes) {
                After::GoOn => {}
                After::Panicked => session = a_session(),
                After::NobodyListens => return,
            }
        }
    }
}

/// What a worker does after it has tried one name.
enum After {
    GoOn,
    /// Checking the file panicked, which was reported: the worker
    /// starts with a new session.
    Panicked,
    /// Nobody listens any more: the scan is being taken down.
    NobodyListens,
}

/// What an opening by name came to.
enum Tried {
    /// The file was opened, and this came of reading it.
    Looked(Result<Looked, (SkipReason, String)>),
    /// Another program holds the file back. Nothing was read, and the
    /// name is whoever's it was again.
    Held(OpenJob),
    /// Not opened, for another reason.
    Not(Unopened),
}

/// Opens the file of one name by that name from its open folder, scans
/// it, and reports what came of it.
///
/// With a place to put names `aside`, this is a first try: a file that
/// another program holds back is put there, or named at once if the
/// place is full. Without one it is the second try, and a file that is
/// held back again is named.
fn try_one(
    session: &mut ScanSession<'_>,
    tree: &dyn Tree,
    rights: Option<&dyn Rights>,
    job: OpenJob,
    aside: Option<&Aside>,
    outcomes: &Sender<Outcome>,
) -> After {
    // The path is put together here, for what is said of the file, and
    // not carried through the queue.
    let path = job.path();
    let shown = &path;
    let attempt = panic::catch_unwind(AssertUnwindSafe(move || {
        let (folder, name) = match job {
            // Open already: there is nothing to open, and nothing that
            // could be held back.
            OpenJob::Handed { file, .. } => {
                return Tried::Looked(session.scan_open_unless_cancelled(shown, file));
            }
            OpenJob::Named { folder, name } => (folder, name),
        };
        // The one moment at which the rights of the scan count for this
        // file: what is open is read from with no further question.
        let opened = rights::with(rights, || tree.file(&folder.open, &name));
        let job = OpenJob::Named { folder, name };
        match opened {
            Ok(Ok(file)) => {
                // The folder is let go of before the file is read: it
                // is held for as long as a name in it waits to be
                // opened, and no longer.
                drop(job);
                // With the program's own rights again from here on.
                Tried::Looked(session.scan_open_unless_cancelled(shown, file))
            }
            Ok(Err(Unopened::Held)) => Tried::Held(job),
            Ok(Err(why)) => Tried::Not(why),
            Err(error) => Tried::Looked(Err((
                SkipReason::InternalError,
                format!(
                    "not opened: the rights that the scan was to read with could not be taken \
                     on: {error}"
                ),
            ))),
        }
    }));
    let outcome = match attempt {
        Ok(Tried::Looked(looked)) => {
            return if came_of_it(path, Ok(looked), outcomes) {
                After::GoOn
            } else {
                After::NobodyListens
            };
        }
        Err(payload) => {
            return if came_of_it(path, Err(payload), outcomes) {
                After::Panicked
            } else {
                After::NobodyListens
            };
        }
        Ok(Tried::Not(why)) => not_opened(path, why),
        Ok(Tried::Held(job)) => match aside.map(|aside| aside.put(job)) {
            Some(Ok(())) => return After::GoOn,
            Some(Err(_more_than_are_kept)) => held_back(
                path,
                format!(
                    "another program held it back, and more files were held back than the \
                     scan tries again, which is {PUT_ASIDE_AT_MOST}"
                ),
            ),
            None => held_back(
                path,
                "another program held it back, at the first try and at the one after \
                 everything else was read; the scan does not wait for that"
                    .to_owned(),
            ),
        },
    };
    if outcomes.send(outcome).is_ok() {
        After::GoOn
    } else {
        After::NobodyListens
    }
}

/// A file that was not scanned because another program held it back.
fn held_back(path: PathBuf, detail: String) -> Outcome {
    Outcome::Skipped(Skipped {
        path,
        folder: false,
        reason: SkipReason::HeldBack,
        detail,
    })
}

/// The names whose files another program held back at their first try,
/// kept to be tried once more when everything else is read.
#[derive(Default)]
struct Aside {
    kept: Mutex<Kept>,
}

#[derive(Default)]
struct Kept {
    /// Each with the moment of its first try, the oldest first.
    names: VecDeque<(OpenJob, Instant)>,
    /// How many names were put here since the scan began, those that
    /// have been taken again included.
    put: usize,
}

impl Aside {
    /// Keeps a name for its second try, with the moment of its first.
    /// Gives the name back if the scan has put aside as many as a scan
    /// puts aside. That counts over the whole scan and not what is here
    /// at the moment: a worker that has taken a name to try it again
    /// makes no room for another.
    fn put(&self, job: OpenJob) -> Result<(), OpenJob> {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if kept.put >= PUT_ASIDE_AT_MOST {
            return Err(job);
        }
        kept.put += 1;
        kept.names.push_back((job, Instant::now()));
        Ok(())
    }

    /// Counts a folder that the walk keeps for a second try: folders
    /// and files are put aside out of the same number, because each
    /// keeps a folder open. `false` if the scan has put aside as many
    /// as a scan puts aside.
    fn reserve(&self) -> bool {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if kept.put >= PUT_ASIDE_AT_MOST {
            return false;
        }
        kept.put += 1;
        true
    }

    /// The name that was put aside before all others that are still
    /// here, with the moment of its first try.
    fn take(&self) -> Option<(OpenJob, Instant)> {
        self.kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .names
            .pop_front()
    }
}

/// Waits until `until`, in short steps, unless the scan is cancelled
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

/// Reports what came of a file that a worker looked at. `false` if
/// nobody listens any more: the scan is being taken down.
fn came_of_it(
    path: PathBuf,
    attempt: thread::Result<Result<Looked, (SkipReason, String)>>,
    outcomes: &Sender<Outcome>,
) -> bool {
    let outcome = match attempt {
        Ok(Ok(Looked::Scanned(result, unanswered))) => {
            // The file was asked where it is and scanned all the
            // same: that is counted, next to the file itself.
            let counted = match unanswered {
                None => None,
                Some(Unanswered::MoreNames) => Some(Outcome::MoreNames),
                Some(Unanswered::NotTold(why)) => Some(Outcome::PlaceNotTold(why)),
            };
            if let Some(counted) = counted
                && outcomes.send(counted).is_err()
            {
                return false;
            }
            Outcome::Scanned { path, result }
        }
        // The scan was cancelled while this file was being read.
        // It is left, like the files that were never reached.
        Ok(Ok(Looked::Abandoned)) => return true,
        Ok(Ok(Looked::LeftOut)) => Outcome::LeftOut {
            path,
            folder: false,
        },
        Ok(Err((reason, detail))) => Outcome::Skipped(Skipped {
            path,
            folder: false,
            reason,
            detail,
        }),
        Err(payload) => Outcome::Skipped(Skipped {
            path,
            folder: false,
            reason: SkipReason::InternalError,
            detail: format!("checking this file panicked: {}", panic_message(&*payload)),
        }),
    };
    outcomes.send(outcome).is_ok()
}

/// What is said of a name that a listing gave as a file and that was
/// not opened.
fn not_opened(path: PathBuf, why: Unopened) -> Outcome {
    let (reason, detail) = match why {
        Unopened::NotThere => (
            SkipReason::NotFound,
            "it was listed, and is not there any more".to_owned(),
        ),
        // A link has the name since the folder was listed. It is not
        // gone through, like every other link.
        Unopened::Link => return Outcome::LinkNotFollowed,
        Unopened::Other(_) => (SkipReason::SpecialFile, "not a regular file".to_owned()),
        Unopened::Held => (
            SkipReason::HeldBack,
            "another program holds it back, and the scan does not wait for that".to_owned(),
        ),
        Unopened::Failed(error) => (file::classify_io_error(&error), error.to_string()),
    };
    Outcome::Skipped(Skipped {
        path,
        folder: false,
        reason,
        detail,
    })
}

fn panic_message(payload: &(dyn Any + Send)) -> &str {
    if let Some(message) = payload.downcast_ref::<&str>() {
        message
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message
    } else {
        "no message"
    }
}

/// What the walker and the workers report to the collecting thread.
enum Outcome {
    Scanned {
        path: PathBuf,
        result: Box<FileResult>,
    },
    Skipped(Skipped),
    LinkNotFollowed,
    Excluded,
    /// A file or a folder that lies in a folder which the scan leaves
    /// out, and was not read or listed for that.
    LeftOut {
        path: PathBuf,
        folder: bool,
    },
    /// A file that lies in such a folder and was scanned, because it
    /// has more than one name.
    MoreNames,
    /// A file or a folder about which the system did not say where it
    /// is, with why.
    PlaceNotTold(String),
}

/// Walker thread body, with the same panic isolation as the workers.
///
/// With `rights`, the thread has them on for as long as it walks. It
/// does nothing in that time but list folders, ask what an entry is,
/// ask where a folder is that the scan may have to leave out, and pass
/// on what it found.
fn walk_guarded(
    roots: &[PathBuf],
    excludes: &ExcludeSet,
    leave_out: Option<LeaveOut<'_>>,
    jobs: &Sender<PathBuf>,
    outcomes: &Sender<Outcome>,
    cancel: &CancelToken,
    rights: Option<&dyn Rights>,
) {
    let attempt = panic::catch_unwind(AssertUnwindSafe(|| {
        // Laid down when the walk is over, however it ends: the value
        // goes at the end of this block, also when a panic passes
        // through it.
        let _taken = match rights.map(Taken::on).transpose() {
            Ok(taken) => taken,
            Err(error) => {
                // Nothing is listed with the program's own rights
                // instead. The report says that nothing was listed.
                let _ = outcomes.send(Outcome::Skipped(Skipped {
                    path: PathBuf::new(),
                    folder: true,
                    reason: SkipReason::InternalError,
                    detail: format!(
                        "no folder was listed: the rights that the scan was to read with could not be taken on: {error}"
                    ),
                }));
                return;
            }
        };
        walk(roots, excludes, leave_out, jobs, outcomes, cancel);
    }));
    if let Err(payload) = attempt {
        let _ = outcomes.send(Outcome::Skipped(Skipped {
            path: PathBuf::new(),
            folder: false,
            reason: SkipReason::InternalError,
            detail: format!("directory traversal panicked: {}", panic_message(&*payload)),
        }));
    }
}

/// What an error of the traversal says, with the path in it written the
/// way the report writes paths.
fn detail_of(error: &walkdir::Error) -> String {
    let detail = error.to_string();
    let Some(path) = error.path() else {
        return detail;
    };
    let shown = warden_path::shown(path);
    if shown == path {
        return detail;
    }
    detail.replace(&*path.to_string_lossy(), &shown.to_string_lossy())
}

/// Whether an error of the traversal is about a folder.
///
/// The usual case is a folder that may not be listed. What it is can still
/// be asked, because that is written in the folder above it. An error
/// without a path comes from reading the entries of a folder, so it is
/// about a folder too: its listing broke off. A path that cannot be asked
/// about at all, a root that does not exist for one, is not counted as a
/// folder.
fn about_a_folder(error: &walkdir::Error) -> bool {
    match error.path() {
        Some(path) => std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()),
        None => true,
    }
}

/// The places that the folders on the way from a path of the scan down
/// to the folder that is being listed should have, the path's own
/// first: what rule 4 of [`places`](crate::places) counts names from.
///
/// "Should have", because below the first they are put together from
/// names and never asked: nothing is left out on the strength of one. A
/// folder has none here if the system did not say where the folder
/// above it is, or if a name on the way is not text.
#[derive(Default)]
struct ShouldBe {
    places: Vec<Option<Place>>,
}

impl ShouldBe {
    /// Rules 3 and 4, for a folder that the listing has come to, `depth`
    /// names below a path of the scan: whether the folder is passed
    /// over. If it is not, its place is kept for what is listed below
    /// it. `not_told` hears why, when the system was asked and did not
    /// say.
    fn passes_over(
        &mut self,
        leave_out: LeaveOut<'_>,
        path: &Path,
        name: &OsStr,
        depth: usize,
        not_told: &mut dyn FnMut(String),
    ) -> bool {
        // One place for each folder on the way down to this one, and no
        // more: what was kept for folders that the listing has left
        // again goes. A level that was never seen has no place, and
        // nothing below it has one.
        self.places.resize(depth, None);
        let mut asked = || -> Option<Place> {
            let told = file::open_to_ask(path)
                .map_err(|error| {
                    format!("where it is: it could not be opened to be asked: {error}")
                })
                .and_then(|open| {
                    leave_out
                        .places
                        .place_of(&open)
                        .map_err(|error| format!("where it is: {error}"))
                });
            match told {
                Ok(place) => Some(place),
                Err(why) => {
                    not_told(why);
                    None
                }
            }
        };
        let place = if depth == 0 {
            // Rule 3: a folder that the scan was given is asked.
            asked()
        } else {
            let guess = self.places[depth - 1]
                .as_ref()
                .and_then(|above| name.to_str().map(|name| above.of(name)));
            match guess {
                // Rule 4: only a folder that should lie in a folder to
                // leave out is asked, and what counts is the answer.
                Some(guess) if leave_out.holds(&guess) => asked(),
                // No other folder is asked. It keeps the place that it
                // should have, right or not: a wrong one makes the
                // listing ask too often or not at all, and either way
                // every file below is asked for its own.
                guess => {
                    self.places.push(guess);
                    return false;
                }
            }
        };
        if place.as_ref().is_some_and(|place| leave_out.holds(place)) {
            return true;
        }
        self.places.push(place);
        false
    }
}

/// Enumerates the roots and queues every regular file.
fn walk(
    roots: &[PathBuf],
    excludes: &ExcludeSet,
    leave_out: Option<LeaveOut<'_>>,
    jobs: &Sender<PathBuf>,
    outcomes: &Sender<Outcome>,
    cancel: &CancelToken,
) {
    // A closed channel means the scan is being torn down; just stop.
    let report = |outcome: Outcome| outcomes.send(outcome).is_ok();

    for root in roots {
        let mut entries = WalkDir::new(root).follow_links(false).into_iter();
        let mut should_be = ShouldBe::default();
        loop {
            if cancel.is_cancelled() {
                return;
            }
            let entry = match entries.next() {
                None => break,
                Some(Ok(entry)) => entry,
                Some(Err(error)) => {
                    let reason = error
                        .io_error()
                        .map_or(SkipReason::WalkError, why_not_listed);
                    let skipped = Skipped {
                        path: error.path().map(Path::to_path_buf).unwrap_or_default(),
                        folder: about_a_folder(&error),
                        reason,
                        detail: detail_of(&error),
                    };
                    if !report(Outcome::Skipped(skipped)) {
                        return;
                    }
                    continue;
                }
            };

            let file_type = entry.file_type();
            if excludes.excludes(entry.path()) {
                if file_type.is_dir() {
                    entries.skip_current_dir();
                }
                if !report(Outcome::Excluded) {
                    return;
                }
                continue;
            }
            // Rules 3 and 4, for what is listed: a folder, and a path of
            // the scan that is a link to a folder, which is the one link
            // that a scan follows.
            if let Some(leave_out) = leave_out
                && (file_type.is_dir()
                    || (entry.depth() == 0
                        && file_type.is_symlink()
                        && std::fs::metadata(entry.path()).is_ok_and(|metadata| metadata.is_dir())))
            {
                let mut whys = Vec::new();
                let passed_over = should_be.passes_over(
                    leave_out,
                    entry.path(),
                    entry.file_name(),
                    entry.depth(),
                    &mut |why| whys.push(why),
                );
                if passed_over {
                    entries.skip_current_dir();
                }
                let outcomes = whys
                    .into_iter()
                    .map(Outcome::PlaceNotTold)
                    .chain(passed_over.then(|| Outcome::LeftOut {
                        path: entry.path().to_path_buf(),
                        folder: true,
                    }));
                for outcome in outcomes {
                    if !report(outcome) {
                        return;
                    }
                }
                if passed_over {
                    continue;
                }
            }
            if file_type.is_dir() {
                continue;
            }
            if file_type.is_symlink() {
                if !report(Outcome::LinkNotFollowed) {
                    return;
                }
                continue;
            }
            if !file_type.is_file() {
                let skipped = Skipped {
                    path: entry.into_path(),
                    folder: false,
                    reason: SkipReason::SpecialFile,
                    detail: "not a regular file".to_owned(),
                };
                if !report(Outcome::Skipped(skipped)) {
                    return;
                }
                continue;
            }
            // On Windows this metadata comes for free with the directory
            // listing, so the placeholder check costs no extra system call.
            if let Some(reason) = entry
                .metadata()
                .ok()
                .as_ref()
                .and_then(file::reason_not_to_read)
            {
                let skipped = Skipped {
                    path: entry.into_path(),
                    folder: false,
                    reason,
                    detail: "content is not stored on this disk".to_owned(),
                };
                if !report(Outcome::Skipped(skipped)) {
                    return;
                }
                continue;
            }
            if jobs.send(entry.into_path()).is_err() {
                return;
            }
        }
    }
}

/// Where a scan that walks on what is open starts: something that is
/// open, and the path to show for it. Nothing is opened by the path.
#[derive(Debug)]
pub enum Start {
    /// A folder, to be walked.
    Folder {
        /// The folder, open to be listed.
        open: File,
        /// The path that the report shows for it, and for what is
        /// found below it with the names that were listed.
        shown: PathBuf,
    },
    /// A file, to be read: all that is read of this start. Whoever
    /// hands it over has opened it, and with whose rights is theirs to
    /// see to.
    File {
        /// The file, open to be read from its beginning.
        open: File,
        /// The path that the report shows for it.
        shown: PathBuf,
    },
}

/// The names on the way from where a scan started down to a folder. The
/// path of a folder or a file is put together from them when something
/// is to be said of it, and nothing carries a path through the queue.
///
/// Names only, and no folder: a file that waits to be read keeps its
/// own folder open, through [`OpenFolder`], and none of the folders
/// above it.
struct Names {
    /// One name, or at the top the path of the start itself.
    name: OsString,
    above: Option<Arc<Self>>,
}

impl Drop for Names {
    /// Takes the chain down in a loop. Left to itself it would come
    /// down one call inside the other for every level, and how deep a
    /// walk goes is a number that its caller chooses.
    fn drop(&mut self) {
        let mut above = self.above.take();
        // Each link that nobody else holds is taken out of the chain
        // before it is let go of, so that it has nothing above it when
        // it goes. At the first that somebody else holds, the rest is
        // theirs.
        while let Some(mut link) = above.and_then(Arc::into_inner) {
            above = link.above.take();
        }
    }
}

impl Names {
    /// The path that these names make, from the start down.
    fn path(&self) -> PathBuf {
        let mut names = vec![&self.name];
        let mut above = self.above.as_deref();
        while let Some(link) = above {
            names.push(&link.name);
            above = link.above.as_deref();
        }
        let mut path = OsString::new();
        for (index, name) in names.into_iter().rev().enumerate() {
            if index > 0 {
                separate(&mut path);
            }
            path.push(name);
        }
        PathBuf::from(path)
    }

    /// The path of what is called `name` in the folder that these names
    /// lead to.
    fn path_of(&self, name: &OsStr) -> PathBuf {
        let mut path = self.path().into_os_string();
        separate(&mut path);
        path.push(name);
        PathBuf::from(path)
    }
}

/// Ends `path` with the stroke between two names, if it does not end
/// with one. A name is put behind it as it is written: joined the usual
/// way, a name that looked like a path of its own would take the place
/// of everything before it.
fn separate(path: &mut OsString) {
    let ends_with_one = path
        .as_encoded_bytes()
        .last()
        .is_some_and(|&last| std::path::is_separator(char::from(last)));
    if !ends_with_one {
        path.push(std::path::MAIN_SEPARATOR_STR);
    }
}

/// A folder that a walk has open, with the names that lead to it.
struct OpenFolder {
    open: File,
    names: Arc<Names>,
}

/// A file that waits to be read.
enum OpenJob {
    /// A file that a listing named: its one name, and the open folder
    /// that it was listed in, which stays open for as long as the name
    /// waits.
    Named {
        folder: Arc<OpenFolder>,
        name: OsString,
    },
    /// A file that the scan was handed open: a start that is a file,
    /// with its path in the form that the tally knows the starts by.
    Handed { file: File, path: PathBuf },
}

impl OpenJob {
    fn path(&self) -> PathBuf {
        match self {
            Self::Named { folder, name } => folder.names.path_of(name),
            Self::Handed { path, .. } => path.clone(),
        }
    }
}

/// One folder that a walk is in: what is open, how far its listing has
/// come, and the place that the folder has or should have, for the
/// rules about what a scan leaves out.
struct Level {
    folder: Arc<OpenFolder>,
    listing: Box<dyn Listing>,
    place: Option<Place>,
}

/// What a walk on what is open goes by, the same for every folder.
struct OpenWalk<'a> {
    tree: &'a dyn Tree,
    /// The rights that folders are listed and opened with, if they are
    /// not the program's own.
    rights: Option<&'a dyn Rights>,
    leave_out: Option<LeaveOut<'a>>,
    max_depth: usize,
    jobs: &'a Sender<OpenJob>,
    outcomes: &'a Sender<Outcome>,
    cancel: &'a CancelToken,
    aside: &'a Aside,
}

/// Walker thread body of a scan that walks on what is open, with the
/// same panic isolation as the workers.
fn walk_open_guarded(
    starts: Vec<(File, PathBuf)>,
    files: Vec<(File, PathBuf)>,
    walk: &OpenWalk<'_>,
) {
    let attempt = panic::catch_unwind(AssertUnwindSafe(|| {
        // Laid down when the walk is over, however it ends: the value
        // goes at the end of this block, also when a panic passes
        // through it.
        let _taken = match walk.rights.map(Taken::on).transpose() {
            Ok(taken) => taken,
            Err(error) => {
                // Nothing is listed with the program's own rights
                // instead. The report says that nothing was listed.
                let _ = walk.outcomes.send(Outcome::Skipped(Skipped {
                    path: PathBuf::new(),
                    folder: true,
                    reason: SkipReason::InternalError,
                    detail: format!(
                        "no folder was listed: the rights that the scan was to read with could \
                         not be taken on: {error}"
                    ),
                }));
                return;
            }
        };
        // The starts that are files first: they are open, and wait
        // for a reader like any file that a listing named.
        for (file, path) in files {
            if walk.jobs.send(OpenJob::Handed { file, path }).is_err() {
                return;
            }
        }
        walk_open(starts, walk);
    }));
    if let Err(payload) = attempt {
        let _ = walk.outcomes.send(Outcome::Skipped(Skipped {
            path: PathBuf::new(),
            folder: false,
            reason: SkipReason::InternalError,
            detail: format!("directory traversal panicked: {}", panic_message(&*payload)),
        }));
    }
}

/// What is said of a folder that could not be opened or listed, in the
/// words of the walk that goes by paths, so that the reports of the two
/// can be held against each other word for word.
fn folder_not_listed(path: PathBuf, error: &io::Error) -> Outcome {
    folder_not_walked(path, why_not_listed(error), &error.to_string())
}

/// The reason that an error of the system gives for a folder that was
/// not listed, for both walks: closed to the scan, gone, held by another
/// program so that nobody else may list it, or something else.
fn why_not_listed(error: &io::Error) -> SkipReason {
    match file::classify_io_error(error) {
        reason @ (SkipReason::AccessDenied | SkipReason::NotFound | SkipReason::InUse) => reason,
        _ => SkipReason::WalkError,
    }
}

/// A folder that the walk did not go into or did not list to its end,
/// for `reason`, with `why` in the same sentence that an error of the
/// system is put in.
fn folder_not_walked(path: PathBuf, reason: SkipReason, why: &str) -> Outcome {
    let detail = format!(
        "IO error for operation on {}: {why}",
        warden_path::shown(&path).display()
    );
    Outcome::Skipped(Skipped {
        path,
        folder: true,
        reason,
        detail,
    })
}

/// A folder that another program held when the walk came to it, kept
/// to be tried once more: the open folder that it was listed in, with
/// the place of that folder, its name, and how deep below a start it
/// lies.
struct HeldFolder {
    above: Arc<OpenFolder>,
    place_above: Option<Place>,
    name: OsString,
    depth: usize,
    first_try: Instant,
}

/// Lists the starts and everything below them through what is open,
/// and queues every file by its name and its open folder. Then the
/// folders that another program held are tried once more, and what is
/// in those that were let go of is walked.
fn walk_open(starts: Vec<(File, PathBuf)>, walk: &OpenWalk<'_>) {
    // A closed channel means the scan is being torn down; just stop.
    let report = |outcome: Outcome| walk.outcomes.send(outcome).is_ok();
    let mut held = VecDeque::new();

    // Each start with its path in the form in which every name is taken
    // as it is written: the form of the paths that the scan was given,
    // as the tally knows them.
    for (open, path) in starts {
        let names = Arc::new(Names {
            name: path.clone().into_os_string(),
            above: None,
        });
        // Rule 3: a folder that the scan was given is asked where it
        // is, and the folder that is open is what is asked.
        let asked = walk.leave_out.map(|leave_out| {
            let place = leave_out
                .places
                .place_of(&open)
                .map_err(|error| format!("where it is: {error}"));
            (place, leave_out)
        });
        let place = match asked {
            None => None,
            Some((Ok(place), leave_out)) => {
                if leave_out.holds(&place) {
                    if !report(Outcome::LeftOut { path, folder: true }) {
                        return;
                    }
                    continue;
                }
                Some(place)
            }
            Some((Err(why), _)) => {
                if !report(Outcome::PlaceNotTold(why)) {
                    return;
                }
                None
            }
        };
        let levels = vec![Level {
            folder: Arc::new(OpenFolder { open, names }),
            listing: walk.tree.listing(),
            place,
        }];
        if !walk.descend(levels, 0, Some(&mut held)) {
            return;
        }
    }

    // The folders that another program held, each once more, and no
    // sooner than a moment after its first try. The names of the files
    // that were put aside come after them: the queue stays open until
    // this is done.
    while let Some(folder) = held.pop_front() {
        if !waited_until(folder.first_try + SECOND_TRY_AFTER, walk.cancel) {
            return;
        }
        let HeldFolder {
            above,
            place_above,
            name,
            depth,
            ..
        } = folder;
        let outcome = match walk.below(&above, place_above.as_ref(), name, false) {
            Below::Into(next, not_told) => {
                if let Some(why) = not_told
                    && !report(Outcome::PlaceNotTold(why))
                {
                    return;
                }
                // What is in it is walked now. A folder in it that is
                // held is named at once: a second try for it would be
                // one more wait, and whoever holds folders one inside
                // the other would have as many as they like.
                if !walk.descend(vec![next], depth, None) {
                    return;
                }
                continue;
            }
            // Held again, or not to be gone into by now.
            Below::Held(_, outcome) | Below::Not(outcome) => outcome,
        };
        if !report(outcome) {
            return;
        }
    }
}

/// What a walk does with a folder that a listing named.
enum Below {
    /// It goes into it. With it, why the system did not say where the
    /// folder is, if it was asked and did not.
    Into(Level, Option<String>),
    /// It does not, and says this about it.
    Not(Outcome),
    /// Another program holds the folder of this name. This is what is
    /// said of it if it is not tried again, or is held again then.
    Held(OsString, Outcome),
}

impl OpenWalk<'_> {
    /// Walks what is below the folders in `levels`, of which each is in
    /// the one before it and the first lies `base` folders below a
    /// start. A loop that keeps its own list of the folders that it is
    /// in, and does not call itself once for every level: a tree can be
    /// made as deep as somebody likes. It goes into a folder when the
    /// listing names it and comes back for the next name afterwards, so
    /// nothing is collected first, however many names a folder has.
    ///
    /// A folder that another program holds is put into `held` for a
    /// second try, if there is such a place and the scan puts aside as
    /// many, and is named otherwise. `false` if the walk is to stop:
    /// the scan was cancelled or is being taken down.
    fn descend(
        &self,
        mut levels: Vec<Level>,
        base: usize,
        mut held: Option<&mut VecDeque<HeldFolder>>,
    ) -> bool {
        let report = |outcome: Outcome| self.outcomes.send(outcome).is_ok();
        while let Some(level) = levels.last_mut() {
            if self.cancel.is_cancelled() {
                return false;
            }
            let entry = match level.listing.next(&level.folder.open) {
                None => {
                    levels.pop();
                    continue;
                }
                Some(Err(error)) => {
                    // The listing broke off, or never began: what the
                    // folder has besides what was listed is not known.
                    let broken = folder_not_listed(level.folder.names.path(), &error);
                    levels.pop();
                    if !report(broken) {
                        return false;
                    }
                    continue;
                }
                Some(Ok(entry)) => entry,
            };
            let outcome = match entry.kind {
                Kind::Link => Outcome::LinkNotFollowed,
                Kind::Other => Outcome::Skipped(Skipped {
                    path: level.folder.names.path_of(&entry.name),
                    folder: false,
                    reason: SkipReason::SpecialFile,
                    detail: "not a regular file".to_owned(),
                }),
                // What the listing says is asked before the file is
                // opened: by Microsoft's description the opening itself
                // fetches content for some such files. The open file
                // is asked again.
                Kind::File if entry.not_on_this_disk => Outcome::Skipped(Skipped {
                    path: level.folder.names.path_of(&entry.name),
                    folder: false,
                    reason: SkipReason::CloudPlaceholder,
                    detail: "content is not stored on this disk".to_owned(),
                }),
                Kind::File => {
                    let job = OpenJob::Named {
                        folder: Arc::clone(&level.folder),
                        name: entry.name,
                    };
                    if self.jobs.send(job).is_err() {
                        return false;
                    }
                    continue;
                }
                // A folder of which the listing says that it is not on
                // this disk is not gone into: listing it would have a
                // service fetch what is in it, for as long as that
                // service likes and in the name of whoever owns it.
                Kind::Folder if entry.not_on_this_disk => Outcome::Skipped(Skipped {
                    path: level.folder.names.path_of(&entry.name),
                    folder: true,
                    reason: SkipReason::CloudPlaceholder,
                    detail: "what is in it is not stored on this disk".to_owned(),
                }),
                Kind::Folder => {
                    let depth = base + levels.len();
                    let level = &levels[levels.len() - 1];
                    let too_deep = depth > self.max_depth;
                    match self.below(&level.folder, level.place.as_ref(), entry.name, too_deep) {
                        Below::Into(next, not_told) => {
                            levels.push(next);
                            match not_told {
                                Some(why) => Outcome::PlaceNotTold(why),
                                None => continue,
                            }
                        }
                        Below::Not(outcome) => outcome,
                        Below::Held(name, outcome) => match &mut held {
                            Some(held) if self.aside.reserve() => {
                                held.push_back(HeldFolder {
                                    above: Arc::clone(&level.folder),
                                    place_above: level.place.clone(),
                                    name,
                                    depth,
                                    first_try: Instant::now(),
                                });
                                continue;
                            }
                            _ => outcome,
                        },
                    }
                }
            };
            if !report(outcome) {
                return false;
            }
        }
        true
    }

    /// A folder that a listing of `above` named, `name`: opened by its
    /// name from the folder that is open, and passed over if the scan
    /// leaves it out. `place_above` is the place that `above` has or
    /// should have.
    fn below(
        &self,
        above: &Arc<OpenFolder>,
        place_above: Option<&Place>,
        name: OsString,
        too_deep: bool,
    ) -> Below {
        let path = above.names.path_of(&name);
        if too_deep {
            return Below::Not(Outcome::Skipped(Skipped {
                path,
                folder: true,
                reason: SkipReason::TooDeep,
                detail: format!(
                    "it lies more than {} folders below where the scan started, and this scan \
                     goes no deeper",
                    self.max_depth
                ),
            }));
        }
        let open = match self.tree.folder(&above.open, &name) {
            Ok(open) => open,
            // A link has the name since the folder was listed.
            Err(Unopened::Link) => return Below::Not(Outcome::LinkNotFollowed),
            // Held so that nobody else may list it, which Windows says
            // with its number for a file in use.
            Err(Unopened::Failed(error)) if why_not_listed(&error) == SkipReason::InUse => {
                return Below::Held(name, folder_not_listed(path, &error));
            }
            Err(Unopened::Failed(error)) => return Below::Not(folder_not_listed(path, &error)),
            Err(Unopened::NotThere) => {
                return Below::Not(folder_not_walked(
                    path,
                    SkipReason::NotFound,
                    "it was listed, and is not there any more",
                ));
            }
            Err(Unopened::Other(what)) => {
                return Below::Not(folder_not_walked(
                    path,
                    SkipReason::WalkError,
                    &format!("there is {what} where a folder was listed"),
                ));
            }
            // Held with a word to be told first.
            Err(Unopened::Held) => {
                return Below::Held(
                    name,
                    folder_not_walked(
                        path,
                        SkipReason::InUse,
                        "another program holds it back, and the scan does not wait for that",
                    ),
                );
            }
        };
        // Rule 4: the place that the folder should have is put together
        // from names, and only a folder that should lie in a folder to
        // leave out is asked where it is. What counts then is the
        // answer.
        let guess =
            place_above.and_then(|place_above| name.to_str().map(|name| place_above.of(name)));
        let (place, not_told) = match (self.leave_out, guess) {
            (Some(leave_out), Some(guess)) if leave_out.holds(&guess) => {
                match leave_out.places.place_of(&open) {
                    Ok(place) if leave_out.holds(&place) => {
                        return Below::Not(Outcome::LeftOut { path, folder: true });
                    }
                    Ok(place) => (Some(place), None),
                    Err(error) => (None, Some(format!("where it is: {error}"))),
                }
            }
            // No other folder is asked. It keeps the place that it
            // should have, right or not: every file below is asked for
            // its own.
            (_, guess) => (guess, None),
        };
        Below::Into(
            Level {
                folder: Arc::new(OpenFolder {
                    open,
                    names: Arc::new(Names {
                        name,
                        above: Some(Arc::clone(&above.names)),
                    }),
                }),
                listing: self.tree.listing(),
                place,
            },
            not_told,
        )
    }
}

/// Everything the collecting thread accumulates.
struct Tally<'a> {
    /// The paths that the scan was given, as it walks them.
    roots: &'a [PathBuf],
    stats: ScanStats,
    detections: Vec<Detection>,
    recorded: Vec<Recorded>,
    recorded_truncated: bool,
    skipped: Vec<Skipped>,
    skipped_truncated: bool,
    partially_scanned: Vec<PartialScan>,
    partially_scanned_truncated: bool,
    left_out: Vec<LeftOut>,
    left_out_truncated: bool,
    place_not_told_because: Option<String>,
    max_recorded: usize,
}

struct ReportContext {
    started_at: OffsetDateTime,
    duration: Duration,
    cancelled: bool,
    roots: Vec<PathBuf>,
    threads: usize,
    detectors: Vec<crate::detector::DetectorInfo>,
    trust_check: Option<TrustCheckInfo>,
    archives: bool,
}

impl<'a> Tally<'a> {
    fn new(max_recorded: usize, roots: &'a [PathBuf]) -> Self {
        Self {
            roots,
            stats: ScanStats::default(),
            detections: Vec::new(),
            recorded: Vec::new(),
            recorded_truncated: false,
            skipped: Vec::new(),
            skipped_truncated: false,
            partially_scanned: Vec::new(),
            partially_scanned_truncated: false,
            left_out: Vec::new(),
            left_out_truncated: false,
            place_not_told_because: None,
            max_recorded,
        }
    }

    fn record(&mut self, outcome: Outcome, observer: &mut dyn ScanObserver) {
        match outcome {
            Outcome::Scanned { path, result } => {
                let result = *result;
                // A path goes into the report in the form for people. Most
                // files are clean and are not named anywhere.
                let named = !result.partial.is_empty()
                    || result.verdict != Verdict::Clean
                    || !result.findings.is_empty();
                let path = if named {
                    warden_path::into_shown(path)
                } else {
                    path
                };
                self.stats.files_scanned += 1;
                self.stats.bytes_scanned += result.size;
                self.stats.archives_unpacked += u64::from(result.unpacked);
                self.stats.archive_members_scanned += result.members_scanned;
                self.stats.archive_member_bytes += result.member_bytes;
                if !result.partial.is_empty() {
                    self.stats.files_partially_scanned += 1;
                }
                for partial in result.partial {
                    *self
                        .stats
                        .partial_by_reason
                        .entry(partial.reason)
                        .or_insert(0) += 1;
                    if self.partially_scanned.len() < self.max_recorded {
                        self.partially_scanned.push(PartialScan {
                            path: path.clone(),
                            reason: partial.reason,
                            detail: partial.detail,
                        });
                    } else {
                        self.partially_scanned_truncated = true;
                    }
                }
                if let Some(trust) = &result.trust {
                    self.stats.trust_checks += 1;
                    self.stats.files_trusted += u64::from(trust.is_trusted());
                }
                if result.verdict != Verdict::Clean {
                    self.stats.detections += 1;
                    let detection = Detection {
                        path,
                        size: result.size,
                        sha256: warden_sigdb::hex::encode(&result.sha256),
                        verdict: result.verdict,
                        trust: result.trust,
                        findings: result.findings,
                        findings_omitted: result.findings_omitted,
                    };
                    observer.on_detection(&detection);
                    self.detections.push(detection);
                } else if !result.findings.is_empty() {
                    self.stats.files_recorded += 1;
                    let recorded = Recorded {
                        path,
                        size: result.size,
                        sha256: warden_sigdb::hex::encode(&result.sha256),
                        trust: result.trust,
                        findings: result.findings,
                        findings_omitted: result.findings_omitted,
                    };
                    observer.on_recorded(&recorded);
                    if self.recorded.len() < self.max_recorded {
                        self.recorded.push(recorded);
                    } else {
                        self.recorded_truncated = true;
                    }
                }
            }
            Outcome::Skipped(mut skipped) => {
                skipped.path = warden_path::into_shown(skipped.path);
                if skipped.folder {
                    self.stats.folders_skipped += 1;
                    if skipped.reason == SkipReason::InUse {
                        self.stats.folders_held += 1;
                    }
                } else {
                    self.stats.files_skipped += 1;
                }
                *self
                    .stats
                    .skipped_by_reason
                    .entry(skipped.reason)
                    .or_insert(0) += 1;
                observer.on_skipped(&skipped);
                if self.skipped.len() < self.max_recorded {
                    self.skipped.push(skipped);
                } else {
                    self.skipped_truncated = true;
                }
            }
            Outcome::LinkNotFollowed => self.stats.links_not_followed += 1,
            Outcome::Excluded => self.stats.excluded += 1,
            Outcome::LeftOut { path, folder } => {
                let root = self.roots.contains(&path);
                if folder {
                    self.stats.folders_left_out += 1;
                } else {
                    self.stats.files_left_out += 1;
                }
                let left_out = LeftOut {
                    path: warden_path::into_shown(path),
                    folder,
                    root,
                };
                observer.on_left_out(&left_out);
                // A path that somebody asked for by name is always
                // named: there are no more of them than were given.
                if root || self.left_out.len() < self.max_recorded {
                    self.left_out.push(left_out);
                } else {
                    self.left_out_truncated = true;
                }
            }
            Outcome::MoreNames => self.stats.scanned_with_more_names += 1,
            Outcome::PlaceNotTold(why) => {
                self.stats.places_not_told += 1;
                self.place_not_told_because.get_or_insert(why);
            }
        }
    }

    fn progress(&self, elapsed: Duration) -> Progress {
        Progress {
            files_scanned: self.stats.files_scanned,
            bytes_scanned: self.stats.bytes_scanned,
            files_skipped: self.stats.files_skipped,
            detections: self.stats.detections,
            elapsed,
        }
    }

    fn into_report(mut self, context: ReportContext) -> ScanReport {
        // Workers finish in no particular order; sorting makes two scans of
        // the same tree produce the same report.
        self.detections
            .sort_by(|left, right| left.path.cmp(&right.path));
        self.recorded
            .sort_by(|left, right| left.path.cmp(&right.path));
        self.skipped
            .sort_by(|left, right| left.path.cmp(&right.path));
        self.partially_scanned
            .sort_by(|left, right| (&left.path, left.reason).cmp(&(&right.path, right.reason)));
        self.left_out
            .sort_by(|left, right| left.path.cmp(&right.path));

        let seconds = context.duration.as_secs_f64();
        if seconds > 0.0 {
            self.stats.files_per_second = self.stats.files_scanned as f64 / seconds;
            self.stats.megabytes_per_second =
                self.stats.bytes_scanned as f64 / 1_000_000.0 / seconds;
        }

        ScanReport {
            schema: REPORT_SCHEMA,
            engine_version: Name::Borrowed(ENGINE_VERSION),
            started_at: context.started_at,
            finished_at: context.started_at + context.duration,
            duration: context.duration,
            cancelled: context.cancelled,
            roots: context.roots,
            threads: context.threads,
            detectors: context.detectors,
            trust_check: context.trust_check,
            archives: context.archives,
            stats: self.stats,
            detections: self.detections,
            recorded: self.recorded,
            recorded_truncated: self.recorded_truncated,
            skipped: self.skipped,
            skipped_truncated: self.skipped_truncated,
            partially_scanned: self.partially_scanned,
            partially_scanned_truncated: self.partially_scanned_truncated,
            left_out: self.left_out,
            left_out_truncated: self.left_out_truncated,
            place_not_told_because: self.place_not_told_because,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(length: usize, above: Option<Arc<Names>>) -> Arc<Names> {
        let mut names = above;
        for _ in 0..length {
            names = Some(Arc::new(Names {
                name: OsString::from("d"),
                above: names,
            }));
        }
        names.expect("a chain of at least one name")
    }

    #[test]
    fn names_make_a_path_and_a_name_is_put_behind_them_as_it_is_written() {
        let start = Arc::new(Names {
            name: OsString::from(if cfg!(windows) { r"C:\start" } else { "/start" }),
            above: None,
        });
        let below = Arc::new(Names {
            name: OsString::from("one"),
            above: Some(Arc::clone(&start)),
        });
        let separator = std::path::MAIN_SEPARATOR_STR;
        let expected = |names: &[&str]| {
            let mut path = start.name.clone();
            for name in names {
                path.push(separator);
                path.push(name);
            }
            PathBuf::from(path)
        };
        assert_eq!(start.path(), expected(&[]));
        assert_eq!(below.path(), expected(&["one"]));
        assert_eq!(below.path_of(OsStr::new("two")), expected(&["one", "two"]));
        // A name that looks like a path of its own does not take the
        // place of what is before it, as it would if it were joined
        // the usual way.
        let rooted = if cfg!(windows) { r"C:\other" } else { "/other" };
        assert_eq!(
            below.path_of(OsStr::new(rooted)),
            expected(&["one", rooted])
        );
        // A start that ends with the stroke gets no second one.
        let top = Names {
            name: OsString::from(separator),
            above: None,
        };
        // As text: two paths that differ in nothing but a doubled
        // stroke are the same path to a comparison of paths.
        assert_eq!(
            top.path_of(OsStr::new("name")).as_os_str(),
            OsStr::new(&format!("{separator}name"))
        );
    }

    /// A chain of names as long as nobody's tree is deep comes down
    /// without one call inside the other for every link: on a thread
    /// with a small stack, where that would not fit.
    #[test]
    fn a_chain_of_names_of_any_length_comes_down_in_a_loop() {
        const LINKS: usize = 200_000;
        let dropped = thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(|| {
                // Held once: all of it goes.
                drop(chain(LINKS, None));
                // Held twice from the middle down: the upper half stays
                // for as long as the other holder has it, and goes with
                // that one.
                let upper = chain(LINKS, None);
                let lower = chain(LINKS, Some(Arc::clone(&upper)));
                drop(lower);
                assert_eq!(Arc::strong_count(&upper), 1);
                assert_eq!(upper.path().iter().count(), LINKS);
                drop(upper);
            })
            .expect("a thread")
            .join();
        assert!(dropped.is_ok());
    }
}
