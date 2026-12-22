use std::any::Any;
use std::ffi::OsStr;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Arc;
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
use crate::rights::{self, Rights, Taken};
use crate::session::{FileResult, Looked, ScanSession, Unanswered};
use crate::trust::{TrustCheck, TrustCheckInfo};
use crate::verdict::VerdictPolicy;
use crate::{ENGINE_VERSION, REPORT_SCHEMA};

/// How often the observer hears about progress.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
/// Queue slots per worker. Bounded queues give back-pressure: the walker
/// cannot run far ahead of the workers and fill memory with paths.
const QUEUE_SLOTS_PER_THREAD: usize = 64;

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

        let threads = self.options.effective_threads();
        let queue_slots = threads * QUEUE_SLOTS_PER_THREAD;
        let (job_sender, job_receiver) = bounded::<PathBuf>(queue_slots);
        let (outcome_sender, outcome_receiver) = bounded::<Outcome>(queue_slots);

        let started_at = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let mut tally = Tally::new(self.options.max_recorded_skips, &exact_roots);

        thread::scope(|scope| {
            let walker_outcomes = outcome_sender.clone();
            let roots = &exact_roots;
            let excludes = &excludes;
            scope.spawn(move || {
                walk_guarded(
                    roots,
                    excludes,
                    leave_out,
                    &job_sender,
                    &walker_outcomes,
                    cancel,
                    rights,
                );
            });
            for _ in 0..threads {
                let jobs = job_receiver.clone();
                let outcomes = outcome_sender.clone();
                scope.spawn(move || self.work(&jobs, &outcomes, cancel, rights, leave_out));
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
        Ok(tally.into_report(ReportContext {
            started_at,
            duration,
            cancelled: cancel.is_cancelled(),
            roots: exact_roots
                .iter()
                .cloned()
                .map(warden_path::into_shown)
                .collect(),
            threads,
            detectors: self.detectors(),
            trust_check: self.trust_info.clone(),
            archives: self.options.archives.unpacks(),
        }))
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
                        return;
                    }
                    Outcome::Scanned { path, result }
                }
                // The scan was cancelled while this file was being read.
                // It is left, like the files that were never reached.
                Ok(Ok(Looked::Abandoned)) => continue,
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
                Err(payload) => {
                    // Whatever the detectors were in the middle of is gone;
                    // start them afresh for the next file.
                    session = ScanSession::for_scan(self, cancel, rights, leave_out);
                    Outcome::Skipped(Skipped {
                        path,
                        folder: false,
                        reason: SkipReason::InternalError,
                        detail: format!(
                            "checking this file panicked: {}",
                            panic_message(&*payload)
                        ),
                    })
                }
            };
            if outcomes.send(outcome).is_err() {
                return;
            }
        }
    }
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
                    let reason = match error.io_error().map(io::Error::kind) {
                        Some(io::ErrorKind::PermissionDenied) => SkipReason::AccessDenied,
                        Some(io::ErrorKind::NotFound) => SkipReason::NotFound,
                        _ => SkipReason::WalkError,
                    };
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
