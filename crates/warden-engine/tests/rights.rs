//! A scan that reads with rights it was handed.
//!
//! The rights here are a stand-in that changes nothing about what a
//! thread may open. It keeps count: on which thread it was taken on, how
//! often, and whether each time was followed by laying it down on the
//! same thread. That shows where the engine has the rights on, and that
//! it does nothing with them missing. That a file which the rights do not
//! open stays closed takes real rights of a second user, and is shown on
//! Windows by the tests of the service.
//!
//! Only a scan on what is open is handed rights: it is the scan that a
//! service makes for a caller. So these scans walk on what is open,
//! over a tree that is a stand-in too, see `common`. What such a scan
//! starts at is open when the scan is handed it. With whose rights that
//! was opened is for whoever hands it over, and is tested with the
//! service, which does.
//!
//! Nothing here is malware. The detector reacts to a marker string.

#![allow(clippy::unwrap_used)]

mod common;

use std::cell::Cell;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, ThreadId};

use common::{ByNames, DEEP_ENOUGH};
use warden_engine::rights;
use warden_engine::{
    ByName, CancelToken, Confidence, Detector, DetectorError, FileView, Finding, NoObserver,
    Rights, ScanError, ScanReport, Scanner, Session, Sha256, SkipReason, ThreatCategory,
    TrustAnswer, TrustCheck, TrustCheckInfo, Verdict, Whose,
};

const MARKER: &[u8] = b"WARDEN-TEST-MATCHES-A-PUBLISHED-RULE";

thread_local! {
    /// Whether this thread has the stand-in rights on.
    static ON: Cell<bool> = const { Cell::new(false) };
}

fn rights_are_on() -> bool {
    ON.with(Cell::get)
}

/// Rights that keep count, and that can be told after how many times
/// they stop letting themselves be taken on.
struct Counted {
    /// How often they may still be taken on.
    left: AtomicUsize,
    /// How often each thread took them on.
    taken: Mutex<HashMap<ThreadId, usize>>,
    laid_down: AtomicUsize,
}

impl Counted {
    fn new() -> Self {
        Self::that_last(usize::MAX)
    }

    fn that_last(times: usize) -> Self {
        Self {
            left: AtomicUsize::new(times),
            taken: Mutex::new(HashMap::new()),
            laid_down: AtomicUsize::new(0),
        }
    }

    /// How often this thread took them on, and all other threads
    /// together.
    fn taken(&self) -> (usize, usize) {
        let taken = self.taken.lock().unwrap();
        let here = taken.get(&thread::current().id()).copied().unwrap_or(0);
        (here, taken.values().sum::<usize>() - here)
    }

    fn laid_down(&self) -> usize {
        self.laid_down.load(Ordering::SeqCst)
    }
}

impl Rights for Counted {
    fn take_on(&self) -> io::Result<()> {
        let may = self
            .left
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            });
        if may.is_err() {
            return Err(io::Error::other("the stand-in refuses"));
        }
        // Never one pair inside another.
        assert!(!ON.replace(true), "taken on twice on one thread");
        *self
            .taken
            .lock()
            .unwrap()
            .entry(thread::current().id())
            .or_insert(0) += 1;
        Ok(())
    }

    fn lay_down(&self) {
        // On the thread that took them on, and only after it did.
        assert!(ON.replace(false), "laid down without being on");
        self.laid_down.fetch_add(1, Ordering::SeqCst);
    }
}

/// A detector that reacts to the marker, counts the files it is shown,
/// and insists on being run with the program's own rights.
struct Published {
    seen: AtomicUsize,
}

impl Published {
    fn new() -> Self {
        Self {
            seen: AtomicUsize::new(0),
        }
    }
}

impl Detector for Published {
    fn id(&self) -> &'static str {
        "published"
    }

    fn needs_content(&self) -> bool {
        true
    }

    fn session(&self) -> Box<dyn Session + '_> {
        // Set up before any file is opened, and not with the rights on.
        assert!(!rights_are_on());
        Box::new(self)
    }
}

impl Session for &Published {
    fn inspect(&mut self, file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        assert!(!rights_are_on(), "a detector ran with the rights on");
        self.seen.fetch_add(1, Ordering::SeqCst);
        let matches = file
            .content()
            .is_some_and(|content| content.windows(MARKER.len()).any(|window| window == MARKER));
        if !matches {
            return Ok(Vec::new());
        }
        Ok(vec![
            Finding::new(
                "published",
                "Test.Published",
                ThreatCategory::Malware,
                Confidence::High,
                vec!["contains a marker".to_owned()],
            )
            .yielding_to_trust(),
        ])
    }
}

/// A check that trusts nothing, and notes what it was handed.
struct Asked {
    /// How often it was asked with rights, and without.
    with: Arc<AtomicUsize>,
    without: Arc<AtomicUsize>,
}

impl TrustCheck for Asked {
    fn describe(&self) -> TrustCheckInfo {
        TrustCheckInfo {
            available: true,
            trust_list: "00".repeat(32),
            publishers: 0,
            network: warden_engine::NetworkUse::Never,
        }
    }

    fn check(&self, _open: &fs::File, _sha256: &Sha256, by_name: ByName<'_>) -> TrustAnswer {
        // Called with the program's own rights, and handed the scan's.
        assert!(!rights_are_on(), "the check was called with the rights on");
        // Both scans that this check is asked in may go by a file's
        // path: the one on what is open, which reads with rights that
        // it was handed, and the one by paths, with the program's own.
        let (path, rights) = match by_name {
            ByName::As(path, rights) => {
                self.with.fetch_add(1, Ordering::SeqCst);
                (path, Some(rights))
            }
            ByName::AsItself(path) => {
                self.without.fetch_add(1, Ordering::SeqCst);
                (path, None)
            }
            ByName::Never => panic!("a scan that may go by a file's path handed its check none"),
        };
        // What it opens, it opens with them.
        let opened = rights::with(rights, || {
            assert_eq!(rights_are_on(), rights.is_some());
            fs::File::open(path).is_ok()
        });
        assert!(opened.unwrap());
        TrustAnswer::NotTrusted {
            reason: "no_signature".into(),
            detail: "no signature was found".to_owned(),
        }
    }
}

/// Twelve files in three folders under `root`, one of them with the
/// marker.
const FILES: usize = 12;

fn tree(root: &Path) {
    for folder in ["a", "b/deeper", "c"] {
        fs::create_dir_all(root.join(folder)).unwrap();
        for index in 0..4 {
            fs::write(
                root.join(folder).join(format!("file-{index}.txt")),
                format!("nothing in {folder} number {index}"),
            )
            .unwrap();
        }
    }
    fs::write(root.join("a").join("file-0.txt"), MARKER).unwrap();
}

fn scanner_with(published: &Arc<Published>) -> Scanner {
    Scanner::builder()
        .shared_detector(Arc::clone(published) as Arc<dyn Detector>)
        .build()
}

/// A scan of what is at `roots`, on what is open, that reads with
/// `rights`. The starts are opened here, before the scan and without
/// the rights.
fn scan_as(scanner: &Scanner, roots: &[&Path], rights: &Counted) -> Result<ScanReport, ScanError> {
    let tree = ByNames::new();
    let starts = roots.iter().map(|root| tree.start(root)).collect();
    scanner.scan_open_folders_as(
        starts,
        &tree,
        &mut NoObserver,
        &CancelToken::new(),
        Whose::Theirs(rights),
        None,
        DEEP_ENOUGH,
    )
}

#[test]
fn the_rights_are_on_where_the_scan_lists_and_opens_and_nowhere_else() {
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    tree(dir.path());
    fs::write(other.path().join("one-more.txt"), "nothing").unwrap();
    let published = Arc::new(Published::new());
    let scanner = scanner_with(&published);
    let rights = Counted::new();

    let report = scan_as(&scanner, &[dir.path(), other.path()], &rights).unwrap();

    // The scan is the scan it would have been.
    assert_eq!(report.stats.files_scanned as usize, FILES + 1);
    assert_eq!(report.stats.detections, 1);
    assert_eq!(report.stats.files_skipped, 0);
    assert_eq!(published.seen.load(Ordering::SeqCst), FILES + 1);

    // On the thread that asked for the scan: never. What the scan
    // starts at was handed to it open. On the others: once for the
    // thread that lists, for as long as it walks, and once for every
    // file that was opened.
    assert_eq!(rights.taken(), (0, 1 + FILES + 1));
    // Every time they were taken on, they were laid down again. That it
    // was on the same thread, and never one time inside another, the
    // stand-in checks as it goes.
    assert_eq!(rights.laid_down(), 1 + FILES + 1);
    assert!(!rights_are_on());
}

/// With rights that cannot be taken on, the thread that lists does not
/// list, and nothing is read: the scan does not go on with the
/// program's own rights in their place. The report says so. A scan that
/// found nothing because it looked at nothing must not read like a
/// clean one.
///
/// What comes before the listing is not the engine's. A scan on what is
/// open is handed its starts open. The service opens them, with the
/// rights of the scan, and ends the scan before it starts if they
/// cannot be taken on: see its test
/// `rights_that_cannot_be_taken_on_end_the_scan_before_it_looks_at_anything`.
#[test]
fn a_thread_that_cannot_take_them_on_lists_nothing() {
    let dir = tempfile::tempdir().unwrap();
    tree(dir.path());
    let published = Arc::new(Published::new());
    let scanner = scanner_with(&published);
    let rights = Counted::that_last(0);

    let report = scan_as(&scanner, &[dir.path()], &rights).unwrap();

    assert_eq!(report.stats.files_scanned, 0);
    assert_eq!(published.seen.load(Ordering::SeqCst), 0);
    assert_eq!(report.stats.folders_skipped, 1);
    assert_eq!(report.skipped.len(), 1);
    let skipped = &report.skipped[0];
    assert!(skipped.folder);
    assert_eq!(skipped.reason, SkipReason::InternalError);
    assert!(
        skipped.detail.starts_with("no folder was listed: ")
            && skipped.detail.ends_with("the stand-in refuses"),
        "{}",
        skipped.detail
    );
    assert_eq!(rights.laid_down(), 0);
}

#[test]
fn a_file_is_not_opened_without_them() {
    let dir = tempfile::tempdir().unwrap();
    tree(dir.path());
    let published = Arc::new(Published::new());
    let scanner = scanner_with(&published);
    // Enough for the thread that lists, and for three files.
    let rights = Counted::that_last(1 + 3);

    let report = scan_as(&scanner, &[dir.path()], &rights).unwrap();

    // Three were opened and scanned. Every other file is in the report
    // as not opened, and no detector saw it.
    assert_eq!(report.stats.files_scanned, 3);
    assert_eq!(published.seen.load(Ordering::SeqCst), 3);
    assert_eq!(report.stats.files_skipped as usize, FILES - 3);
    assert_eq!(report.skipped.len(), FILES - 3);
    for skipped in &report.skipped {
        assert!(!skipped.folder);
        assert_eq!(skipped.reason, SkipReason::InternalError);
        assert!(
            skipped.detail.starts_with("not opened: ")
                && skipped.detail.ends_with("the stand-in refuses"),
            "{}",
            skipped.detail
        );
    }
    assert_eq!(rights.laid_down(), 1 + 3);
}

#[test]
fn the_check_of_a_signature_is_handed_the_rights_of_the_scan() {
    let dir = tempfile::tempdir().unwrap();
    tree(dir.path());
    let (with, without) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let published = Arc::new(Published::new());
    let scanner = Scanner::builder()
        .shared_detector(Arc::clone(&published) as Arc<dyn Detector>)
        .trust(Asked {
            with: Arc::clone(&with),
            without: Arc::clone(&without),
        })
        .build();
    let rights = Counted::new();

    let report = scan_as(&scanner, &[dir.path()], &rights).unwrap();

    // One file has a finding that yields, so the check was asked once,
    // and it was handed the rights that the file was opened with.
    assert_eq!(report.stats.trust_checks, 1);
    assert_eq!(
        (with.load(Ordering::SeqCst), without.load(Ordering::SeqCst)),
        (1, 0)
    );
    assert_eq!(report.detections.len(), 1);
    assert_eq!(report.detections[0].verdict, Verdict::Malicious);
    // The check's own opening is one more time that they were on.
    assert_eq!(rights.taken(), (0, 1 + FILES + 1));

    // A scan with the program's own rights has none to hand over: here
    // the one that goes by paths, which hands the check each path.
    let plain = scanner
        .scan(
            &[dir.path().to_path_buf()],
            &mut NoObserver,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(plain.stats.trust_checks, 1);
    assert_eq!(
        (with.load(Ordering::SeqCst), without.load(Ordering::SeqCst)),
        (1, 1)
    );
}
