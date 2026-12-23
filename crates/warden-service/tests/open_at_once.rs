//! How many files a scan that walks on what is open has open at a time.
//!
//! Such a scan keeps folders open: one for every level that the walk is
//! in, and one for every name that waits to be read. A process may have
//! only so many files open, about a thousand on Linux unless it was
//! given more, and a folder that cannot be opened for that reason is a
//! folder that is not scanned. So there are two bounds, on how deep such
//! a walk goes and on how many names wait, and this counts what they
//! come to.
//!
//! Counted on Linux, where a process can ask what it has open: the
//! entries of `/proc/self/fd`. The walk and its queue are the same code
//! on every system, and on Linux a level costs two open files where on
//! Windows it costs one handle. One test, in a program of its own:
//! other tests in the same program would have files of theirs open
//! meanwhile, and the count would be of them too.
//!
//! Nothing here is malware: see `common`.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

mod common;

use std::ffi::OsStr;
use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{fixture, folder, scanner};
use warden_engine::{
    CancelToken, Detector, DetectorError, FileView, Finding, NoObserver, ScanOptions, ScanReport,
    Scanner, Session, Start,
};
use warden_service::places::{
    DEEPEST, Listing, System, Tree, Unopened, of_this_computer, open_to_ask,
};

/// How many files this process has open at this moment. The look itself
/// is one of them.
fn open_now() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}

/// A system that looks at how many files the process has open whenever
/// a scan opens something by a name, before it is opened, and keeps the
/// most that it saw. It can take its time over every file, so that the
/// walk runs as far ahead of the readers as it is let.
struct Counting<'a> {
    real: &'a dyn System,
    most: AtomicUsize,
    slow: Duration,
}

impl<'a> Counting<'a> {
    fn new(real: &'a dyn System, slow: Duration) -> Self {
        Self {
            real,
            most: AtomicUsize::new(0),
            slow,
        }
    }

    fn look(&self) {
        self.most.fetch_max(open_now(), Ordering::SeqCst);
    }
}

impl Tree for Counting<'_> {
    fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        self.look();
        self.real.folder(folder, name)
    }

    fn listing(&self) -> Box<dyn Listing> {
        self.real.listing()
    }

    fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        self.look();
        std::thread::sleep(self.slow);
        self.real.file(folder, name)
    }
}

/// Four readers, whatever the machine has. A scan by paths lets 64
/// paths wait for every reader, which would be 256 here: twice what a
/// scan on what is open lets wait.
const READERS: usize = 4;

fn with_four_readers() -> Scanner {
    scanner().with_options(ScanOptions {
        threads: READERS,
        ..ScanOptions::default()
    })
}

/// A scan of the folder at `root` on what is open, as deep as a scan of
/// the service goes, and how many more files the process had open at
/// the most during it than before it.
fn scanned(root: &Path, slow: Duration) -> (ScanReport, usize) {
    let system = of_this_computer();
    let counting = Counting::new(&*system, slow);
    let before = open_now();
    let place = system.place_of(&open_to_ask(root).unwrap()).unwrap();
    let start = Start {
        folder: system.open_to_list(&place).unwrap(),
        shown: root.to_path_buf(),
    };
    let report = with_four_readers()
        .scan_open_folders(
            vec![start],
            &counting,
            &mut NoObserver,
            &CancelToken::new(),
            None,
            DEEPEST,
        )
        .unwrap();
    assert_eq!(open_now(), before, "the scan left something open");
    let most = counting.most.load(Ordering::SeqCst);
    (report, most.saturating_sub(before))
}

#[test]
fn a_scan_on_what_is_open_has_no_more_open_at_a_time_than_its_bounds_allow() {
    // Wide: many folders with one file each, and readers that take
    // their time. The walk is ahead of them at once, and every name
    // that waits keeps another folder open.
    const FOLDERS: u32 = 1_200;
    // What the engine lets wait, whatever the number of readers: its
    // `NAMES_WAITING_AT_MOST`.
    const WAITING: usize = 128;
    let (_keep, dir) = folder();
    for number in 0..FOLDERS {
        let one = dir.join(format!("folder {number:04}"));
        fs::create_dir(&one).unwrap();
        fs::write(one.join("file.bin"), fixture(number, 64)).unwrap();
    }
    let (report, most) = scanned(&dir, Duration::from_millis(1));
    assert_eq!(report.stats.files_scanned, u64::from(FOLDERS));
    assert_eq!(report.stats.files_skipped + report.stats.folders_skipped, 0);
    println!(
        "{FOLDERS} folders with one file each, {READERS} readers: at the most {most} more open \
         files than before the scan"
    );
    // One folder for every name that waits and for every reader that
    // has taken one. Besides, for a moment each: the folder where the
    // scan starts and the one that is being listed, each with its
    // listing; what each reader and the walk look at before they open
    // it; the file that each reader reads; and these looks themselves.
    let besides = 2 * 2 + (READERS + 1) + READERS + (READERS + 1);
    assert!(
        most <= WAITING + READERS + besides,
        "{most} open files at a time"
    );
    // And the walk did run ahead: otherwise this counted nothing.
    assert!(most >= WAITING, "only {most} open files at a time");

    // Deep: one folder in the other, as deep as a scan of the service
    // goes, with a file in each. Every level is an open folder and its
    // listing.
    let (_keep, dir) = folder();
    let mut at = dir.clone();
    fs::write(at.join("file.bin"), fixture(0, 64)).unwrap();
    for level in 1..=DEEPEST {
        at.push("d");
        fs::create_dir(&at).unwrap();
        fs::write(
            at.join("file.bin"),
            fixture(u32::try_from(level).unwrap(), 64),
        )
        .unwrap();
    }
    let (report, most) = scanned(&dir, Duration::ZERO);
    assert_eq!(report.stats.files_scanned, DEEPEST as u64 + 1);
    assert_eq!(report.stats.files_skipped + report.stats.folders_skipped, 0);
    println!(
        "{DEEPEST} folders one in the other with a file in each, {READERS} readers: at the \
         most {most} more open files than before the scan"
    );
    let levels = 2 * (DEEPEST + 1);
    assert!(most <= levels + besides, "{most} open files at a time");
    // The deepest folder was opened with every level above it open.
    assert!(most >= 2 * DEEPEST, "only {most} open files at a time");

    // And a reader lets go of the folder before it reads the file: a
    // folder is held for as long as a name in it waits to be opened,
    // and not for as long as its files take to be read. One file in the
    // folder where the scan starts, and a reader that looks at what is
    // open while it has the file, a moment after the walk has come to
    // its end.
    let (_keep, dir) = folder();
    fs::write(dir.join("file.bin"), fixture(0, 64)).unwrap();
    let system = of_this_computer();
    let seen = Arc::new(AtomicUsize::new(0));
    let looking = Scanner::builder()
        .detector(Looking(Arc::clone(&seen)))
        .options(ScanOptions {
            threads: 1,
            ..ScanOptions::default()
        })
        .build();
    let before = open_now();
    let place = system.place_of(&open_to_ask(&dir).unwrap()).unwrap();
    let start = Start {
        folder: system.open_to_list(&place).unwrap(),
        shown: dir.clone(),
    };
    let report = looking
        .scan_open_folders(
            vec![start],
            &*system,
            &mut NoObserver,
            &CancelToken::new(),
            None,
            DEEPEST,
        )
        .unwrap();
    assert_eq!(report.stats.files_scanned, 1);
    // The file that is being read, and nothing else.
    assert_eq!(seen.load(Ordering::SeqCst), before + 1);
}

/// A detector that finds nothing, and notes how many files the process
/// has open while it has a file, a moment after it was handed it.
struct Looking(Arc<AtomicUsize>);

impl Detector for Looking {
    fn id(&self) -> &'static str {
        "looking"
    }

    fn session(&self) -> Box<dyn Session + '_> {
        Box::new(self)
    }
}

impl Session for &Looking {
    fn inspect(&mut self, _file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        std::thread::sleep(Duration::from_millis(200));
        self.0.store(open_now(), Ordering::SeqCst);
        Ok(Vec::new())
    }
}
