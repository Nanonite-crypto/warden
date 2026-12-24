//! The two walks of a scan, held against each other.
//!
//! A scan by paths lists a folder by its path and opens each file by its
//! path. A scan that walks on what is open is handed open folders, and
//! opens every folder and every file by its one name from the open
//! folder that it was listed in: the engine's `tree` says why. The
//! second is for a scan that reads with the service's own rights. It has
//! to find what the first finds and say of it what the first says, and
//! it must not read what somebody puts in the way between a listing and
//! an opening, which the first does.
//!
//! Nothing here is malware: see `common`.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{
    Asked, Counted, FAULT, GivesWay, NotesWhatItIsHanded, PUBLISHED, fixture, folder,
    rights_are_on, scanner, scanner_that_checks_its_rights,
    scanner_that_steps_in_before_its_first_file, threat,
};
use warden_engine::{
    CancelToken, LeaveOut, NoObserver, ScanError, ScanObserver, ScanOptions, ScanReport, Scanner,
    SkipReason, Skipped, Start, Whose,
};
use warden_service::places::{
    DEEPEST, Entry, Listing, Place, System, Tree, Unopened, of_this_computer, open_to_ask,
};

/// How deep the walks go where a test is not about how deep they go.
const DEEP_ENOUGH: usize = 64;

/// A scan of `root` by its paths: the command line's own scan, and the
/// control for what the two walks have in common. It reads with the
/// program's own rights and leaves no folder out by where it is. Only
/// the walk on what is open does those, so what it does there is held
/// against what a test expects, and not against this.
fn by_its_paths(scanner: &Scanner, root: &Path) -> ScanReport {
    scanner
        .scan(&[root.to_path_buf()], &mut NoObserver, &CancelToken::new())
        .unwrap()
}

/// The folder at `root`, open to be walked from, with `root` as the
/// path to show for it.
fn start_at(root: &Path, system: &dyn System) -> Start {
    // Where it is, is asked of the computer: `system` may be a stand-in
    // that does not say.
    let place = of_this_computer()
        .place_of(&open_to_ask(root).unwrap())
        .unwrap();
    Start::Folder {
        open: system.open_to_list(&place).unwrap(),
        shown: root.to_path_buf(),
    }
}

/// A scan from the folder at `root` on what is open, which leaves out
/// the folders at `left_out`, and for which `tree` opens.
fn on_what_is_open(
    scanner: &Scanner,
    root: &Path,
    system: &dyn System,
    tree: &dyn Tree,
    left_out: &[Place],
    max_depth: usize,
) -> ScanReport {
    scanner
        .scan_open_folders(
            vec![start_at(root, system)],
            tree,
            &mut NoObserver,
            &CancelToken::new(),
            Some(LeaveOut {
                folders: left_out,
                places: system,
            }),
            max_depth,
        )
        .unwrap()
}

/// Waits until no other program holds a file in the tree at `root`
/// back. On a computer with a resident antivirus a new file can be held
/// for a moment after it was written. The walk by paths waits for such
/// a file where it opens it, and the walk on what is open does not wait
/// and names it: that difference is the third step's, and what these
/// tests ask is what the two walks do with files that nobody holds.
fn when_nobody_holds_a_file_in(root: &Path, system: &dyn System) {
    for _ in 0..100 {
        let report = on_what_is_open(&scanner(), root, system, system, &[], DEEPEST);
        let held = report
            .skipped
            .iter()
            .filter(|skipped| skipped.reason == SkipReason::HeldBack)
            .count();
        if held == 0 {
            return;
        }
        println!("{held} files were held back by another program; the test waits for that");
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("files in the tree of the test were held back for ten seconds");
}

/// A report without what no two scans have in common: when it ran, how
/// long, and how fast that makes it.
fn but_for_its_times(report: &ScanReport) -> serde_json::Value {
    let mut json = serde_json::to_value(report).unwrap();
    for field in ["started_at", "finished_at", "duration_ms"] {
        assert!(!json[field].is_null(), "{field}");
        json[field] = serde_json::Value::Null;
    }
    for field in ["files_per_second", "megabytes_per_second"] {
        assert!(!json["stats"][field].is_null(), "{field}");
        json["stats"][field] = serde_json::Value::Null;
    }
    json
}

/// A name that is no text.
fn no_text() -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(b"no text \xff in its name.bin".to_vec())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let mut name: Vec<u16> = "no text ".encode_utf16().collect();
        // Half of a pair of units.
        name.push(0xd800);
        name.extend(" in its name.bin".encode_utf16());
        OsString::from_wide(&name)
    }
}

/// A link at `at` that leads to the folder `to`, of the kind that takes
/// no right to make.
fn link_to_a_folder(to: &Path, at: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(to, at).unwrap();
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(at)
            .arg(to)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }
}

/// A link at `at` that leads to the file `to`. On Windows that takes a
/// right which not every account has: `false` if it could not be made.
fn link_to_a_file(to: &Path, at: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(to, at).unwrap();
        true
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(to, at).is_ok()
    }
}

/// Takes away the right to list a folder. `false` if whoever runs the
/// test lists it all the same: both walks then go into it, and say the
/// same of it in another way.
fn close(folder: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(folder, fs::Permissions::from_mode(0o000)).unwrap();
    }
    #[cfg(windows)]
    icacls(folder, &["/deny", "*S-1-1-0:(RD)"]);
    fs::read_dir(folder).is_err()
}

/// Gives it back, so that the folder of the test can be removed.
fn open_again(folder: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(windows)]
    icacls(folder, &["/remove:d", "*S-1-1-0"]);
}

#[cfg(windows)]
fn icacls(folder: &Path, arguments: &[&str]) {
    let status = std::process::Command::new("icacls")
        .arg(folder)
        .args(arguments)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "icacls {arguments:?}");
}

/// A tree with everything in it that a walk can come to, in `dir`:
/// where it begins, the folder in it that a scan is to leave out, and
/// the folder that is to be closed.
struct Everything {
    root: PathBuf,
    left_out: PathBuf,
    closed: PathBuf,
    /// How many links there are in the tree: two, or one where the
    /// link to a file could not be made.
    links: u64,
}

fn a_tree_with_everything(dir: &Path) -> Everything {
    let root = dir.join("tree");
    // Clean files and files that the database names, side by side.
    common::tree(&root.join("plain"), 12, 5);
    // A folder with nothing in it.
    fs::create_dir_all(root.join("nothing in it")).unwrap();
    // A path that is longer than Windows takes one without being told,
    // with a file at its end.
    let mut long = root.join("long");
    for level in 0..8 {
        long.push(format!(
            "a folder with a name of some length, number {level:02}"
        ));
    }
    fs::create_dir_all(&long).unwrap();
    fs::write(long.join("at the end.bin"), threat(100)).unwrap();
    // A name that is no text, with a finding in it, so that the report
    // has to name it.
    fs::write(root.join(no_text()), threat(101)).unwrap();
    // Links, to a folder and to a file outside the tree. Neither walk
    // goes through one, and what they lead to is in no report.
    let outside = dir.join("outside");
    common::tree(&outside, 2, 3);
    link_to_a_folder(&outside, &root.join("a link to a folder"));
    let mut links = 1;
    if link_to_a_file(
        &outside.join("found").join("00000.bin"),
        &root.join("a link to a file.bin"),
    ) {
        links += 1;
    }
    // A folder that may not be listed, with a finding below it.
    let closed = root.join("closed");
    fs::create_dir_all(closed.join("deeper")).unwrap();
    fs::write(closed.join("deeper").join("hidden.bin"), threat(102)).unwrap();
    // A folder that the scan leaves out, with findings in and below it.
    let left_out = root.join("left out");
    fs::create_dir_all(left_out.join("deeper")).unwrap();
    fs::write(left_out.join("in it.bin"), threat(103)).unwrap();
    fs::write(left_out.join("deeper").join("below it.bin"), threat(104)).unwrap();
    // And a file next to all of it.
    fs::write(root.join("beside.bin"), fixture(9, 300)).unwrap();
    // Something that has a name and is no file, where the system has
    // such a thing that a test can make.
    #[cfg(unix)]
    drop(std::os::unix::net::UnixListener::bind(root.join("a socket")).unwrap());
    // And on Windows a file that is marked as one whose content is not
    // on this disk. The mark is one that a program may set, and it is
    // all that is made here. The walk by paths learns it from the open
    // file, the walk on what is open from the listing already.
    #[cfg(windows)]
    {
        let elsewhere = root.join("kept elsewhere.bin");
        fs::write(&elsewhere, threat(105)).unwrap();
        let marked = std::process::Command::new("attrib")
            .arg("+O")
            .arg(&elsewhere)
            .output()
            .unwrap();
        assert!(marked.status.success(), "{marked:?}");
    }
    Everything {
        root,
        left_out,
        closed,
        links,
    }
}

#[test]
fn both_walks_say_the_same_of_a_tree_with_everything_in_it() {
    let (_keep, dir) = folder();
    let everything = a_tree_with_everything(&dir);
    let system = of_this_computer();
    let scanner = scanner();
    let left_out = [system
        .place_of(&open_to_ask(&everything.left_out).unwrap())
        .unwrap()];
    when_nobody_holds_a_file_in(&everything.root, &*system);
    let closed = close(&everything.closed);

    let by_paths = by_its_paths(&scanner, &everything.root);
    let whole = on_what_is_open(
        &scanner,
        &everything.root,
        &*system,
        &*system,
        &[],
        DEEP_ENOUGH,
    );
    let on_open = on_what_is_open(
        &scanner,
        &everything.root,
        &*system,
        &*system,
        &left_out,
        DEEP_ENOUGH,
    );
    // Before anything can fail: the folder of the test has to go away
    // again.
    open_again(&everything.closed);
    println!(
        "the tree with everything in it: the folder that may not be listed was closed to \
         whoever runs this, {closed}; links in it, {}",
        everything.links
    );

    // With nothing to leave out, the two walks say the same of it.
    assert_eq!(but_for_its_times(&whole), but_for_its_times(&by_paths));
    // With the folder left out, which only the walk on what is open
    // does, the two files in it are what is missing.
    assert_eq!(whole.stats.files_scanned, on_open.stats.files_scanned + 2);
    assert_eq!(whole.stats.folders_left_out, 0);

    // And what the reports are, so that two empty ones are not taken
    // for agreement.
    let stats = &on_open.stats;
    assert_eq!(stats.links_not_followed, everything.links);
    // The system has no place for a name that is no text, so the file
    // of that name was not asked where it is, and was scanned.
    assert_eq!(stats.places_not_told, 1);
    assert_eq!(stats.folders_left_out, 1);
    assert_eq!(stats.files_left_out, 0);
    assert_eq!(on_open.left_out.len(), 1);
    assert!(on_open.left_out[0].folder && !on_open.left_out[0].root);
    assert!(
        on_open.left_out[0].path.ends_with("left out"),
        "{:?}",
        on_open.left_out[0].path
    );
    assert!(
        on_open
            .detections
            .iter()
            .any(|detection| detection.path.file_name() == Some(&*no_text())),
        "{:?}",
        on_open.detections
    );
    assert!(
        on_open
            .detections
            .iter()
            .any(|detection| detection.path.ends_with("at the end.bin")
                && detection.path.as_os_str().len() > 260),
        "{:?}",
        on_open.detections
    );
    // The one thing in the tree that has a name and is not read: a
    // socket, or on Windows the file whose content is said to be
    // elsewhere.
    let (not_read, why) = if cfg!(windows) {
        ("kept elsewhere.bin", SkipReason::CloudPlaceholder)
    } else {
        ("a socket", SkipReason::SpecialFile)
    };
    assert_eq!(stats.files_skipped, 1);
    assert_eq!(stats.skipped_by_reason[&why], 1);
    let named = on_open
        .skipped
        .iter()
        .find(|skipped| !skipped.folder)
        .unwrap();
    assert!(named.path.ends_with(not_read), "{named:?}");
    if closed {
        // Twelve clean files and the one beside them, and seven
        // findings: five among the plain files, one at the end of the
        // long path, one under the name that is no text. The folder
        // that may not be listed is one entry, counted as a folder,
        // and what is in it is in no count.
        assert_eq!((stats.files_scanned, stats.detections), (20, 7));
        assert_eq!(stats.folders_skipped, 1);
        assert_eq!(stats.skipped_by_reason[&SkipReason::AccessDenied], 1);
        let folder = on_open
            .skipped
            .iter()
            .find(|skipped| skipped.folder)
            .unwrap();
        assert!(folder.path.ends_with("closed"), "{folder:?}");
    } else {
        // Whoever runs this lists it all the same, and finds what is
        // below it.
        assert_eq!((stats.files_scanned, stats.detections), (21, 8));
        assert_eq!(stats.folders_skipped, 0);
    }
}

/// The same tree, with a system that does not say where the folder is
/// that the scan is to leave out. The walk then goes into it, as the
/// rules have it, asks every file in it where it is, and leaves those
/// out one by one.
///
/// This and the two tests after it were held against the walk by paths
/// for as long as that walk left folders out. It does not any more, so
/// they stand on the numbers that they expect. The rules themselves
/// are tested in the engine, with a stand-in for the system's answers.
#[test]
fn a_folder_of_which_the_system_does_not_say_where_it_is_is_walked_and_its_files_left_out() {
    let (_keep, dir) = folder();
    let everything = a_tree_with_everything(&dir);
    let system = Asked::new();
    let scanner = scanner();
    let left_out = [system.place_at(&everything.left_out)];
    system.has_no_place("left out");
    // Nor where another folder is, which no walk asks: only a folder
    // that should lie in a folder to leave out is asked where it is.
    system.has_no_place("plain");
    // Without the file whose name is no text: the system has no place
    // for that either, and a report names the first reason that it
    // came to, which would be one or the other.
    fs::remove_file(everything.root.join(no_text())).unwrap();
    when_nobody_holds_a_file_in(&everything.root, &*of_this_computer());

    let on_open = on_what_is_open(
        &scanner,
        &everything.root,
        &*system,
        &*system,
        &left_out,
        DEEP_ENOUGH,
    );

    let stats = &on_open.stats;
    assert_eq!(stats.places_not_told, 1);
    assert_eq!(
        on_open.place_not_told_because.as_deref(),
        Some("where it is: the stand-in does not say")
    );
    assert_eq!(stats.folders_left_out, 0);
    // The file in the folder and the one below it.
    assert_eq!(stats.files_left_out, 2);
    // Five among the plain files, one at the end of the long path, and
    // the one below the folder that nobody closed this time.
    assert_eq!((stats.files_scanned, stats.detections), (20, 7));
}

/// What a scan is started at can be what it is to leave out: the
/// folder itself, or a folder in it. The walk asks where a start is,
/// names it as asked for and not scanned, and reads nothing.
#[test]
fn a_start_that_lies_where_scans_leave_out_is_named_and_nothing_is_read() {
    let (_keep, dir) = folder();
    let everything = a_tree_with_everything(&dir);
    let system = of_this_computer();
    let scanner = scanner();
    let left_out = [system
        .place_of(&open_to_ask(&everything.left_out).unwrap())
        .unwrap()];
    when_nobody_holds_a_file_in(&everything.root, &*system);

    for start in [
        everything.left_out.clone(),
        everything.left_out.join("deeper"),
    ] {
        let on_open = on_what_is_open(&scanner, &start, &*system, &*system, &left_out, DEEPEST);
        assert!(on_open.nothing_was_scanned());
        assert_eq!(on_open.stats.folders_left_out, 1);
        assert_eq!(on_open.left_out.len(), 1);
        let named = &on_open.left_out[0];
        assert!(named.root && named.folder, "{named:?}");
        assert_eq!(named.path, start);
    }
}

/// And a start of which the system does not say where it is: the walk
/// goes into it, as the rules have it, and asks every file in it for
/// its own place.
#[test]
fn a_start_of_which_the_system_does_not_say_where_it_is_is_walked() {
    let (_keep, dir) = folder();
    let everything = a_tree_with_everything(&dir);
    let system = Asked::new();
    let scanner = scanner();
    let left_out = [system.place_at(&everything.left_out)];
    system.has_no_place("tree");
    fs::remove_file(everything.root.join(no_text())).unwrap();
    when_nobody_holds_a_file_in(&everything.root, &*of_this_computer());

    let on_open = on_what_is_open(
        &scanner,
        &everything.root,
        &*system,
        &*system,
        &left_out,
        DEEPEST,
    );

    let stats = &on_open.stats;
    assert_eq!(stats.places_not_told, 1);
    // The folder to leave out is not known for what it is from above,
    // so it is walked, and its two files are left out one by one.
    assert_eq!((stats.folders_left_out, stats.files_left_out), (0, 2));
    assert_eq!((stats.files_scanned, stats.detections), (20, 7));
}

/// A system that does something of the test's at one moment of a walk:
/// when the file or the folder of one name is about to be opened by
/// that name, and before it is. Everything else it hands on.
struct AtThatMoment<'a> {
    real: &'a dyn System,
    name: &'static str,
    does: Box<dyn Fn() + Send + Sync + 'a>,
    done: AtomicBool,
}

impl<'a> AtThatMoment<'a> {
    fn before(
        name: &'static str,
        real: &'a dyn System,
        does: impl Fn() + Send + Sync + 'a,
    ) -> Self {
        Self {
            real,
            name,
            does: Box::new(does),
            done: AtomicBool::new(false),
        }
    }

    fn now(&self, name: &OsStr) {
        if name == self.name && !self.done.swap(true, Ordering::SeqCst) {
            (self.does)();
        }
    }
}

impl Tree for AtThatMoment<'_> {
    fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        self.now(name);
        self.real.folder(folder, name)
    }

    fn listing(&self) -> Box<dyn Listing> {
        self.real.listing()
    }

    fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        self.now(name);
        self.real.file(folder, name)
    }
}

/// A name, and what an opening by that name answers.
type Answer = (&'static str, fn() -> Unopened);

/// A system whose openings by name answer as the test says for some
/// names, and whose listings break off when the test says so. What it
/// is not told about it hands on.
struct Answering<'a> {
    real: &'a dyn System,
    files: Vec<Answer>,
    folders: Vec<Answer>,
    /// At which name, counted over all listings, a listing breaks off.
    /// Nought for never.
    breaks_at: usize,
    listed: Arc<AtomicUsize>,
    /// Files and folders that another program holds: what their names
    /// begin with, and at how many tries they are held.
    held: Vec<(&'static str, usize)>,
    /// What is done when a file is found held for the first time.
    at_the_first_hold: Option<Box<dyn Fn() + Send + Sync + 'a>>,
    found_held: AtomicBool,
    /// When each file and each folder was tried, by its name.
    tries: Mutex<HashMap<OsString, Vec<Instant>>>,
    /// Names of which a listing says that they are not on this disk.
    elsewhere: Vec<&'static str>,
    /// The folders that were opened by their names.
    folders_opened: Mutex<Vec<OsString>>,
}

impl<'a> Answering<'a> {
    /// A stand-in that hands everything on, until it is told otherwise.
    fn of(real: &'a dyn System) -> Self {
        Self {
            real,
            files: Vec::new(),
            folders: Vec::new(),
            breaks_at: 0,
            listed: Arc::default(),
            held: Vec::new(),
            at_the_first_hold: None,
            found_held: AtomicBool::new(false),
            tries: Mutex::default(),
            elsewhere: Vec::new(),
            folders_opened: Mutex::default(),
        }
    }

    /// Whether the file or the folder called `name` is held at this
    /// try, which is counted.
    fn holds(&self, name: &OsStr) -> bool {
        let nth = {
            let mut tries = self.tries.lock().unwrap();
            let of_this = tries.entry(name.to_owned()).or_default();
            of_this.push(Instant::now());
            of_this.len()
        };
        self.held
            .iter()
            .any(|(begins, times)| name.to_string_lossy().starts_with(begins) && nth <= *times)
    }

    /// When the file or the folder called `name` was tried.
    fn tries_of(&self, name: &str) -> Vec<Instant> {
        self.tries
            .lock()
            .unwrap()
            .get(OsStr::new(name))
            .cloned()
            .unwrap_or_default()
    }

    /// How often a file was tried, over all files.
    fn tries_in_all(&self) -> usize {
        self.tries.lock().unwrap().values().map(Vec::len).sum()
    }
}

impl Tree for Answering<'_> {
    fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        self.folders_opened.lock().unwrap().push(name.to_owned());
        if self.holds(name) {
            return Err(Unopened::Held);
        }
        match self.folders.iter().find(|(said, _)| name == *said) {
            Some((_, answer)) => Err(answer()),
            None => self.real.folder(folder, name),
        }
    }

    fn listing(&self) -> Box<dyn Listing> {
        Box::new(Breaking {
            real: self.real.listing(),
            elsewhere: self.elsewhere.clone(),
            sorted: None,
            breaks_at: self.breaks_at,
            listed: Arc::clone(&self.listed),
            broken: false,
        })
    }

    fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        if self.holds(name) {
            if let (false, Some(does)) = (
                self.found_held.swap(true, Ordering::SeqCst),
                &self.at_the_first_hold,
            ) {
                does();
            }
            return Err(Unopened::Held);
        }
        match self.files.iter().find(|(said, _)| name == *said) {
            Some((_, answer)) => Err(answer()),
            None => self.real.file(folder, name),
        }
    }
}

/// A listing that gives the names of a folder in the order of the
/// alphabet, so that a test knows which name comes when, and that
/// breaks off when it is told to.
struct Breaking {
    real: Box<dyn Listing>,
    elsewhere: Vec<&'static str>,
    sorted: Option<std::vec::IntoIter<Entry>>,
    breaks_at: usize,
    listed: Arc<AtomicUsize>,
    broken: bool,
}

impl Listing for Breaking {
    fn next(&mut self, folder: &File) -> Option<io::Result<Entry>> {
        if self.broken {
            return None;
        }
        if self.sorted.is_none() {
            let mut all = Vec::new();
            while let Some(entry) = self.real.next(folder) {
                match entry {
                    Ok(mut entry) => {
                        if self.elsewhere.iter().any(|name| entry.name == *name) {
                            entry.not_on_this_disk = true;
                        }
                        all.push(entry);
                    }
                    Err(error) => {
                        self.broken = true;
                        return Some(Err(error));
                    }
                }
            }
            all.sort_by(|one, other| one.name.cmp(&other.name));
            self.sorted = Some(all.into_iter());
        }
        let entry = self.sorted.as_mut()?.next()?;
        if self.listed.fetch_add(1, Ordering::SeqCst) + 1 == self.breaks_at {
            self.broken = true;
            return Some(Err(io::Error::other("the listing broke off")));
        }
        Some(Ok(entry))
    }
}

/// What the walk on what is open says of a name that a listing gave and
/// that was not opened, for every answer that an opening has. The
/// answers are made up here: what makes the system give each of them is
/// tested where the system is asked.
#[test]
fn a_name_that_was_listed_and_not_opened_is_named_with_the_reason() {
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    for name in ["gone", "a link now", "a folder now", "held", "refused"] {
        fs::create_dir_all(root.join("files")).unwrap();
        fs::write(root.join("files").join(name), threat(1)).unwrap();
        fs::create_dir_all(root.join("folders").join(name)).unwrap();
        fs::write(root.join("folders").join(name).join("in it"), threat(2)).unwrap();
    }
    fs::write(root.join("files").join("read"), threat(3)).unwrap();
    fs::create_dir_all(root.join("folders").join("walked")).unwrap();
    fs::write(root.join("folders").join("walked").join("in it"), threat(4)).unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let refused = || Unopened::Failed(io::Error::from(io::ErrorKind::PermissionDenied));
    let answers: Vec<Answer> = vec![
        ("gone", || Unopened::NotThere),
        ("a link now", || Unopened::Link),
        ("a folder now", || Unopened::Other("a folder")),
        ("held", || Unopened::Held),
        ("refused", refused),
    ];
    let answering = Answering {
        files: answers.clone(),
        folders: answers,
        ..Answering::of(&*system)
    };

    let report = on_what_is_open(&scanner(), &root, &*system, &answering, &[], DEEPEST);
    // The file and the folder that nothing was said about.
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (2, 2),
        "{:?}",
        report.skipped
    );
    // A link where a file was listed, and one where a folder was.
    assert_eq!(report.stats.links_not_followed, 2);
    // The folder that another program holds is counted apart.
    assert_eq!(report.stats.folders_held, 1);
    let said: Vec<(String, bool, SkipReason, &str)> = report
        .skipped
        .iter()
        .map(|skipped| {
            (
                skipped
                    .path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
                skipped.folder,
                skipped.reason,
                skipped.detail.as_str(),
            )
        })
        .collect();
    let about_a_folder = |name: &str, why: &str| {
        format!(
            "IO error for operation on {}: {why}",
            root.join("folders").join(name).display()
        )
    };
    let denied = io::Error::from(io::ErrorKind::PermissionDenied).to_string();
    assert_eq!(
        said,
        [
            (
                "files/a folder now".to_owned(),
                false,
                SkipReason::SpecialFile,
                "not a regular file"
            ),
            (
                "files/gone".to_owned(),
                false,
                SkipReason::NotFound,
                "it was listed, and is not there any more"
            ),
            (
                "files/held".to_owned(),
                false,
                SkipReason::HeldBack,
                "another program held it back, at the first try and at the one after \
                 everything else was read; the scan does not wait for that"
            ),
            (
                "files/refused".to_owned(),
                false,
                SkipReason::AccessDenied,
                denied.as_str()
            ),
            (
                "folders/a folder now".to_owned(),
                true,
                SkipReason::WalkError,
                about_a_folder(
                    "a folder now",
                    "there is a folder where a folder was listed"
                )
                .as_str()
            ),
            (
                "folders/gone".to_owned(),
                true,
                SkipReason::NotFound,
                about_a_folder("gone", "it was listed, and is not there any more").as_str()
            ),
            (
                "folders/held".to_owned(),
                true,
                SkipReason::InUse,
                about_a_folder(
                    "held",
                    "another program holds it back, and the scan does not wait for that"
                )
                .as_str()
            ),
            (
                "folders/refused".to_owned(),
                true,
                SkipReason::AccessDenied,
                about_a_folder("refused", &denied).as_str()
            ),
        ]
    );
}

/// A cloud service can show a folder that it has not fetched yet, and
/// fills it in when somebody lists it. A scan that walks on what is
/// open does not: a folder of which the listing says that it is not on
/// this disk is named, and not gone into. The listing's word is made up
/// here. No test has such a folder: the reviewer looked at a real
/// folder of a cloud service, and all of its folders were filled in.
#[test]
fn a_folder_that_a_listing_says_is_not_on_this_disk_is_not_gone_into() {
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir_all(root.join("fetched").join("deeper")).unwrap();
    fs::create_dir_all(root.join("not fetched").join("deeper")).unwrap();
    fs::write(root.join("fetched").join("in it.bin"), threat(1)).unwrap();
    fs::write(root.join("not fetched").join("in it.bin"), threat(2)).unwrap();
    fs::write(
        root.join("not fetched").join("deeper").join("below.bin"),
        threat(3),
    )
    .unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let saying = Answering {
        elsewhere: vec!["not fetched"],
        ..Answering::of(&*system)
    };

    let report = on_what_is_open(&scanner(), &root, &*system, &saying, &[], DEEPEST);
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (1, 1),
        "{:?}",
        report.detections
    );
    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    let named = &report.skipped[0];
    assert_eq!(named.path, root.join("not fetched"));
    assert!(named.folder);
    assert_eq!(named.reason, SkipReason::CloudPlaceholder);
    assert_eq!(named.detail, "what is in it is not stored on this disk");
    assert_eq!(
        (report.stats.folders_skipped, report.stats.files_skipped),
        (1, 0)
    );
    // It was not even opened: that is what asks the service for it.
    let opened = saying.folders_opened.lock().unwrap().clone();
    assert!(
        opened.contains(&OsString::from("fetched")) && opened.contains(&OsString::from("deeper")),
        "{opened:?}"
    );
    assert!(
        !opened.contains(&OsString::from("not fetched")),
        "{opened:?}"
    );
    assert_eq!(opened.len(), 2, "{opened:?}");
}

/// A program can hold a folder so that nobody else may list it. On
/// Windows that takes nothing but opening the folder without a word
/// about sharing it, and it keeps a whole tree from a scan. Both walks
/// say the same of such a folder: in use, as of a file that is open so,
/// and counted apart from the files.
#[cfg(windows)]
#[test]
fn both_walks_say_the_same_of_a_folder_that_another_program_holds() {
    use std::os::windows::fs::OpenOptionsExt;

    // What lets a folder be opened at all by the usual call.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir_all(root.join("held").join("deeper")).unwrap();
    fs::write(
        root.join("held").join("deeper").join("hidden.bin"),
        threat(1),
    )
    .unwrap();
    fs::write(root.join("beside.bin"), threat(2)).unwrap();
    let system = of_this_computer();
    let scanner = scanner();
    when_nobody_holds_a_file_in(&root, &*system);
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root.join("held"))
        .unwrap();

    let by_paths = by_its_paths(&scanner, &root);
    let on_open = on_what_is_open(&scanner, &root, &*system, &*system, &[], DEEPEST);
    drop(held);
    println!(
        "a folder that a program holds without sharing it: the walk by paths says {:?}; the \
         walk on what is open, {:?}",
        by_paths.skipped, on_open.skipped
    );
    assert_eq!(but_for_its_times(&on_open), but_for_its_times(&by_paths));
    assert_eq!(
        (on_open.stats.files_scanned, on_open.stats.detections),
        (1, 1)
    );
    assert_eq!(on_open.skipped.len(), 1, "{:?}", on_open.skipped);
    let named = &on_open.skipped[0];
    assert_eq!(named.path, root.join("held"));
    assert!(named.folder);
    assert_eq!(named.reason, SkipReason::InUse);
    assert_eq!(
        (on_open.stats.folders_skipped, on_open.stats.folders_held),
        (1, 1)
    );
}

/// The answers of this computer, with a program that holds one folder
/// so that nobody else may list it and that lets go of it when an
/// opening found it held.
#[cfg(windows)]
struct LetsGoOfItsFolder<'a> {
    real: &'a dyn System,
    name: &'static str,
    hold: Mutex<Option<File>>,
    found_held: AtomicUsize,
}

#[cfg(windows)]
impl Tree for LetsGoOfItsFolder<'_> {
    fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        let opened = self.real.folder(folder, name);
        if name == self.name
            && matches!(&opened, Err(Unopened::Failed(error)) if error.raw_os_error() == Some(32))
        {
            self.found_held.fetch_add(1, Ordering::SeqCst);
            drop(self.hold.lock().unwrap().take());
        }
        opened
    }

    fn listing(&self) -> Box<dyn Listing> {
        self.real.listing()
    }

    fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        self.real.file(folder, name)
    }
}

/// The same on a real Windows, with a real hold: a folder that a
/// program has open without sharing it, and lets go of when the scan
/// first found it held, is walked at the second try, with what is in
/// it and below it.
#[cfg(windows)]
#[test]
fn a_folder_that_a_program_lets_go_of_is_walked_at_the_second_try() {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir_all(root.join("held").join("deeper")).unwrap();
    fs::write(root.join("held").join("in it.bin"), threat(1)).unwrap();
    fs::write(
        root.join("held").join("deeper").join("below.bin"),
        threat(2),
    )
    .unwrap();
    fs::write(root.join("beside.bin"), threat(3)).unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let hold = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root.join("held"))
        .unwrap();
    let letting_go = LetsGoOfItsFolder {
        real: &*system,
        name: "held",
        hold: Mutex::new(Some(hold)),
        found_held: AtomicUsize::new(0),
    };

    let began = Instant::now();
    let report = on_what_is_open(&scanner(), &root, &*system, &letting_go, &[], DEEPEST);
    println!(
        "a folder that a program holds without sharing it, and lets go of when the scan found \
         it held: found held {} times, {} files read, not read {:?}, in {:?}",
        letting_go.found_held.load(Ordering::SeqCst),
        report.stats.files_scanned,
        report.skipped,
        began.elapsed()
    );
    assert_eq!(letting_go.found_held.load(Ordering::SeqCst), 1);
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (3, 3)
    );
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(report.stats.folders_held, 0);
}

/// How long after its first try a scan tries a file again that was held
/// back, at the earliest: the engine's `SECOND_TRY_AFTER`.
const SECOND_TRY_AFTER: Duration = Duration::from_millis(500);
/// How many names a scan puts aside for a second try: the engine's
/// `PUT_ASIDE_AT_MOST`.
const PUT_ASIDE_AT_MOST: usize = 64;

/// A file that another program holds back is not waited for. Its name
/// is put aside and tried once more when everything else is read: a
/// file that was let go of by then is read, and one that is held again
/// is named, with a reason of its own, and not tried a third time. The
/// holds are made up here: what makes each system say that a file is
/// held is tested where the system is asked.
#[test]
fn a_file_that_is_held_back_is_tried_once_more_and_then_named() {
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("free.bin"), threat(1)).unwrap();
    fs::write(root.join("let go.bin"), threat(2)).unwrap();
    fs::write(root.join("kept.bin"), threat(3)).unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let holding = Answering {
        // One holder lets go when it is told, and one never does.
        held: vec![("let go", 1), ("kept", usize::MAX)],
        ..Answering::of(&*system)
    };

    let report = on_what_is_open(&scanner(), &root, &*system, &holding, &[], DEEPEST);
    // The file that nobody held, and the one that was let go of.
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (2, 2),
        "{:?}",
        report.skipped
    );
    assert!(
        report
            .detections
            .iter()
            .any(|detection| detection.path == root.join("let go.bin")),
        "{:?}",
        report.detections
    );
    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    let kept = &report.skipped[0];
    assert_eq!(kept.path, root.join("kept.bin"));
    assert!(!kept.folder);
    assert_eq!(kept.reason, SkipReason::HeldBack);
    assert_eq!(
        kept.detail,
        "another program held it back, at the first try and at the one after everything else \
         was read; the scan does not wait for that"
    );
    assert_eq!(report.stats.skipped_by_reason[&SkipReason::HeldBack], 1);
    assert_eq!(
        (report.stats.files_skipped, report.stats.folders_skipped),
        (1, 0)
    );
    // Once for the file that nobody held, and twice for each of the
    // others: never a third time. The second try came no sooner than
    // the time that a holder is given to let go.
    assert_eq!(holding.tries_of("free.bin").len(), 1);
    for name in ["let go.bin", "kept.bin"] {
        let tries = holding.tries_of(name);
        assert_eq!(tries.len(), 2, "{name}");
        assert!(
            tries[1].duration_since(tries[0]) >= SECOND_TRY_AFTER,
            "{name}: tried again after {:?}",
            tries[1].duration_since(tries[0])
        );
    }
}

/// A folder that another program holds hides a whole tree. It is tried
/// once more like a file: one that was let go of is walked then, with
/// everything in it, and one that is held again is named. A folder in
/// it that is held is named at once, so that folders which are held one
/// inside the other cost a scan one wait and not one for each.
#[test]
fn a_folder_that_is_held_is_tried_once_more_and_its_tree_is_walked_then() {
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    let deep = root.join("let go").join("a").join("b");
    fs::create_dir_all(&deep).unwrap();
    fs::create_dir_all(root.join("free")).unwrap();
    fs::create_dir_all(root.join("kept")).unwrap();
    fs::create_dir_all(root.join("let go").join("inner kept")).unwrap();
    fs::write(root.join("free").join("in it.bin"), threat(1)).unwrap();
    fs::write(root.join("let go").join("in it.bin"), threat(2)).unwrap();
    fs::write(deep.join("below.bin"), threat(3)).unwrap();
    fs::write(root.join("kept").join("in it.bin"), threat(4)).unwrap();
    fs::write(
        root.join("let go").join("inner kept").join("in it.bin"),
        threat(5),
    )
    .unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let holding = Answering {
        held: vec![
            ("let go", 1),
            ("kept", usize::MAX),
            ("inner kept", usize::MAX),
        ],
        ..Answering::of(&*system)
    };

    // No deeper than two folders below the start, so that the folder
    // at the third level below it shows where the walk of a folder
    // that was let go of counts from.
    let report = on_what_is_open(&scanner(), &root, &*system, &holding, &[], 2);
    // The file in the folder that nobody held, and the one in the
    // folder that was let go of.
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (2, 2),
        "{:?}",
        report.skipped
    );
    assert!(
        report
            .detections
            .iter()
            .any(|detection| detection.path == root.join("let go").join("in it.bin")),
        "{:?}",
        report.detections
    );
    let said: Vec<(PathBuf, SkipReason)> = report
        .skipped
        .iter()
        .map(|skipped| {
            assert!(skipped.folder, "{skipped:?}");
            (skipped.path.clone(), skipped.reason)
        })
        .collect();
    assert_eq!(
        said,
        [
            (root.join("kept"), SkipReason::InUse),
            (deep.clone(), SkipReason::TooDeep),
            (root.join("let go").join("inner kept"), SkipReason::InUse),
        ]
    );
    assert_eq!(
        (report.stats.folders_skipped, report.stats.folders_held),
        (3, 2)
    );
    // Each of the two that the walk came to itself was tried twice, the
    // second time no sooner than a holder is given to let go, and the
    // one inside a folder that was let go of once.
    for name in ["let go", "kept"] {
        let tries = holding.tries_of(name);
        assert_eq!(tries.len(), 2, "{name}");
        assert!(
            tries[1].duration_since(tries[0]) >= SECOND_TRY_AFTER,
            "{name}: tried again after {:?}",
            tries[1].duration_since(tries[0])
        );
    }
    assert_eq!(holding.tries_of("inner kept").len(), 1);
}

/// How long a holder is given to let go is for whoever starts the scan
/// to say: a scan that nobody waits for, as one on a schedule, gives
/// more than the half second of a scan that a caller waits for. The
/// time holds for a file and for a folder, and a scanner that is given
/// other options keeps it.
#[test]
fn the_time_before_the_second_try_is_the_scans_to_say() {
    const LONGER: Duration = Duration::from_millis(1300);
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir_all(root.join("folder let go")).unwrap();
    fs::write(root.join("file let go.bin"), threat(1)).unwrap();
    fs::write(root.join("folder let go").join("in it.bin"), threat(2)).unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let holding = Answering {
        held: vec![("file let go", 1), ("folder let go", 1)],
        ..Answering::of(&*system)
    };

    // The engine's own time is what a scanner has until it is told.
    assert_eq!(scanner().second_try_after(), SECOND_TRY_AFTER);
    assert_eq!(warden_engine::SECOND_TRY_AFTER, SECOND_TRY_AFTER);
    let patient = scanner().trying_again_after(LONGER);
    let patient = patient.with_options(patient.options().clone());
    assert_eq!(patient.second_try_after(), LONGER);

    let report = on_what_is_open(&patient, &root, &*system, &holding, &[], DEEPEST);
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (2, 2),
        "{:?}",
        report.skipped
    );
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    for name in ["file let go.bin", "folder let go"] {
        let tries = holding.tries_of(name);
        assert_eq!(tries.len(), 2, "{name}");
        assert!(
            tries[1].duration_since(tries[0]) >= LONGER,
            "{name}: tried again after {:?}",
            tries[1].duration_since(tries[0])
        );
    }
}

/// Folders and files are put aside out of the same number: each keeps
/// a folder open. Of more of them than a scan puts aside, as many are
/// tried twice as it puts aside, and every one is named.
#[test]
fn held_folders_and_held_files_are_put_aside_out_of_one_number() {
    const FILES: usize = 50;
    const FOLDERS: usize = 30;
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir_all(&root).unwrap();
    for number in 0..FILES {
        fs::write(root.join(format!("kept {number:02}.bin")), fixture(7, 64)).unwrap();
    }
    for number in 0..FOLDERS {
        fs::create_dir(root.join(format!("kept folder {number:02}"))).unwrap();
    }
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let holding = Answering {
        held: vec![("kept", usize::MAX)],
        ..Answering::of(&*system)
    };

    let report = on_what_is_open(&scanner(), &root, &*system, &holding, &[], DEEPEST);
    assert_eq!(report.stats.files_scanned, 0);
    assert_eq!(
        (report.stats.files_skipped, report.stats.folders_skipped),
        (FILES as u64, FOLDERS as u64)
    );
    assert_eq!(report.stats.folders_held, FOLDERS as u64);
    assert_eq!(
        report.stats.skipped_by_reason[&SkipReason::HeldBack],
        FILES as u64
    );
    // Every one was tried, and as many a second time as a scan puts
    // aside, whichever of them those were.
    assert_eq!(holding.tries_in_all(), FILES + FOLDERS + PUT_ASIDE_AT_MOST);
}

/// Whoever can hold one file back can hold many, and a name that is put
/// aside keeps its folder open. So a scan puts aside only so many: a
/// file that is held back beyond them is named at once. And all that
/// was put aside waits out the time for a second try together, not one
/// after the other.
#[test]
fn more_files_that_are_held_back_than_a_scan_puts_aside_are_named_at_once() {
    const MORE: usize = 6;
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("free.bin"), threat(0)).unwrap();
    for number in 0..PUT_ASIDE_AT_MOST + MORE {
        fs::write(root.join(format!("kept {number:02}.bin")), fixture(7, 64)).unwrap();
    }
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let holding = Answering {
        held: vec![("kept", usize::MAX)],
        ..Answering::of(&*system)
    };

    let began = Instant::now();
    let report = on_what_is_open(&scanner(), &root, &*system, &holding, &[], DEEPEST);
    let lasted = began.elapsed();
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (1, 1)
    );
    // Every one of them is named, with the same reason.
    assert_eq!(report.skipped.len(), PUT_ASIDE_AT_MOST + MORE);
    assert!(
        report
            .skipped
            .iter()
            .all(|skipped| skipped.reason == SkipReason::HeldBack && !skipped.folder),
        "{:?}",
        report.skipped
    );
    assert_eq!(
        report.stats.skipped_by_reason[&SkipReason::HeldBack],
        (PUT_ASIDE_AT_MOST + MORE) as u64
    );
    // As many as are put aside were tried twice, and the others once.
    let at_once = report
        .skipped
        .iter()
        .filter(|skipped| {
            skipped.detail
                == format!(
                    "another program held it back, and more files were held back than the scan \
                     tries again, which is {PUT_ASIDE_AT_MOST}"
                )
        })
        .count();
    assert_eq!(at_once, MORE, "{:?}", report.skipped);
    assert_eq!(holding.tries_in_all(), 1 + 2 * PUT_ASIDE_AT_MOST + MORE);
    // One after the other, the waits would come to half a minute.
    assert!(lasted >= SECOND_TRY_AFTER, "{lasted:?}");
    assert!(lasted < Duration::from_secs(10), "{lasted:?}");
}

/// A scan that is cancelled while a name waits for its second try does
/// not wait that time out, and does not try again: the file is left,
/// like the files that were never reached.
#[test]
fn a_scan_that_is_cancelled_does_not_wait_for_a_second_try() {
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("kept.bin"), threat(1)).unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let cancel = CancelToken::new();
    let holding = Answering {
        held: vec![("kept", usize::MAX)],
        // Whoever asked for the scan stops it, at the moment at which
        // the file is found held.
        at_the_first_hold: Some(Box::new(|| cancel.cancel())),
        ..Answering::of(&*system)
    };

    let report = scanner()
        .scan_open_folders(
            vec![start_at(&root, &*system)],
            &holding,
            &mut NoObserver,
            &cancel,
            None,
            DEEPEST,
        )
        .unwrap();
    assert!(report.cancelled);
    assert_eq!(holding.tries_of("kept.bin").len(), 1);
    assert_eq!(report.stats.files_scanned, 0);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
}

/// A listing that breaks off: the folder is named as one that was not
/// listed to its end, what was listed of it before is read, and the
/// walk goes on above it.
#[test]
fn a_listing_that_breaks_off_is_said_and_the_walk_goes_on() {
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    // A folder with many names, and a file that the listing of the
    // start gives after it: the stand-in gives names in the order of
    // the alphabet.
    let many = root.join("a folder with many");
    fs::create_dir_all(&many).unwrap();
    for number in 0..40 {
        fs::write(many.join(format!("{number:02}.bin")), threat(number)).unwrap();
    }
    fs::write(root.join("beside.bin"), threat(100)).unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);
    let breaking = Answering {
        // The first name is the folder's, so the tenth is the ninth
        // name in it.
        breaks_at: 10,
        ..Answering::of(&*system)
    };

    let report = on_what_is_open(&scanner(), &root, &*system, &breaking, &[], DEEPEST);
    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    let broken = &report.skipped[0];
    assert!(broken.folder);
    assert_eq!(broken.reason, SkipReason::WalkError);
    assert_eq!(
        broken.detail,
        format!(
            "IO error for operation on {}: the listing broke off",
            many.display()
        )
    );
    assert_eq!(broken.path, many);
    // The eight names that were listed before it broke off, and the
    // file that the start's listing gives after the folder: the walk
    // went on above.
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (9, 9)
    );
    assert!(
        report
            .detections
            .iter()
            .any(|detection| detection.path == root.join("beside.bin")),
        "{:?}",
        report.detections
    );
}

/// One worker, so that what happens at a moment of a walk happens at
/// that moment and at no other.
fn scanner_with_one_worker() -> Scanner {
    scanner().with_options(ScanOptions {
        threads: 1,
        ..ScanOptions::default()
    })
}

/// Something at `path` that has a name and is not read, and of which
/// the thread that lists says so itself: a socket, or on Windows a
/// file that is marked as one whose content is not on this disk. The
/// mark is one that a program may set, and it is all that is made
/// here.
fn something_that_is_not_read(path: &Path) {
    #[cfg(unix)]
    drop(std::os::unix::net::UnixListener::bind(path).unwrap());
    #[cfg(windows)]
    {
        fs::write(path, fixture(7, 16)).unwrap();
        let marked = std::process::Command::new("attrib")
            .arg("+O")
            .arg(path)
            .output()
            .unwrap();
        assert!(marked.status.success(), "{marked:?}");
    }
}

/// Counts what a scan says that it did not read.
struct HearsWhatIsNotRead(Arc<AtomicUsize>);

impl ScanObserver for HearsWhatIsNotRead {
    fn on_skipped(&mut self, _skipped: &Skipped) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// What the walk on what is open is for. A folder is listed, and before
/// a file in it is opened, somebody moves the folder away and puts a
/// link where it was, to a folder with a file of the same name that
/// has a finding in it. The path now leads there.
///
/// A scan by paths reads what the path leads to: that is the control,
/// and without it this test could not tell a walk that is not led away
/// from a link that leads nowhere. A scan on what is open reads the
/// file that it listed.
///
/// How the control hits the moment. A scan by paths has no place of
/// its own at which a test can step in between a listing and an
/// opening, since it is handed no rights any more whose taking could
/// be counted. Two things of a scan are a test's to hang something on,
/// and together they are that moment. After the listing: the folder
/// has a thing in it that is not read, of which the thread that lists
/// says so, and the scan's observer hears it. Before the opening: the
/// scan has one reader, and a detector of the test's is asked to set
/// itself up before that reader takes its first file. There it waits
/// until the observer has heard, and then moves the folder away and
/// puts the link. No file is open at that moment, which Windows wants
/// of a folder that is moved: the reviewer tried on a Windows 11, on
/// NTFS, that a folder is not given another name while a file below
/// it is open, however that file is shared, and that the folder being
/// open itself, or being listed, does not stand in the way. The same
/// is then done to the walk on what is open, with the same detector.
#[test]
fn what_is_put_in_the_way_between_a_listing_and_an_opening_is_not_read() {
    let system = of_this_computer();
    let scanner = scanner_with_one_worker();
    let tree = |dir: &Path| {
        let root = dir.join("tree");
        fs::create_dir_all(root.join("inner")).unwrap();
        fs::write(root.join("inner").join("target.bin"), fixture(1, 64)).unwrap();
        fs::create_dir_all(dir.join("elsewhere")).unwrap();
        fs::write(dir.join("elsewhere").join("target.bin"), threat(1)).unwrap();
        root
    };
    let put_in_the_way = |dir: &Path| {
        fs::rename(dir.join("tree").join("inner"), dir.join("moved away")).unwrap();
        link_to_a_folder(&dir.join("elsewhere"), &dir.join("tree").join("inner"));
    };

    // The control: by its paths, the scan reads what was put there.
    let with_a_thing_that_is_not_read = |dir: &Path| {
        let root = tree(dir);
        something_that_is_not_read(&root.join("inner").join("not read"));
        root
    };
    let stepping_in = |dir: &Path, heard: &Arc<AtomicUsize>| {
        let (dir, heard) = (dir.to_path_buf(), Arc::clone(heard));
        scanner_that_steps_in_before_its_first_file(move || {
            // Not before the listing has come to the folder. If it
            // never does, nothing is put in the way, and what the test
            // asserts below says what was not shown.
            let until = Instant::now() + Duration::from_secs(10);
            while heard.load(Ordering::SeqCst) == 0 {
                if Instant::now() > until {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            // Tried for a while. On Windows a folder is not moved for
            // as long as a file below it is open, and another program,
            // a resident antivirus for one, can have a file of the
            // test's open for a moment. A listing of the folder that
            // is under way does not keep it there.
            let inner = dir.join("tree").join("inner");
            let moved = (0..200).any(|_| {
                fs::rename(&inner, dir.join("moved away")).is_ok() || {
                    std::thread::sleep(Duration::from_millis(10));
                    false
                }
            });
            if moved {
                link_to_a_folder(&dir.join("elsewhere"), &inner);
            }
        })
    };
    let (_keep, dir) = folder();
    let root = with_a_thing_that_is_not_read(&dir);
    when_nobody_holds_a_file_in(&dir, &*system);
    let heard = Arc::new(AtomicUsize::new(0));
    let by_paths = stepping_in(&dir, &heard)
        .scan(
            std::slice::from_ref(&root),
            &mut HearsWhatIsNotRead(Arc::clone(&heard)),
            &CancelToken::new(),
        )
        .unwrap();
    assert!(dir.join("moved away").is_dir(), "the folder was not moved");
    assert_eq!(
        (by_paths.stats.files_scanned, by_paths.stats.detections),
        (1, 1),
        "the scan by paths was not led to what the link leads to, so this test shows nothing: \
         {by_paths:?}"
    );
    assert_eq!(by_paths.stats.files_skipped, 1);

    // And the same done to the walk on what is open: the file that it
    // reads is the one that was listed, wherever its folder is by now.
    let (_keep, dir) = folder();
    let root = with_a_thing_that_is_not_read(&dir);
    when_nobody_holds_a_file_in(&dir, &*system);
    let heard = Arc::new(AtomicUsize::new(0));
    let on_open = stepping_in(&dir, &heard)
        .scan_open_folders(
            vec![start_at(&root, &*system)],
            &*system,
            &mut HearsWhatIsNotRead(Arc::clone(&heard)),
            &CancelToken::new(),
            None,
            DEEP_ENOUGH,
        )
        .unwrap();
    assert!(dir.join("moved away").is_dir(), "the folder was not moved");
    assert_eq!(
        (on_open.stats.files_scanned, on_open.stats.detections),
        (1, 0),
        "{on_open:?}"
    );
    assert_eq!(on_open.stats.files_skipped, 1);

    // The moment itself, between the listing of a file and its opening
    // by name, which the walk on what is open lets a test step into.

    let (_keep, dir) = folder();
    let root = tree(&dir);
    when_nobody_holds_a_file_in(&dir, &*system);
    let at_the_opening = AtThatMoment::before("target.bin", &*system, || put_in_the_way(&dir));
    let on_open = on_what_is_open(&scanner, &root, &*system, &at_the_opening, &[], DEEP_ENOUGH);
    assert!(at_the_opening.done.load(Ordering::SeqCst));
    assert_eq!(
        (on_open.stats.files_scanned, on_open.stats.detections),
        (1, 0),
        "{on_open:?}"
    );
    assert_eq!(on_open.stats.links_not_followed, 0);
    assert_eq!(on_open.stats.files_skipped, 0);

    // And a folder: listed as a folder, and a link by the time the walk
    // goes into it. The link is not gone through, and is counted as
    // one.
    let (_keep, dir) = folder();
    let root = tree(&dir);
    when_nobody_holds_a_file_in(&dir, &*system);
    let before_it_goes_in = AtThatMoment::before("inner", &*system, || put_in_the_way(&dir));
    let on_open = on_what_is_open(
        &scanner,
        &root,
        &*system,
        &before_it_goes_in,
        &[],
        DEEP_ENOUGH,
    );
    assert!(before_it_goes_in.done.load(Ordering::SeqCst));
    assert_eq!(
        (on_open.stats.files_scanned, on_open.stats.detections),
        (0, 0),
        "{on_open:?}"
    );
    assert_eq!(on_open.stats.links_not_followed, 1);
    assert_eq!(on_open.stats.folders_skipped, 0);
}

/// A walk on what is open goes as deep as it is told and no deeper,
/// because every level that it is in is an open folder. A folder below
/// the bound is named, as one that was not scanned and with a reason of
/// its own, and nothing in it is read or counted.
#[test]
fn a_tree_that_is_deeper_than_the_walk_goes_is_scanned_to_the_bound_and_says_so() {
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    // Eight folders, one in the other, and a finding in each and in
    // the folder that the scan starts at.
    let mut at = root.clone();
    fs::create_dir_all(&at).unwrap();
    fs::write(at.join("found.bin"), threat(0)).unwrap();
    for level in 1..=8 {
        at.push(format!("level {level}"));
        fs::create_dir_all(&at).unwrap();
        fs::write(at.join("found.bin"), threat(level)).unwrap();
    }
    let system = of_this_computer();
    let scanner = scanner();
    when_nobody_holds_a_file_in(&root, &*system);

    let report = on_what_is_open(&scanner, &root, &*system, &*system, &[], 5);
    // The start and five levels below it.
    assert_eq!(report.stats.files_scanned, 6);
    assert_eq!(report.stats.detections, 6);
    assert_eq!(
        (report.stats.folders_skipped, report.stats.files_skipped),
        (1, 0)
    );
    assert_eq!(report.stats.skipped_by_reason[&SkipReason::TooDeep], 1);
    assert_eq!(report.skipped.len(), 1);
    let below = &report.skipped[0];
    assert!(below.folder);
    assert_eq!(below.reason, SkipReason::TooDeep);
    assert!(below.path.ends_with("level 6"), "{:?}", below.path);
    assert_eq!(
        below.detail,
        "it lies more than 5 folders below where the scan started, and this scan goes no deeper"
    );

    // With room for all of it, the same tree is scanned whole, and as
    // a scan by paths scans it.
    let whole = on_what_is_open(&scanner, &root, &*system, &*system, &[], 8);
    assert_eq!(whole.stats.detections, 9);
    assert_eq!(whole.stats.folders_skipped, 0);
    assert_eq!(
        but_for_its_times(&whole),
        but_for_its_times(&by_its_paths(&scanner, &root))
    );
    // And a walk that goes no deeper than where it starts reads what
    // is there.
    let shallow = on_what_is_open(&scanner, &root, &*system, &*system, &[], 0);
    assert_eq!(shallow.stats.files_scanned, 1);
    assert_eq!(shallow.stats.skipped_by_reason[&SkipReason::TooDeep], 1);
}

/// As deep as a scan of the service goes, which is a number of this
/// system: a tree that deep is walked to its last folder, with every
/// level open at once, and the folder below it is named.
#[test]
fn a_tree_as_deep_as_a_scan_of_the_service_goes_is_walked_to_its_end() {
    let (_keep, dir) = folder();
    let root = dir.join("tree");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("found.bin"), threat(0)).unwrap();
    // One folder in the other, down to one more than the scan goes. The
    // names are short: the path of the last is some thousand characters
    // all the same.
    let mut at = root.clone();
    for _ in 0..DEEPEST {
        at.push("d");
        fs::create_dir(&at).unwrap();
    }
    fs::write(at.join("found.bin"), threat(1)).unwrap();
    at.push("below");
    fs::create_dir(&at).unwrap();
    fs::write(at.join("found.bin"), threat(2)).unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&root, &*system);

    let report = on_what_is_open(&scanner(), &root, &*system, &*system, &[], DEEPEST);
    // The file where the scan starts and the one in the deepest folder
    // that it goes into.
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (2, 2),
        "{:?}",
        report.skipped
    );
    assert_eq!(
        (report.stats.folders_skipped, report.stats.files_skipped),
        (1, 0),
        "{:?}",
        report.skipped
    );
    let below = &report.skipped[0];
    assert_eq!(below.reason, SkipReason::TooDeep);
    assert!(below.folder);
    assert_eq!(below.path, at);
    let deepest = report
        .detections
        .iter()
        .map(|detection| detection.path.components().count())
        .max()
        .unwrap();
    assert_eq!(
        deepest,
        root.components().count() + DEEPEST + 1,
        "the deepest file that was read"
    );
}

/// The answers of this computer, with a look at whose rights the thread
/// has on whenever a scan lists or opens something.
struct Watching<'a> {
    real: &'a dyn System,
    asked: Arc<AtomicUsize>,
    without_the_rights: Arc<AtomicUsize>,
}

impl Watching<'_> {
    fn look(asked: &AtomicUsize, without_the_rights: &AtomicUsize) {
        asked.fetch_add(1, Ordering::SeqCst);
        if !rights_are_on() {
            without_the_rights.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Tree for Watching<'_> {
    fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        Self::look(&self.asked, &self.without_the_rights);
        self.real.folder(folder, name)
    }

    fn listing(&self) -> Box<dyn Listing> {
        Box::new(WatchedListing {
            real: self.real.listing(),
            asked: Arc::clone(&self.asked),
            without_the_rights: Arc::clone(&self.without_the_rights),
        })
    }

    fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        Self::look(&self.asked, &self.without_the_rights);
        self.real.file(folder, name)
    }
}

struct WatchedListing {
    real: Box<dyn Listing>,
    asked: Arc<AtomicUsize>,
    without_the_rights: Arc<AtomicUsize>,
}

impl Listing for WatchedListing {
    fn next(&mut self, folder: &File) -> Option<io::Result<Entry>> {
        Watching::look(&self.asked, &self.without_the_rights);
        self.real.next(folder)
    }
}

/// A scan on what is open can be handed the rights of whoever asked
/// for it. It lists and opens with them on, every folder and every
/// file, and reads with the program's own: the detectors of this
/// scanner fail a file if they are run with the rights on. Rights that
/// cannot be taken on are not replaced by the program's own.
#[test]
fn a_scan_that_is_handed_rights_lists_and_opens_with_them_and_reads_without() {
    let (_keep, dir) = folder();
    common::tree(&dir, 3, 2);
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&dir, &*system);
    let scan = |rights: &Counted, tree: &dyn Tree| {
        scanner_that_checks_its_rights()
            .scan_open_folders_as(
                vec![start_at(&dir, &*system)],
                tree,
                &mut NoObserver,
                &CancelToken::new(),
                Whose::Theirs(rights),
                None,
                DEEPEST,
            )
            .unwrap()
    };

    let rights = Counted::new();
    let watching = Watching {
        real: &*system,
        asked: Arc::default(),
        without_the_rights: Arc::default(),
    };
    let report = scan(&rights, &watching);
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (5, 2)
    );
    // A detector that was run with the rights on would be here.
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    // Two folders and five files opened, and three listings read to
    // their end: every one of those with the rights on.
    assert!(watching.asked.load(Ordering::SeqCst) >= 2 + 5 + 3);
    assert_eq!(watching.without_the_rights.load(Ordering::SeqCst), 0);
    // Once for the walk, and once for the opening of each file.
    assert_eq!(rights.taken(), 1 + 5);

    // Rights that cannot be taken on at all: nothing is listed with the
    // program's own instead, and the report says so.
    let none = Counted::that_last(0);
    let report = scan(&none, &*system);
    assert_eq!(report.stats.files_scanned, 0);
    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    assert_eq!(report.skipped[0].reason, SkipReason::InternalError);
    assert!(
        report.skipped[0].detail.starts_with(
            "no folder was listed: the rights that the scan was to read with could not be \
             taken on"
        ),
        "{:?}",
        report.skipped[0]
    );
    assert_eq!(none.taken(), 0);

    // Rights that last for the walk and for one file: the other four
    // are not opened with the program's own.
    let two = Counted::that_last(2);
    let report = scan(&two, &*system);
    assert_eq!(report.stats.files_scanned, 1);
    assert_eq!(report.skipped.len(), 4, "{:?}", report.skipped);
    assert!(
        report.skipped.iter().all(|skipped| {
            skipped.reason == SkipReason::InternalError
                && !skipped.folder
                && skipped.detail.starts_with(
                    "not opened: the rights that the scan was to read with could not be taken on",
                )
        }),
        "{:?}",
        report.skipped
    );
    assert_eq!(two.taken(), 2);
}

/// What checks who signed a file is handed the file as the scan read
/// it, still open, and what it may do by a name. That follows from
/// whose scan it is. A scan that was handed rights hands them on, with
/// the file's path: the check may go by that path with those rights,
/// as whoever asked for the scan could. A scan with the program's own
/// rights, where those are the rights of whoever asked, hands over the
/// path and no rights. And a scan with the program's own rights that
/// nobody vouches for so hands over no path at all. Each for a file
/// that is read at the first try, for one that is read at the second,
/// and after a worker has begun anew because a detector had a fault.
#[test]
fn what_checks_who_signed_a_file_is_handed_the_open_file_and_a_path_only_for_somebody() {
    let (_keep, dir) = folder();
    // In the order in which one worker comes to them: a file with a
    // finding, the file that makes the detector fail, a file with a
    // finding after that, and one that is held at its first try.
    fs::write(dir.join("0 before.bin"), PUBLISHED).unwrap();
    fs::write(dir.join("1 fault.bin"), FAULT).unwrap();
    fs::write(dir.join("2 after.bin"), PUBLISHED).unwrap();
    fs::write(dir.join("3 held.bin"), PUBLISHED).unwrap();
    let system = of_this_computer();
    when_nobody_holds_a_file_in(&dir, &*system);
    let scan = |whose: Whose<'_>| {
        let check = NotesWhatItIsHanded::default();
        let scanner = Scanner::builder()
            .detector(GivesWay)
            .trust(check.clone())
            .options(ScanOptions {
                threads: 1,
                ..ScanOptions::default()
            })
            .build();
        let mut tree = Answering::of(&*system);
        tree.held = vec![("3 held", 1)];
        let report = scanner
            .scan_open_folders_as(
                vec![start_at(&dir, &*system)],
                &tree,
                &mut NoObserver,
                &CancelToken::new(),
                whose,
                None,
                DEEPEST,
            )
            .unwrap();
        // Three files with a finding that nobody vouched for, and the
        // one at which the detector failed.
        assert_eq!(
            (report.stats.files_scanned, report.stats.detections),
            (3, 3),
            "{:?}",
            report.skipped
        );
        assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.skipped[0].reason, SkipReason::InternalError);
        assert_eq!(report.skipped[0].path, dir.join("1 fault.bin"));
        assert_eq!(tree.tries_of("3 held.bin").len(), 2);
        // Every time, the file that it was handed was the one with the
        // finding.
        let handed = check.handed.lock().unwrap();
        assert!(handed.iter().all(|handed| handed.content == PUBLISHED));
        drop(handed);
        check.by_name()
    };

    let rights = Counted::new();
    let each_as = |how: &str| {
        ["0 before.bin", "2 after.bin", "3 held.bin"].map(|name| {
            if how == "Never" {
                how.to_owned()
            } else {
                format!("{how}({:?})", dir.join(name))
            }
        })
    };
    assert_eq!(scan(Whose::Theirs(&*rights)), each_as("As"));
    assert_eq!(scan(Whose::OwnAndTheirs), each_as("AsItself"));
    assert_eq!(scan(Whose::Own), each_as("Never"));
}

/// A scan can start at a file: it is handed over open, and is all that
/// is read of that start. Both walks give the same report of a scan
/// that starts at a file and at a folder. And a file that lies where
/// scans leave out is named as asked for and not scanned, by the walk
/// on what is open, which is the one that leaves anything out.
#[test]
fn a_start_that_is_a_file_is_read_as_the_only_file_of_it() {
    let (_keep, dir) = folder();
    let everything = a_tree_with_everything(&dir);
    let system = of_this_computer();
    let scanner = scanner();
    let left_out = [system
        .place_of(&open_to_ask(&everything.left_out).unwrap())
        .unwrap()];
    when_nobody_holds_a_file_in(&everything.root, &*system);
    let handed = |path: &Path| Start::File {
        open: File::open(path).unwrap(),
        shown: path.to_path_buf(),
    };
    let on_what_is_open = |starts: Vec<Start>, left_out: &[Place]| {
        scanner
            .scan_open_folders(
                starts,
                &*system,
                &mut NoObserver,
                &CancelToken::new(),
                (!left_out.is_empty()).then_some(LeaveOut {
                    folders: left_out,
                    places: &*system,
                }),
                DEEPEST,
            )
            .unwrap()
    };
    let both = |paths: &[PathBuf], starts: Vec<Start>| {
        let by_paths = scanner
            .scan(paths, &mut NoObserver, &CancelToken::new())
            .unwrap();
        let on_open = on_what_is_open(starts, &[]);
        assert_eq!(but_for_its_times(&on_open), but_for_its_times(&by_paths));
        on_open
    };

    // One file, with a finding.
    let found = everything
        .root
        .join("plain")
        .join("found")
        .join("00000.bin");
    let report = both(std::slice::from_ref(&found), vec![handed(&found)]);
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (1, 1)
    );
    assert_eq!(report.detections[0].path, found);

    // A file and a folder, in the order in which they were named.
    let clean = everything.root.join("plain").join("clean");
    let report = both(
        &[found.clone(), clean.clone()],
        vec![handed(&found), start_at(&clean, &*system)],
    );
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (13, 1)
    );
    assert_eq!(report.roots, [found.clone(), clean.clone()]);

    // The same two starts with a folder to leave out that neither lies
    // in: every file is asked where it is, and the report is the same.
    let asked = on_what_is_open(vec![handed(&found), start_at(&clean, &*system)], &left_out);
    assert_eq!(but_for_its_times(&asked), but_for_its_times(&report));

    // A file that lies in a folder which scans leave out.
    let inside = everything.left_out.join("in it.bin");
    let report = on_what_is_open(vec![handed(&inside)], &left_out);
    assert!(report.nothing_was_scanned());
    assert_eq!(report.left_out.len(), 1);
    let named = &report.left_out[0];
    assert!(named.root && !named.folder, "{named:?}");
    assert_eq!(named.path, inside);
}

/// What such a scan is not handed: nothing to start at, and paths to
/// leave out, which it has nothing to compare with. And a scan that was
/// cancelled before it began reads nothing.
#[test]
fn a_scan_on_what_is_open_refuses_what_it_cannot_do_and_stops_when_it_is_told() {
    let (_keep, dir) = folder();
    common::tree(&dir, 3, 2);
    let system: Arc<dyn System> = of_this_computer();
    let tree: &dyn Tree = &*system;
    when_nobody_holds_a_file_in(&dir, &*system);

    let nothing = scanner().scan_open_folders(
        Vec::new(),
        tree,
        &mut NoObserver,
        &CancelToken::new(),
        None,
        DEEP_ENOUGH,
    );
    assert!(matches!(nothing, Err(ScanError::NoRoots)), "{nothing:?}");

    let with_paths_to_leave_out = scanner().with_options(ScanOptions {
        exclude: vec![dir.join("clean")],
        ..ScanOptions::default()
    });
    let refused = with_paths_to_leave_out.scan_open_folders(
        vec![start_at(&dir, &*system)],
        tree,
        &mut NoObserver,
        &CancelToken::new(),
        None,
        DEEP_ENOUGH,
    );
    assert!(
        matches!(refused, Err(ScanError::PathsToLeaveOut(1))),
        "{refused:?}"
    );

    let cancel = CancelToken::new();
    cancel.cancel();
    let cancelled = scanner()
        .scan_open_folders(
            vec![start_at(&dir, &*system)],
            tree,
            &mut NoObserver,
            &cancel,
            None,
            DEEP_ENOUGH,
        )
        .unwrap();
    assert!(cancelled.cancelled);
    assert_eq!(cancelled.stats.files_scanned, 0);

    // Told nothing of the kind, it reads all five.
    let report = on_what_is_open(&scanner(), &dir, &*system, tree, &[], DEEP_ENOUGH);
    assert_eq!(
        (report.stats.files_scanned, report.stats.detections),
        (5, 2)
    );
    assert!(!report.cancelled);
}
