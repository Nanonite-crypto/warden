//! A scan that leaves folders out by where they really are.
//!
//! Most of these tests hand the scan a stand-in for the system's answer
//! about an open file, so that they run on every system and can say what
//! no real folder can be made to say on demand: no answer, a wrong guess,
//! another of a file's names. The stand-in knows the files of a test by
//! what they are, and never by a path: a path is what the scan must not
//! go by. The tests at the end ask Linux itself.
//!
//! Nothing here is malware. A "threat" is a harmless file whose hash the
//! test registers in a throwaway signature database: a report that names
//! it shows that the file was read.

#![allow(clippy::unwrap_used)]

mod common;

use std::cell::Cell;
use std::fs::{self, File};
use std::io::{self, Seek};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{ByNames, DEEP_ENOUGH};
use same_file::Handle;
use warden_engine::{
    CancelToken, HashDetector, LeaveOut, LeftOut, NoObserver, Place, Places, Rights, ScanObserver,
    ScanOptions, ScanReport, Scanner, Whose,
};
use warden_sigdb::{Category, SigDb, SigDbBuilder};

/// What every "threat" of these tests holds.
const THREAT: &[u8] = b"a harmless file that the test's own signature database knows";

fn scanner_with(options: ScanOptions) -> Scanner {
    let mut builder = SigDbBuilder::new();
    builder
        .add(
            warden_engine::sha256(THREAT),
            "Test.LeftOut",
            Category::Malware,
        )
        .unwrap();
    let database = Arc::new(SigDb::from_bytes(builder.build().unwrap().0).unwrap());
    Scanner::builder()
        .detector(HashDetector::with_database(database))
        .options(options)
        .build()
}

fn scanner() -> Scanner {
    scanner_with(ScanOptions::default())
}

/// A tree of folders and "threats" in a folder of its own.
struct Tree {
    _keep: tempfile::TempDir,
    root: PathBuf,
}

impl Tree {
    /// With a threat at each of `files`, which are written with `/`.
    fn with(files: &[&str]) -> Self {
        let keep = tempfile::tempdir().unwrap();
        // By the name that the system has for it: on some systems the
        // folder for temporary files is reached through a link.
        let root = if cfg!(windows) {
            keep.path().to_path_buf()
        } else {
            fs::canonicalize(keep.path()).unwrap()
        };
        let tree = Self { _keep: keep, root };
        for file in files {
            tree.threat(file);
        }
        tree
    }

    fn path(&self, relative: &str) -> PathBuf {
        relative
            .split('/')
            .filter(|name| !name.is_empty())
            .fold(self.root.clone(), |path, name| path.join(name))
    }

    fn threat(&self, relative: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, THREAT).unwrap();
    }

    /// A path of a report, as the test wrote it: below the tree, with
    /// `/`. The tree itself is "".
    fn relative(&self, path: &Path) -> String {
        let root = std::path::absolute(&self.root).unwrap();
        path.strip_prefix(&root)
            .unwrap_or_else(|_| panic!("{} is not in the tree", path.display()))
            .to_string_lossy()
            .replace('\\', "/")
    }

    /// The files that a report names as detected: the threats that the
    /// scan read.
    fn read(&self, report: &ScanReport) -> Vec<String> {
        report
            .detections
            .iter()
            .map(|detection| self.relative(&detection.path))
            .collect()
    }

    /// What a report names as left out: the path, whether it is a
    /// folder, and whether the scan was given it.
    fn left_out(&self, report: &ScanReport) -> Vec<(String, bool, bool)> {
        report
            .left_out
            .iter()
            .map(|left_out| {
                (
                    self.relative(&left_out.path),
                    left_out.folder,
                    left_out.root,
                )
            })
            .collect()
    }
}

/// The place that the stand-in gives what is at `relative` in a tree,
/// unless a test says otherwise.
fn place(relative: &str) -> Place {
    Place {
        volume: "the tree".to_owned(),
        names: relative
            .split('/')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect(),
    }
}

thread_local! {
    /// Whether this thread has the stand-in rights on.
    static RIGHTS_ON: Cell<bool> = const { Cell::new(false) };
}

/// Rights that change nothing about what a thread may open, and that a
/// thread can be asked about.
struct Marked;

impl Rights for Marked {
    fn take_on(&self) -> io::Result<()> {
        assert!(!RIGHTS_ON.replace(true), "taken on twice on one thread");
        Ok(())
    }

    fn lay_down(&self) {
        assert!(RIGHTS_ON.replace(false), "laid down without being on");
    }
}

/// What the stand-in knows about one file or folder.
struct Known {
    /// What it is: an open handle that an asked file is compared with.
    what: Handle,
    /// Where the test's tree has it, for the list of what was asked.
    relative: String,
    place: Result<Place, String>,
    names: Result<u64, String>,
}

/// One question to the stand-in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Question {
    /// What was asked about, as the test's tree has it.
    about: String,
    /// `true` for where it is, `false` for how many names it has.
    place: bool,
    /// Whether the asking thread had the stand-in rights on.
    with_rights: bool,
}

/// The stand-in for the system's answer about an open file.
///
/// It is made from a tree as that is when it is made: everything in it
/// has one name and is where its path says, until a test says otherwise.
/// It keeps what it was asked.
struct Told {
    known: Vec<Known>,
    asked: Mutex<Vec<Question>>,
}

impl Told {
    fn about(tree: &Tree) -> Self {
        fn add(known: &mut Vec<Known>, tree: &Tree, path: &Path) {
            let relative = tree.relative(&std::path::absolute(path).unwrap());
            known.push(Known {
                what: Handle::from_path(path).unwrap(),
                place: Ok(place(&relative)),
                names: Ok(1),
                relative,
            });
            if !path.is_dir() {
                return;
            }
            let mut below: Vec<PathBuf> = fs::read_dir(path)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            below.sort();
            for path in below {
                // A link is not something of its own: what it leads to
                // is known where that is.
                if !fs::symlink_metadata(&path).unwrap().is_symlink() {
                    add(known, tree, &path);
                }
            }
        }
        let mut known = Vec::new();
        add(&mut known, tree, &tree.root);
        Self {
            known,
            asked: Mutex::new(Vec::new()),
        }
    }

    fn known(&mut self, relative: &str) -> &mut Known {
        self.known
            .iter_mut()
            .find(|known| known.relative == relative)
            .unwrap_or_else(|| panic!("{relative} is not in the tree"))
    }

    /// Says that what is at `relative` really is at `place`.
    fn really_at(mut self, relative: &str, place: Place) -> Self {
        self.known(relative).place = Ok(place);
        self
    }

    /// Says that the system does not tell where `relative` is.
    fn has_no_place(mut self, relative: &str) -> Self {
        self.known(relative).place = Err("the stand-in does not say".to_owned());
        self
    }

    /// Says how many names the file at `relative` has.
    fn has_names(mut self, relative: &str, names: u64) -> Self {
        self.known(relative).names = Ok(names);
        self
    }

    /// Says that the system does not tell how many names it has.
    fn does_not_count_names(mut self, relative: &str) -> Self {
        self.known(relative).names = Err("the stand-in does not count".to_owned());
        self
    }

    /// What was asked, sorted: the threads of a scan ask in no order.
    fn asked(&self) -> Vec<Question> {
        let mut asked = self.asked.lock().unwrap().clone();
        asked.sort();
        asked
    }

    /// What was asked where it is, sorted.
    fn asked_for_a_place(&self) -> Vec<String> {
        self.asked()
            .into_iter()
            .filter(|question| question.place)
            .map(|question| question.about)
            .collect()
    }

    /// What was asked how many names it has, sorted.
    fn asked_for_names(&self) -> Vec<String> {
        self.asked()
            .into_iter()
            .filter(|question| !question.place)
            .map(|question| question.about)
            .collect()
    }

    fn find(&self, open: &File, place: bool) -> io::Result<&Known> {
        // A file is asked before a byte of it is read.
        if open.metadata()?.is_file() {
            let mut open = open;
            assert_eq!(
                open.stream_position()?,
                0,
                "a file was read from before it was asked about"
            );
        }
        let what = Handle::from_file(open.try_clone()?)?;
        let known = self
            .known
            .iter()
            .find(|known| known.what == what)
            .ok_or_else(|| {
                io::Error::other("the stand-in was asked about a file it does not know")
            })?;
        self.asked.lock().unwrap().push(Question {
            about: known.relative.clone(),
            place,
            with_rights: RIGHTS_ON.with(Cell::get),
        });
        Ok(known)
    }
}

impl Places for Told {
    fn place_of(&self, open: &File) -> io::Result<Place> {
        self.find(open, true)?
            .place
            .clone()
            .map_err(io::Error::other)
    }

    fn names_of(&self, open: &File) -> io::Result<u64> {
        self.find(open, false)?
            .names
            .clone()
            .map_err(io::Error::other)
    }
}

/// A stand-in that must not be asked anything.
struct NeverAsked;

impl Places for NeverAsked {
    fn place_of(&self, _open: &File) -> io::Result<Place> {
        panic!("a scan with no folder to leave out asked where a file is");
    }

    fn names_of(&self, _open: &File) -> io::Result<u64> {
        panic!("a scan with no folder to leave out asked how many names a file has");
    }
}

/// A scan of what is at `roots`, on what is open, that leaves `folders`
/// out. Only such a scan leaves folders out by where they are: it is
/// the scan that a service makes. It walks over a tree that is a
/// stand-in too, see `common`.
fn scan_with(
    scanner: &Scanner,
    roots: &[PathBuf],
    folders: &[Place],
    places: &dyn Places,
) -> ScanReport {
    let tree = ByNames::new();
    scanner
        .scan_open_folders(
            tree.starts(roots),
            &tree,
            &mut NoObserver,
            &CancelToken::new(),
            Some(LeaveOut { folders, places }),
            DEEP_ENOUGH,
        )
        .unwrap()
}

/// A scan of the whole tree that leaves `folders` out.
fn scan(tree: &Tree, folders: &[Place], places: &dyn Places) -> ScanReport {
    scan_with(
        &scanner(),
        std::slice::from_ref(&tree.root),
        folders,
        places,
    )
}

fn strings(of: &[&str]) -> Vec<String> {
    of.iter().map(|&text| text.to_owned()).collect()
}

#[test]
fn without_folders_to_leave_out_nothing_is_asked() {
    let tree = Tree::with(&["keep/a.bin", "games/b.bin"]);
    let report = scan(&tree, &[], &NeverAsked);
    let plain = scanner()
        .scan(
            std::slice::from_ref(&tree.root),
            &mut NoObserver,
            &CancelToken::new(),
        )
        .unwrap();

    assert_eq!(tree.read(&report), ["games/b.bin", "keep/a.bin"]);
    assert_eq!(report.detections, plain.detections);
    assert_eq!(report.stats.files_scanned, 2);
    assert!(report.left_out.is_empty());
    assert_eq!(report.stats.folders_left_out, 0);
    assert_eq!(report.stats.files_left_out, 0);
    assert_eq!(report.stats.places_not_told, 0);
    assert_eq!(report.place_not_told_because, None);
    assert!(!report.nothing_was_scanned());
}

#[test]
fn a_folder_that_lies_in_one_is_passed_over_and_nothing_in_it_is_opened() {
    let tree = Tree::with(&[
        "keep/a.bin",
        "keep/deep/d.bin",
        "games/b.bin",
        "games/deep/c.bin",
        "gamesroom/e.bin",
    ]);
    let told = Told::about(&tree);
    let report = scan(&tree, &[place("games")], &told);

    // What is outside was read. What only begins like the folder is
    // outside.
    assert_eq!(
        tree.read(&report),
        ["gamesroom/e.bin", "keep/a.bin", "keep/deep/d.bin"]
    );
    assert_eq!(report.stats.files_scanned, 3);
    // The folder is named, as a folder, and with no number of files:
    // nobody counted what is in it.
    assert_eq!(tree.left_out(&report), [("games".to_owned(), true, false)]);
    assert!(!report.left_out_truncated);
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(report.stats.files_left_out, 0);
    assert_eq!(report.stats.excluded, 0);
    assert_eq!(report.stats.files_skipped, 0);
    assert!(!report.nothing_was_scanned());

    // Asked where they are: the folder that the scan was given, the one
    // folder that should lie in a folder to leave out, and every file
    // that was opened. Not the other folders, and nothing in the folder
    // that was passed over.
    assert_eq!(
        told.asked_for_a_place(),
        [
            "",
            "games",
            "gamesroom/e.bin",
            "keep/a.bin",
            "keep/deep/d.bin"
        ]
    );
    // And nobody's names were counted: no file that was opened lies in
    // the folder.
    assert_eq!(told.asked_for_names(), strings(&[]));
    assert_eq!(report.stats.places_not_told, 0);
}

#[test]
fn a_folder_that_the_scan_was_given_and_that_lies_in_one_is_left_out_whole() {
    let tree = Tree::with(&["keep/a.bin", "games/b.bin", "games/deep/c.bin"]);
    let folders = [place("games")];

    // Below the folder to leave out, next to a path that is scanned.
    let told = Told::about(&tree);
    let report = scan_with(
        &scanner(),
        &[tree.path("games/deep"), tree.path("keep")],
        &folders,
        &told,
    );
    assert_eq!(tree.read(&report), ["keep/a.bin"]);
    assert_eq!(
        tree.left_out(&report),
        [("games/deep".to_owned(), true, true)]
    );
    assert_eq!(report.stats.folders_left_out, 1);
    // One of two paths was read, so this is a scan.
    assert!(!report.nothing_was_scanned());
    assert_eq!(
        told.asked_for_a_place(),
        ["games/deep", "keep", "keep/a.bin"]
    );

    // The folder itself, alone: nothing was read, and the report must
    // not be taken for one of a scan that looked and found nothing.
    let told = Told::about(&tree);
    let report = scan_with(&scanner(), &[tree.path("games")], &folders, &told);
    assert!(report.detections.is_empty());
    assert!(report.is_clean());
    assert_eq!(report.stats.files_scanned, 0);
    assert_eq!(tree.left_out(&report), [("games".to_owned(), true, true)]);
    assert!(report.nothing_was_scanned());
    assert_eq!(told.asked_for_a_place(), ["games"]);
}

#[test]
fn a_file_that_the_scan_was_given_is_asked_like_every_file() {
    let tree = Tree::with(&["keep/a.bin", "games/b.bin"]);
    let folders = [place("games")];

    // It is not left out like a folder, by its place alone: its names
    // are counted.
    let told = Told::about(&tree);
    let report = scan_with(&scanner(), &[tree.path("games/b.bin")], &folders, &told);
    assert!(report.detections.is_empty());
    assert_eq!(
        tree.left_out(&report),
        [("games/b.bin".to_owned(), false, true)]
    );
    assert_eq!(report.stats.files_left_out, 1);
    assert_eq!(report.stats.folders_left_out, 0);
    assert!(report.nothing_was_scanned());
    assert_eq!(told.asked_for_a_place(), ["games/b.bin"]);
    assert_eq!(told.asked_for_names(), ["games/b.bin"]);

    // With a second name it is scanned, and counted as such.
    let told = Told::about(&tree).has_names("games/b.bin", 2);
    let report = scan_with(&scanner(), &[tree.path("games/b.bin")], &folders, &told);
    assert_eq!(tree.read(&report), ["games/b.bin"]);
    assert!(report.left_out.is_empty());
    assert_eq!(report.stats.files_left_out, 0);
    assert_eq!(report.stats.scanned_with_more_names, 1);
    assert!(!report.nothing_was_scanned());
}

#[test]
fn a_file_is_left_out_for_where_it_is_and_not_for_the_path_that_led_to_it() {
    let tree = Tree::with(&["keep/a.bin", "keep/b.bin", "games/c.bin"]);
    // The system says of a file that the scan reaches through `keep`
    // that it really lies in `games`: as it would of a file reached
    // through a drive letter that somebody made up, or through a link
    // that the listing did not take for one.
    let told = Told::about(&tree).really_at("keep/b.bin", place("games/b.bin"));
    let report = scan(&tree, &[place("games")], &told);

    assert_eq!(tree.read(&report), ["keep/a.bin"]);
    assert_eq!(
        tree.left_out(&report),
        [
            ("games".to_owned(), true, false),
            ("keep/b.bin".to_owned(), false, false)
        ]
    );
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(report.stats.files_left_out, 1);

    // And the other way round: a file whose path leads through `games`
    // and that really lies elsewhere is scanned. The folder is asked,
    // because it should lie in the folder to leave out, and says that it
    // does not.
    let told = Told::about(&tree)
        .really_at("games", place("somewhere/else"))
        .really_at("games/c.bin", place("somewhere/else/c.bin"));
    let report = scan(&tree, &[place("games")], &told);
    assert_eq!(
        tree.read(&report),
        ["games/c.bin", "keep/a.bin", "keep/b.bin"]
    );
    assert!(report.left_out.is_empty());
    assert_eq!(report.stats.folders_left_out, 0);
    assert_eq!(report.stats.files_left_out, 0);
}

#[test]
fn a_file_with_a_second_name_is_scanned_whichever_name_the_system_answers_with() {
    let tree = Tree::with(&["keep/a.bin", "keep/b.bin"]);
    // The file is reached by its name in `keep`. It has a second name
    // in `games`, and that is the one the system answers with.
    let told = Told::about(&tree)
        .really_at("keep/b.bin", place("games/b.bin"))
        .has_names("keep/b.bin", 2);
    let report = scan(&tree, &[place("games")], &told);

    assert_eq!(tree.read(&report), ["keep/a.bin", "keep/b.bin"]);
    assert!(report.left_out.is_empty());
    assert_eq!(report.stats.scanned_with_more_names, 1);
    // Only that file's names were counted: the other does not lie in
    // the folder.
    assert_eq!(told.asked_for_names(), ["keep/b.bin"]);

    // A file that the system counts no name for at all is not one with
    // exactly one name either.
    let told = Told::about(&tree)
        .really_at("keep/b.bin", place("games/b.bin"))
        .has_names("keep/b.bin", 0);
    let report = scan(&tree, &[place("games")], &told);
    assert_eq!(tree.read(&report), ["keep/a.bin", "keep/b.bin"]);
    assert_eq!(report.stats.scanned_with_more_names, 1);
}

#[test]
fn a_folder_that_only_should_lie_in_one_is_walked_and_counted_from_where_it_is() {
    let tree = Tree::with(&["games/b.bin", "games/deep/c.bin", "games/other/d.bin"]);
    // By its names the folder lies in the folder to leave out. The
    // system says that it is elsewhere: something on the way to it was
    // swapped. So it is walked. What is below it is counted from where
    // it really is, and one folder there is to be left out too.
    let told = Told::about(&tree)
        .really_at("games", place("moved"))
        .really_at("games/b.bin", place("moved/b.bin"))
        .really_at("games/deep", place("moved/deep"))
        .really_at("games/deep/c.bin", place("moved/deep/c.bin"))
        .really_at("games/other", place("moved/other"))
        .really_at("games/other/d.bin", place("moved/other/d.bin"));
    let report = scan(&tree, &[place("games"), place("moved/deep")], &told);

    assert_eq!(tree.read(&report), ["games/b.bin", "games/other/d.bin"]);
    assert_eq!(
        tree.left_out(&report),
        [("games/deep".to_owned(), true, false)]
    );
    // `games/deep` was asked because it should lie in `moved/deep`,
    // counted from where `games` really is. `games/other` should lie in
    // no folder to leave out and was not asked.
    assert_eq!(
        told.asked_for_a_place(),
        [
            "",
            "games",
            "games/b.bin",
            "games/deep",
            "games/other/d.bin"
        ]
    );
}

#[test]
fn the_names_are_counted_from_the_folder_that_is_being_listed() {
    // Two folders next to each other, each with a `games`, and only one
    // of the two is to be left out. Whichever the listing comes to
    // first, the other's `games` is counted from its own folder and not
    // from the one before.
    let tree = Tree::with(&["a/games/b.bin", "z/games/c.bin"]);
    let told = Told::about(&tree);
    let report = scan(&tree, &[place("a/games")], &told);

    assert_eq!(tree.read(&report), ["z/games/c.bin"]);
    assert_eq!(
        tree.left_out(&report),
        [("a/games".to_owned(), true, false)]
    );
    assert_eq!(report.stats.files_left_out, 0);
    assert_eq!(told.asked_for_a_place(), ["", "a/games", "z/games/c.bin"]);
}

#[test]
fn the_report_keeps_the_first_reason_that_the_system_gave() {
    let tree = Tree::with(&["games/b.bin", "games/c.bin"]);
    // The folder that the scan was given is asked before any file is
    // opened, so its reason is the first.
    let told = Told::about(&tree)
        .has_no_place("")
        .does_not_count_names("games/b.bin")
        .does_not_count_names("games/c.bin");
    let report = scan(&tree, &[place("games")], &told);

    assert_eq!(tree.read(&report), ["games/b.bin", "games/c.bin"]);
    assert_eq!(report.stats.places_not_told, 3);
    assert_eq!(
        report.place_not_told_because.as_deref(),
        Some("where it is: the stand-in does not say")
    );
}

#[test]
fn a_folder_whose_place_is_not_told_is_walked_and_its_files_are_asked_one_by_one() {
    let tree = Tree::with(&["games/b.bin", "games/deep/c.bin"]);
    let told = Told::about(&tree).has_no_place("games");
    let report = scan(&tree, &[place("games")], &told);

    // No folder was passed over, and still nothing was read: each file
    // said for itself that it lies in the folder.
    assert!(report.detections.is_empty());
    assert_eq!(report.stats.files_scanned, 0);
    assert_eq!(
        tree.left_out(&report),
        [
            ("games/b.bin".to_owned(), false, false),
            ("games/deep/c.bin".to_owned(), false, false)
        ]
    );
    assert_eq!(report.stats.folders_left_out, 0);
    assert_eq!(report.stats.files_left_out, 2);
    // So this is no clean result, although no path of the scan was left
    // out.
    assert!(report.is_clean());
    assert!(report.nothing_was_scanned());
    // The report says that the system did not answer, how often, and
    // what it said the first time.
    assert_eq!(report.stats.places_not_told, 1);
    assert_eq!(
        report.place_not_told_because.as_deref(),
        Some("where it is: the stand-in does not say")
    );
    // The folder below has nothing to be counted from and was not
    // asked.
    assert_eq!(
        told.asked_for_a_place(),
        ["", "games", "games/b.bin", "games/deep/c.bin"]
    );
}

#[test]
fn a_path_of_the_scan_without_a_place_leaves_nothing_to_count_from() {
    let tree = Tree::with(&["keep/a.bin", "games/b.bin", "games/deep/c.bin"]);
    let told = Told::about(&tree).has_no_place("");
    let report = scan(&tree, &[place("games")], &told);

    // No folder below it is asked, and none is passed over. The files
    // decide, each for itself.
    assert_eq!(
        told.asked_for_a_place(),
        ["", "games/b.bin", "games/deep/c.bin", "keep/a.bin"]
    );
    assert_eq!(tree.read(&report), ["keep/a.bin"]);
    assert_eq!(
        tree.left_out(&report),
        [
            ("games/b.bin".to_owned(), false, false),
            ("games/deep/c.bin".to_owned(), false, false)
        ]
    );
    assert_eq!(report.stats.folders_left_out, 0);
    assert_eq!(report.stats.files_left_out, 2);
    assert_eq!(report.stats.places_not_told, 1);
    assert!(!report.nothing_was_scanned());
}

#[test]
fn a_file_about_which_the_system_does_not_answer_is_scanned() {
    let tree = Tree::with(&["games/b.bin", "games/c.bin", "games/d.bin"]);
    // The folder has no place, so that its files are asked. One has no
    // place either, and of one the names are not counted.
    let told = Told::about(&tree)
        .has_no_place("games")
        .has_no_place("games/b.bin")
        .does_not_count_names("games/c.bin");
    let report = scan(&tree, &[place("games")], &told);

    assert_eq!(tree.read(&report), ["games/b.bin", "games/c.bin"]);
    assert_eq!(
        tree.left_out(&report),
        [("games/d.bin".to_owned(), false, false)]
    );
    assert_eq!(report.stats.files_left_out, 1);
    // The folder and the two files.
    assert_eq!(report.stats.places_not_told, 3);
    let because = report.place_not_told_because.as_deref().unwrap();
    assert!(
        because == "where it is: the stand-in does not say"
            || because == "how many names it has: the stand-in does not count",
        "{because}"
    );
    assert!(!report.nothing_was_scanned());
}

#[test]
fn what_was_left_out_is_named_up_to_a_bound_and_a_path_of_the_scan_always() {
    let files: Vec<String> = (1..=5)
        .map(|number| format!("games/f{number}.bin"))
        .collect();
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    let tree = Tree::with(&files);
    let scanner = scanner_with(ScanOptions {
        max_recorded_skips: 2,
        ..ScanOptions::default()
    });
    let folders = [place("games")];

    // Found below a path of the scan, and left out one by one: two are
    // named, and all five are counted.
    let told = Told::about(&tree).has_no_place("games");
    let report = scan_with(&scanner, std::slice::from_ref(&tree.root), &folders, &told);
    assert_eq!(report.left_out.len(), 2);
    assert!(report.left_out_truncated);
    assert_eq!(report.stats.files_left_out, 5);
    assert!(report.left_out.iter().all(|left_out| !left_out.root));

    // Each of them asked for by name: all five are named.
    let told = Told::about(&tree);
    let roots: Vec<PathBuf> = files.iter().map(|file| tree.path(file)).collect();
    let report = scan_with(&scanner, &roots, &folders, &told);
    assert_eq!(
        tree.left_out(&report),
        files
            .iter()
            .map(|&file| (file.to_owned(), false, true))
            .collect::<Vec<_>>()
    );
    assert!(!report.left_out_truncated);
    assert_eq!(report.stats.files_left_out, 5);
}

/// Keeps what a scan tells its observer about what it left out.
#[derive(Default)]
struct Heard {
    left_out: Vec<LeftOut>,
}

impl ScanObserver for Heard {
    fn on_left_out(&mut self, left_out: &LeftOut) {
        self.left_out.push(left_out.clone());
    }
}

#[test]
fn the_observer_hears_of_what_is_left_out_and_the_number_of_threads_changes_nothing() {
    let tree = Tree::with(&[
        "keep/a.bin",
        "games/b.bin",
        "games/deep/c.bin",
        "more/d.bin",
        "more/e.bin",
    ]);
    let folders = [place("games"), place("more")];
    let mut reports = Vec::new();
    for threads in [1, 4] {
        // `more` does not say where it is, so its files are asked one by
        // one by the threads that read.
        let told = Told::about(&tree).has_no_place("more");
        let mut heard = Heard::default();
        let names = ByNames::new();
        let report = scanner_with(ScanOptions {
            threads,
            ..ScanOptions::default()
        })
        .scan_open_folders(
            names.starts(std::slice::from_ref(&tree.root)),
            &names,
            &mut heard,
            &CancelToken::new(),
            Some(LeaveOut {
                folders: &folders,
                places: &told,
            }),
            DEEP_ENOUGH,
        )
        .unwrap();
        assert_eq!(report.threads, threads);
        heard
            .left_out
            .sort_by(|left, right| left.path.cmp(&right.path));
        assert_eq!(heard.left_out, report.left_out);
        reports.push(report);
    }
    assert_eq!(
        tree.left_out(&reports[0]),
        [
            ("games".to_owned(), true, false),
            ("more/d.bin".to_owned(), false, false),
            ("more/e.bin".to_owned(), false, false)
        ]
    );
    assert_eq!(reports[0].left_out, reports[1].left_out);
    assert_eq!(reports[0].detections, reports[1].detections);
    assert_eq!(tree.read(&reports[0]), ["keep/a.bin"]);
    for report in &reports {
        assert_eq!(report.stats.folders_left_out, 1);
        assert_eq!(report.stats.files_left_out, 2);
        assert_eq!(report.stats.places_not_told, 1);
    }
}

#[test]
fn a_file_is_asked_with_the_programs_own_rights_and_a_folder_with_those_of_the_scan() {
    let tree = Tree::with(&["keep/a.bin", "games/b.bin", "more/c.bin"]);
    let told = Told::about(&tree).has_no_place("more");
    let names = ByNames::new();
    let report = scanner()
        .scan_open_folders_as(
            names.starts(std::slice::from_ref(&tree.root)),
            &names,
            &mut NoObserver,
            &CancelToken::new(),
            Whose::Theirs(&Marked),
            Some(LeaveOut {
                folders: &[place("games"), place("more")],
                places: &told,
            }),
            DEEP_ENOUGH,
        )
        .unwrap();
    assert_eq!(tree.read(&report), ["keep/a.bin"]);
    assert_eq!(report.stats.folders_left_out, 1);
    assert_eq!(report.stats.files_left_out, 1);

    let question = |about: &str, place: bool, with_rights: bool| Question {
        about: about.to_owned(),
        place,
        with_rights,
    };
    assert_eq!(
        told.asked(),
        [
            // The folders: by the thread that lists, which has the
            // rights of the scan on for as long as it lists.
            question("", true, true),
            question("games", true, true),
            // The files: after the rights that they were opened with
            // were laid down.
            question("keep/a.bin", true, false),
            question("more", true, true),
            question("more/c.bin", false, false),
            question("more/c.bin", true, false),
        ]
    );
    // And no thread was left with them on.
    assert!(!RIGHTS_ON.with(Cell::get));
}

#[cfg(target_os = "linux")]
mod on_linux {
    //! The same rules with the answers of Linux itself.

    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    use warden_engine::places::OfTheSystem;

    use super::*;

    /// Where Linux says that `path` is.
    fn real_place(path: &Path) -> Place {
        OfTheSystem.place_of(&File::open(path).unwrap()).unwrap()
    }

    fn scan_of(roots: &[PathBuf], folders: &[Place]) -> ScanReport {
        scan_with(&scanner(), roots, folders, &OfTheSystem)
    }

    #[test]
    fn a_folder_is_left_out_by_whatever_path_the_scan_comes_to_it() {
        let tree = Tree::with(&["keep/a.bin", "games/b.bin", "games/deep/c.bin"]);
        let folders = [real_place(&tree.path("games"))];

        // From the folder above it.
        let report = scan_of(std::slice::from_ref(&tree.root), &folders);
        assert_eq!(tree.read(&report), ["keep/a.bin"]);
        assert_eq!(tree.left_out(&report), [("games".to_owned(), true, false)]);
        assert_eq!(report.stats.places_not_told, 0);

        // From a link to the folder above it, which is somewhere else
        // altogether: the names are counted from where that really is.
        let elsewhere = tempfile::tempdir().unwrap();
        let link = elsewhere.path().join("a-link-to-the-tree");
        symlink(&tree.root, &link).unwrap();
        let report = scan_of(std::slice::from_ref(&link), &folders);
        assert_eq!(report.stats.files_scanned, 1);
        assert_eq!(report.stats.folders_left_out, 1);
        assert_eq!(report.left_out[0].path, link.join("games"));
        assert!(!report.left_out[0].root);

        // By a link to the folder itself, and by a roundabout path: all
        // of it is left out, and nothing was scanned.
        let straight_to_it = elsewhere.path().join("a-link-to-the-folder");
        symlink(tree.path("games"), &straight_to_it).unwrap();
        let roundabout = tree.path("keep").join("..").join("games");
        for root in [straight_to_it, roundabout] {
            let report = scan_of(std::slice::from_ref(&root), &folders);
            assert_eq!(report.stats.files_scanned, 0, "{}", root.display());
            assert_eq!(
                report.left_out,
                [LeftOut {
                    path: root.clone(),
                    folder: true,
                    root: true
                }]
            );
            assert!(report.nothing_was_scanned());
        }

        // A link to the folder that the scan finds on its way is not
        // followed, as in every scan. Nothing is left out for it: what
        // it leads to is not scanned by this path anyway.
        symlink(tree.path("games"), tree.path("keep/a-link-to-games")).unwrap();
        let report = scan_of(&[tree.path("keep")], &folders);
        assert_eq!(tree.read(&report), ["keep/a.bin"]);
        assert_eq!(report.stats.links_not_followed, 1);
        assert!(report.left_out.is_empty());
    }

    #[test]
    fn a_link_put_where_the_folder_was_leads_to_files_that_are_scanned() {
        let tree = Tree::with(&["games/b.bin", "users-own/threat.bin"]);
        let folders = [real_place(&tree.path("games"))];
        // The folder goes, and a link to another folder takes its name.
        fs::remove_dir_all(tree.path("games")).unwrap();
        symlink(tree.path("users-own"), tree.path("games")).unwrap();

        // Asked for by the name that the folder to leave out had: what
        // is opened is the other folder, and that says where it is.
        let report = scan_of(&[tree.path("games")], &folders);
        assert_eq!(tree.read(&report), ["games/threat.bin"]);
        assert!(report.left_out.is_empty());
        assert_eq!(report.stats.files_left_out, 0);

        // A file in it asked for by a path through that name, too.
        let report = scan_of(&[tree.path("games/threat.bin")], &folders);
        assert_eq!(tree.read(&report), ["games/threat.bin"]);
        assert!(report.left_out.is_empty());

        // And from above, the link is a link: not followed, and the
        // other folder is scanned where it is.
        let report = scan_of(std::slice::from_ref(&tree.root), &folders);
        assert_eq!(tree.read(&report), ["users-own/threat.bin"]);
        assert_eq!(report.stats.links_not_followed, 1);
        assert!(report.left_out.is_empty());
    }

    #[test]
    fn a_second_name_gets_a_file_scanned() {
        let tree = Tree::with(&["keep/a.bin", "games/b.bin", "games/c.bin"]);
        let folders = [real_place(&tree.path("games"))];
        // One file of the folder gets a second name outside it.
        fs::hard_link(tree.path("games/b.bin"), tree.path("keep/b-too.bin")).unwrap();

        // Asked for by its name in the folder: it lies there, and it is
        // scanned, because it has two names. The other file is left out.
        let report = scan_of(
            &[tree.path("games/b.bin"), tree.path("games/c.bin")],
            &folders,
        );
        assert_eq!(tree.read(&report), ["games/b.bin"]);
        assert_eq!(
            tree.left_out(&report),
            [("games/c.bin".to_owned(), false, true)]
        );
        assert_eq!(report.stats.scanned_with_more_names, 1);
        assert_eq!(report.stats.files_left_out, 1);

        // From above, the folder is passed over, and the file is read
        // by its other name.
        let report = scan_of(std::slice::from_ref(&tree.root), &folders);
        assert_eq!(tree.read(&report), ["keep/a.bin", "keep/b-too.bin"]);
        assert_eq!(tree.left_out(&report), [("games".to_owned(), true, false)]);
    }

    #[test]
    fn names_are_compared_as_they_are_written() {
        let tree = Tree::with(&["games/a.bin", "Games/b.bin", "GAMES/c.bin"]);
        let report = scan_of(
            std::slice::from_ref(&tree.root),
            &[real_place(&tree.path("games"))],
        );
        assert_eq!(tree.read(&report), ["GAMES/c.bin", "Games/b.bin"]);
        assert_eq!(tree.left_out(&report), [("games".to_owned(), true, false)]);
    }

    #[test]
    fn the_folder_next_to_one_whose_name_is_not_text_is_not_taken_for_it() {
        let tree = Tree::with(&[]);
        // Two folders. The name of one is a byte that is no text, and
        // the name of the other is the character that such a byte
        // becomes when text is made of it.
        let not_text = tree.root.join(std::ffi::OsStr::from_bytes(&[0xff]));
        let replacement = tree.root.join("\u{fffd}");
        for folder in [&not_text, &replacement] {
            fs::create_dir(folder).unwrap();
            fs::write(folder.join("threat.bin"), THREAT).unwrap();
        }
        assert_eq!(not_text.to_string_lossy(), replacement.to_string_lossy());

        let report = scan_of(
            std::slice::from_ref(&tree.root),
            &[real_place(&replacement)],
        );
        // The folder that is to be left out is. The other is scanned:
        // the system has no answer about what is in it that could be
        // compared, and what is not answered is scanned.
        assert_eq!(report.stats.files_scanned, 1);
        assert_eq!(report.detections.len(), 1);
        assert_eq!(report.detections[0].path, not_text.join("threat.bin"));
        assert_eq!(
            report.left_out,
            [LeftOut {
                path: replacement,
                folder: true,
                root: false
            }]
        );
        assert_eq!(report.stats.places_not_told, 1);
        assert_eq!(
            report.place_not_told_because.as_deref(),
            Some("where it is: a name on the way to the open file is not text")
        );
    }
}
