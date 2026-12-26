//! The way back out of the quarantine that the service keeps for the
//! whole computer: putting a file back, and removing an entry for
//! good.
//!
//! The service runs in the test's own process, and its callers are
//! stand-ins that say who they are. What the system does is the
//! system's own, on whatever these tests run: the folder that a file
//! goes back into is opened from the top of its volume down, and the
//! file is made in it by what is held. What only Windows has, a
//! junction and the mark of the internet, is in `quarantine_windows`,
//! and the installed service with a second user in
//! `installed_quarantine`.
//!
//! Nothing here is malware. The files are harmless bytes.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use warden_engine::Rights;
use warden_engine::places::Place;
use warden_ipc::{Client, ErrorCode, Past, Quarantined, memory};
use warden_quarantine::{
    BackTo, EntryInfo, Handed, KeptWith, PutsBack, Quarantine, QuarantineError, Reason, Step,
};
use warden_service::quarantine::back::{BackAt, IntoTheFolder};
use warden_service::quarantine::{
    self, ASKED, ASKED_LAYOUT, Asked, At, HeldFolder, Made, NoWay, NotMade, Returns,
};
use warden_service::{QUARANTINE_USERS_FILE, RECORD_FILE, Server};

use common::taking::{Scene, asked, config, refused, service, take};
use common::{
    Counted, Lends, administrator, caller_from, caller_lending, fixture, rights_are_on, text, user,
};

/// The system's own side of a putting back, watched: no caller's
/// rights are on when the service asks for anything, and a test can
/// say what happens at one step.
struct Watching {
    real: Arc<dyn Returns>,
    said: Arc<Said>,
}

/// What a test has counted, and what it has happen.
#[derive(Default)]
struct Said {
    /// How many folders were held for a file, and how many looks were
    /// taken.
    held: AtomicUsize,
    looks: AtomicUsize,
    /// The disk does not take the name of a file that is put back.
    names_are_not_written_through: AtomicBool,
    /// Something takes the name of the file right before it is given.
    takes_the_name: Mutex<Option<PathBuf>>,
    /// What was made is not written out in full.
    content_is_not_written_out: AtomicBool,
    /// A program holds a file of the naming and does not let go: the
    /// system's side gives the naming up, and says so.
    a_program_holds_a_file: AtomicBool,
    /// What was written is emptied, and does not go when it is thrown
    /// away.
    what_was_written_does_not_go: AtomicBool,
    /// The disk takes none of the content.
    the_content_is_refused: AtomicBool,
    /// Programs have the file open whose place is to be taken: so
    /// many, by numbers that the stand-in makes up. Nought is none.
    the_file_at_the_place_is_open_by: AtomicUsize,
    /// The system refuses to put a file in the place of another, with
    /// its one answer for missing rights and for a file in use.
    one_answer_for_two_things: AtomicBool,
    /// The caller may not remove the file whose place is to be taken,
    /// and so many programs have it open besides, less one. Nought is
    /// that the caller may.
    may_not_remove_the_file_at_the_place: AtomicUsize,
}

impl Watching {
    /// What watches, to hand to a service, and what the test keeps of
    /// it.
    fn new() -> (Arc<Self>, Arc<Said>) {
        let said = Arc::new(Said::default());
        (
            Arc::new(Self {
                real: quarantine::returns_of_this_computer(),
                said: Arc::clone(&said),
            }),
            said,
        )
    }
}

/// That the service asks with no caller's rights on, and that the
/// system's side has laid them down when it answers.
fn with_no_rights_on<T>(asked: impl FnOnce() -> T) -> T {
    assert!(!rights_are_on(), "the service asks with no rights on");
    let answer = asked();
    assert!(!rights_are_on(), "the rights are laid down after the call");
    answer
}

impl Returns for Watching {
    fn folder_of(&self, path: &Path, rights: Option<Arc<dyn Rights>>) -> Result<Place, NoWay> {
        with_no_rights_on(|| self.real.folder_of(path, rights))
    }

    fn open(
        &self,
        place: &Place,
        rights: Option<Arc<dyn Rights>>,
    ) -> Result<Box<dyn HeldFolder>, NoWay> {
        self.said.held.fetch_add(1, Ordering::SeqCst);
        let held = with_no_rights_on(|| self.real.open(place, rights))?;
        Ok(Box::new(WatchedFolder {
            held,
            watching: Arc::clone(&self.said),
        }))
    }

    fn look(
        &self,
        place: &Place,
        name: &str,
        rights: Option<Arc<dyn Rights>>,
    ) -> Result<At, NoWay> {
        self.said.looks.fetch_add(1, Ordering::SeqCst);
        with_no_rights_on(|| self.real.look(place, name, rights))
    }
}

struct WatchedFolder {
    held: Box<dyn HeldFolder>,
    watching: Arc<Said>,
}

impl HeldFolder for WatchedFolder {
    fn place(&self) -> io::Result<Place> {
        with_no_rights_on(|| self.held.place())
    }

    fn at(&self, name: &str) -> io::Result<At> {
        with_no_rights_on(|| self.held.at(name))
    }

    fn make(&self, name: &str, info: &EntryInfo) -> Result<Box<dyn Made>, NotMade> {
        // The store has just written its note of the putting back, on
        // this thread: had a caller's rights been on for that, they
        // would be on now.
        let made = with_no_rights_on(|| self.held.make(name, info))?;
        Ok(Box::new(WatchedFile {
            made,
            watching: Arc::clone(&self.watching),
            nowhere: Vec::new(),
            full: Full,
        }))
    }

    fn remove_file(&self, name: &str) -> io::Result<bool> {
        with_no_rights_on(|| self.held.remove_file(name))
    }
}

struct WatchedFile {
    made: Box<dyn Made>,
    watching: Arc<Said>,
    nowhere: Vec<u8>,
    full: Full,
}

/// A disk that takes nothing.
struct Full;

impl io::Write for Full {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("the disk is full"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Made for WatchedFile {
    fn content(&mut self) -> &mut dyn io::Write {
        assert!(!rights_are_on(), "the content is written with no rights on");
        if self
            .watching
            .content_is_not_written_out
            .load(Ordering::SeqCst)
        {
            // Taken, and kept back: the disk refuses it at the end.
            return &mut self.nowhere;
        }
        if self.watching.the_content_is_refused.load(Ordering::SeqCst) {
            return &mut self.full;
        }
        self.made.content()
    }

    fn dress(&mut self, info: &EntryInfo) -> io::Result<Vec<String>> {
        if self
            .watching
            .content_is_not_written_out
            .load(Ordering::SeqCst)
        {
            return Err(io::Error::other("the disk is full"));
        }
        with_no_rights_on(|| self.made.dress(info))
    }

    fn name(&mut self, name: &str, replace: bool) -> Result<(), NotMade> {
        if let Some(taken) = self.watching.takes_the_name.lock().unwrap().take() {
            fs::write(taken, b"somebody was quicker").unwrap();
        }
        if self.watching.a_program_holds_a_file.load(Ordering::SeqCst) {
            return Err(NotMade::Held);
        }
        let has_it_open = self
            .watching
            .the_file_at_the_place_is_open_by
            .load(Ordering::SeqCst);
        if replace && has_it_open > 0 {
            // The first is one that the system found and could not
            // name.
            return Err(NotMade::InUse(
                (1..has_it_open)
                    .map(|program| 4_000 + u32::try_from(program).unwrap())
                    .collect(),
            ));
        }
        let may_not = self
            .watching
            .may_not_remove_the_file_at_the_place
            .load(Ordering::SeqCst);
        if replace && may_not > 0 {
            return Err(NotMade::MayNotReplace(
                io::Error::from(io::ErrorKind::PermissionDenied),
                (1..may_not)
                    .map(|program| 5_000 + u32::try_from(program).unwrap())
                    .collect(),
            ));
        }
        if replace
            && self
                .watching
                .one_answer_for_two_things
                .load(Ordering::SeqCst)
        {
            return Err(NotMade::NotAllowedOrInUse(io::Error::from(
                io::ErrorKind::PermissionDenied,
            )));
        }
        with_no_rights_on(|| self.made.name(name, replace))
    }

    fn seal(&mut self, info: &EntryInfo) -> (Vec<String>, io::Result<()>) {
        let (notes, through) = with_no_rights_on(|| self.made.seal(info));
        if self
            .watching
            .names_are_not_written_through
            .load(Ordering::SeqCst)
        {
            return (notes, Err(io::Error::other("the disk did not answer")));
        }
        (notes, through)
    }

    fn discard(&mut self) -> io::Result<()> {
        let discarded = with_no_rights_on(|| self.made.discard());
        if self
            .watching
            .what_was_written_does_not_go
            .load(Ordering::SeqCst)
        {
            // What the system's side says of a file that it emptied
            // and could not remove. The file itself is gone here: the
            // test is about what whoever asked is told.
            discarded?;
            return Err(io::Error::other(
                "it was emptied, and it could not be removed (a program holds it)",
            ));
        }
        discarded
    }
}

/// Where a folder really is, as the service's own side of the system
/// says of it open.
fn place_of(folder: &Path) -> Place {
    warden_service::places::of_this_computer()
        .place_of(&warden_service::places::open_to_ask(folder).unwrap())
        .unwrap()
}

/// A caller with an administrator's rights.
fn root(server: &Arc<Server>) -> Client<memory::Stream> {
    caller_from(server, administrator("root")).0
}

/// A caller without them.
fn alice(server: &Arc<Server>) -> Client<memory::Stream> {
    caller_from(server, user("alice")).0
}

/// The names in a folder, sorted.
fn names_in(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder)
        .unwrap()
        .map(|item| item.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn an_administrator_puts_a_users_file_back_where_it_really_was() {
    let scene = Scene::new();
    let (server, log) = service(&scene, config(), |server| server);
    let content = fixture(1, 70_000);
    let path = scene.file("a.bin", &content);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let written = fs::metadata(&path).unwrap().modified().unwrap();
    let entry = take(&mut alice(&server), &path);
    assert!(!path.exists());

    // By the beginning of the identifier, as an entry is looked at.
    let rights = Counted::new();
    let (mut root, _service) =
        caller_lending(&server, administrator("root"), Lends::These(rights.clone()));
    let back = root
        .quarantine_restore(entry.entry[..7].to_owned(), None, false)
        .unwrap();
    assert_eq!(back.entry, entry.entry);
    assert_eq!(back.path, text(&path));
    assert!(!back.replaced);
    assert_eq!(back.notes, Vec::<String>::new());

    // The file is what it was, and nothing lies beside it.
    assert_eq!(fs::read(&path).unwrap(), content);
    assert_eq!(names_in(path.parent().unwrap()), ["a.bin"]);
    let about = fs::metadata(&path).unwrap();
    assert_eq!(about.modified().unwrap(), written);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(about.permissions().mode() & 0o7777, 0o640);
    }
    // The caller's rights were on for the openings, and are laid down.
    assert!(rights.taken() >= 2, "{}", rights.taken());
    assert!(!rights_are_on());

    // The entry is gone, with what was kept with it, for everybody.
    scene.the_store_holds_nothing();
    assert_eq!(root.quarantine_list().unwrap().0, []);
    assert_eq!(alice(&server).quarantine_list().unwrap().0, []);
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotFound);
    assert_eq!(why, format!("there is no quarantine entry {}", entry.entry));
    // Its room is given back: the status counts no entry.
    let status = root.status().unwrap();
    assert_eq!(status.quarantine_entries, Some(0));
    assert_eq!(status.quarantine_marked, Some(0));

    // The log and the record of who changed what have it, by the
    // administrator's name; the users' record has the taking alone.
    let log = log.lock().unwrap().clone();
    assert!(
        log.iter().any(|line| *line
            == format!(
                "quarantine: root put the file of entry {} back at \"{}\"",
                entry.entry,
                text(&path)
            )),
        "{log:?}"
    );
    let record = scene.record(RECORD_FILE);
    let restored: Vec<_> = record
        .iter()
        .filter(|line| line["what"] == "quarantine.restored")
        .collect();
    assert_eq!(restored.len(), 1, "{record:?}");
    assert_eq!(restored[0]["who"], "root");
    assert_eq!(restored[0]["from"]["entry"], entry.entry.as_str());
    assert_eq!(restored[0]["from"]["taken_from"], text(&path));
    assert_eq!(restored[0]["from"]["size"], 70_000);
    assert_eq!(restored[0]["from"]["sha256"], entry.sha256.as_str());
    assert_eq!(restored[0]["to"]["place"], text(&path));
    assert_eq!(restored[0]["to"]["replaced"], false);
    let users = scene.record(QUARANTINE_USERS_FILE);
    assert_eq!(users.len(), 1, "{users:?}");
    assert_eq!(users[0]["what"], "quarantine.added");
}

#[test]
fn putting_back_and_removing_are_for_administrators_and_tell_a_user_nothing() {
    let scene = Scene::new();
    let (server, log) = service(&scene, config(), |server| server);
    let hers = scene.file("hers.bin", &fixture(1, 4_000));
    let roots = scene.file("roots.bin", &fixture(2, 4_000));
    let mut alice = alice(&server);
    let mut root = root(&server);
    let her_entry = take(&mut alice, &hers);
    let roots_entry = asked(&mut root, &roots, Past::default(), None)
        .unwrap()
        .entry;

    // Her own entry, an administrator's, one that is not there, and
    // what is no identifier: the same code and the same words, so the
    // answer says nothing about what is in the store.
    let put_back = "putting a file back from the quarantine takes an administrator's rights, \
                    and this caller has none; nothing was looked up";
    let removing = "removing an entry of the quarantine takes an administrator's rights, and \
                    this caller has none; nothing was looked up";
    for named in [
        her_entry.entry.as_str(),
        roots_entry.entry.as_str(),
        "0123456789abcdef",
        "not an identifier",
        "",
    ] {
        let (code, why) = refused(alice.quarantine_restore(named.to_owned(), None, false));
        assert_eq!(
            (code, why.as_str()),
            (ErrorCode::NeedsAdministrator, put_back)
        );
        let (code, why) = refused(alice.quarantine_restore(
            named.to_owned(),
            Some(text(&scene.root.join("files").join("elsewhere.bin"))),
            true,
        ));
        assert_eq!(
            (code, why.as_str()),
            (ErrorCode::NeedsAdministrator, put_back)
        );
        let (code, why) = refused(alice.quarantine_delete(named.to_owned()));
        assert_eq!(
            (code, why.as_str()),
            (ErrorCode::NeedsAdministrator, removing)
        );
    }
    // Nothing was changed: both files are away, both entries there.
    assert!(!hers.exists() && !roots.exists());
    assert_eq!(names_in(&scene.root.join("files")), Vec::<String>::new());
    scene.the_store_holds_nothing_but(2);
    assert_eq!(root.quarantine_list().unwrap().0.len(), 2);
    // And nothing was written down or said about it.
    assert!(
        scene
            .record(RECORD_FILE)
            .iter()
            .all(|line| line["what"] != "quarantine.restored"
                && line["what"] != "quarantine.removed")
    );
    let log = log.lock().unwrap().clone();
    assert!(
        !log.iter()
            .any(|line| line.contains("put the file") || line.contains("removed entry")),
        "{log:?}"
    );
}

#[test]
fn a_file_goes_to_another_place_when_the_request_names_one() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let content = fixture(3, 9_000);
    let path = scene.file("there.bin", &content);
    let mut root = root(&server);
    let entry = take(&mut alice(&server), &path);
    let elsewhere = scene.root.join("files").join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let to = elsewhere.join("another name.bin");

    // What is no place for a file is turned down as text, and nothing
    // is looked up for it.
    for (wrong, says) in [
        ("elsewhere/x.bin", "it is not a full path"),
        ("", "a path of the request is empty"),
    ] {
        let (code, why) =
            refused(root.quarantine_restore(entry.entry.clone(), Some(wrong.to_owned()), false));
        assert_eq!(code, ErrorCode::BadRequest, "{why}");
        assert!(why.contains(says), "{why}");
    }
    let with_dots = format!("{}/../x.bin", text(&elsewhere));
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), Some(with_dots), false));
    assert_eq!(code, ErrorCode::BadRequest, "{why}");
    assert!(why.contains("has no '..' in it"), "{why}");

    // A folder that is not there, and a file where the folder should
    // be.
    let (code, why) = refused(root.quarantine_restore(
        entry.entry.clone(),
        Some(text(
            &scene.root.join("files").join("nowhere").join("x.bin"),
        )),
        false,
    ));
    assert_eq!(code, ErrorCode::NotFound, "{why}");
    assert_eq!(
        why,
        format!(
            "the quarantine entry {} was not put back: the folder \"{}\" is not there",
            entry.entry,
            text(&scene.root.join("files").join("nowhere"))
        )
    );
    let a_file = scene.file("a-file", b"x");
    let (code, why) = refused(root.quarantine_restore(
        entry.entry.clone(),
        Some(text(&a_file.join("x.bin"))),
        false,
    ));
    assert_eq!(code, ErrorCode::NotFound, "{why}");
    assert!(why.ends_with("is no folder"), "{why}");
    // The entry is still there after each of them.
    scene.the_store_holds_nothing_but(1);

    // And a place that is one.
    let back = root
        .quarantine_restore(entry.entry.clone(), Some(text(&to)), false)
        .unwrap();
    assert_eq!(back.path, text(&to));
    assert_eq!(fs::read(&to).unwrap(), content);
    assert!(!path.exists());
    assert_eq!(names_in(&elsewhere), ["another name.bin"]);
    scene.the_store_holds_nothing();
    let record = scene.record(RECORD_FILE);
    let restored = record
        .iter()
        .find(|line| line["what"] == "quarantine.restored")
        .unwrap();
    assert_eq!(restored["from"]["taken_from"], text(&path));
    assert_eq!(restored["to"]["place"], text(&to));
}

#[test]
fn something_at_the_place_is_replaced_only_if_it_is_a_file_and_the_request_says_so() {
    let scene = Scene::new();
    let (server, log) = service(&scene, config(), |server| server);
    let content = fixture(4, 6_000);
    let path = scene.file("x.bin", &content);
    let mut root = root(&server);
    let entry = take(&mut alice(&server), &path);

    // A file has the name meanwhile.
    fs::write(&path, b"another file").unwrap();
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::SomethingThere);
    assert_eq!(
        why,
        format!(
            "the quarantine entry {} was not put back: a file is at \"{}\" already; \
             --overwrite puts this one in its place, and --to names another place",
            entry.entry,
            text(&path)
        )
    );
    assert_eq!(fs::read(&path).unwrap(), b"another file");
    assert_eq!(names_in(path.parent().unwrap()), ["x.bin"]);
    scene.the_store_holds_nothing_but(1);

    // A folder has it: never, whatever the request says.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("inside"), b"kept").unwrap();
    for overwrite in [false, true] {
        let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, overwrite));
        assert_eq!(code, ErrorCode::SomethingThere, "{why}");
        assert!(
            why.contains(&format!("there is a folder at \"{}\"", text(&path)))
                && why.contains("a file is never put in the place of one"),
            "{why}"
        );
    }
    assert_eq!(fs::read(path.join("inside")).unwrap(), b"kept");
    fs::remove_file(path.join("inside")).unwrap();
    fs::remove_dir(&path).unwrap();

    // A link has it: never either, and nothing is written through it.
    #[cfg(unix)]
    {
        let target = scene.file("the-links-target", b"not to be touched");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        for overwrite in [false, true] {
            let (code, why) =
                refused(root.quarantine_restore(entry.entry.clone(), None, overwrite));
            assert_eq!(code, ErrorCode::SomethingThere, "{why}");
            assert!(why.contains("there is a link at"), "{why}");
        }
        assert!(path.is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"not to be touched");
        fs::remove_file(&path).unwrap();
        fs::remove_file(&target).unwrap();
    }
    scene.the_store_holds_nothing_but(1);

    // A file again, and the word to replace it.
    fs::write(&path, b"another file").unwrap();
    let back = root
        .quarantine_restore(entry.entry.clone(), None, true)
        .unwrap();
    assert!(back.replaced);
    assert_eq!(fs::read(&path).unwrap(), content);
    assert_eq!(names_in(path.parent().unwrap()), ["x.bin"]);
    scene.the_store_holds_nothing();
    let log = log.lock().unwrap().clone();
    assert!(
        log.iter()
            .any(|line| line.ends_with("in the place of a file that was there")),
        "{log:?}"
    );
    let record = scene.record(RECORD_FILE);
    assert!(
        record
            .iter()
            .any(|line| line["what"] == "quarantine.restored" && line["to"]["replaced"] == true),
        "{record:?}"
    );
}

#[test]
fn a_folder_that_is_gone_is_named_and_the_file_goes_elsewhere() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let below = scene.root.join("files").join("one").join("two");
    fs::create_dir_all(&below).unwrap();
    let content = fixture(5, 3_000);
    let path = below.join("deep.bin");
    fs::write(&path, &content).unwrap();
    let mut root = root(&server);
    let entry = take(&mut alice(&server), &path);

    // The folder above its folder goes.
    fs::remove_dir(&below).unwrap();
    fs::remove_dir(below.parent().unwrap()).unwrap();
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotFound);
    assert_eq!(
        why,
        format!(
            "the quarantine entry {} was not put back: the folder \"{}\" is not there any \
             more: nothing has the name \"one\" on the way to it; --to names another place",
            entry.entry,
            text(&below)
        )
    );
    // A file where a folder of the way was.
    fs::write(below.parent().unwrap(), b"a file now").unwrap();
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotFound);
    assert!(
        why.contains("what has the name \"one\" on the way to") && why.contains("is no folder"),
        "{why}"
    );
    // Nothing was made anywhere, and the entry is whole.
    assert_eq!(names_in(&scene.root.join("files")), ["one"]);
    scene.the_store_holds_nothing_but(1);

    // Elsewhere it goes.
    let to = scene.root.join("files").join("deep.bin");
    root.quarantine_restore(entry.entry.clone(), Some(text(&to)), false)
        .unwrap();
    assert_eq!(fs::read(&to).unwrap(), content);
    scene.the_store_holds_nothing();
}

#[cfg(unix)]
#[test]
fn a_link_where_a_folder_was_is_refused_and_named_and_nothing_is_made_behind_it() {
    let scene = Scene::new();
    let (server, log) = service(&scene, config(), |server| server);
    let below = scene.root.join("files").join("one").join("two");
    fs::create_dir_all(&below).unwrap();
    let content = fixture(6, 3_000);
    let path = below.join("x.bin");
    fs::write(&path, &content).unwrap();
    let mut root = root(&server);
    let entry = take(&mut alice(&server), &path);

    // Somebody puts a link where the last folder was, and then where
    // the one above it was: to a folder with the same names in it.
    let behind = scene.root.join("behind");
    fs::create_dir_all(behind.join("two")).unwrap();
    fs::remove_dir(&below).unwrap();
    std::os::unix::fs::symlink(behind.join("two"), &below).unwrap();
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::ALinkOnTheWay);
    assert_eq!(
        why,
        format!(
            "the quarantine entry {} was not put back: a link has the name \"two\" on the way \
             to \"{}\", where a folder was, and the service goes through no link to put a \
             file back; --to names another place",
            entry.entry,
            text(&below)
        )
    );
    fs::remove_file(&below).unwrap();
    fs::remove_dir(below.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&behind, below.parent().unwrap()).unwrap();
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, true));
    assert_eq!(code, ErrorCode::ALinkOnTheWay);
    assert!(
        why.contains("a link has the name \"one\" on the way to"),
        "{why}"
    );
    // Nothing was made behind either link, and the entry is whole.
    assert_eq!(names_in(&behind.join("two")), Vec::<String>::new());
    assert_eq!(names_in(&behind), ["two"]);
    scene.the_store_holds_nothing_but(1);
    // The service's log has both, with who asked and for which entry:
    // a link where a folder was is what somebody does who wants a file
    // planted.
    let said = log.lock().unwrap().clone();
    let about_links: Vec<&String> = said
        .iter()
        .filter(|line| line.contains(" and it was not: a link has the name "))
        .collect();
    assert_eq!(about_links.len(), 2, "{said:?}");
    assert!(
        about_links[0].starts_with(&format!(
            "quarantine: root asked to have the file of entry {} put back, and it was not: a \
             link has the name \"two\" on the way to ",
            entry.entry
        )),
        "{said:?}"
    );

    // By a path that the administrator names, the link is the
    // administrator's own word: the file goes to where the folder
    // really is, and the answer says where that is.
    let back = root
        .quarantine_restore(entry.entry.clone(), Some(text(&path)), false)
        .unwrap();
    assert_eq!(back.path, text(&behind.join("two").join("x.bin")));
    assert_eq!(fs::read(behind.join("two").join("x.bin")).unwrap(), content);
    scene.the_store_holds_nothing();
}

/// The file of the service's record of who asked, for an entry.
fn record_of(scene: &Scene, entry: &str) -> PathBuf {
    scene
        .store()
        .join("attached")
        .join(format!("{entry}.{ASKED}"))
}

#[test]
fn a_record_that_cannot_be_gone_by_needs_a_place_and_one_of_a_later_layout_is_left() {
    let scene = Scene::new();
    let content = fixture(7, 5_000);
    let path = scene.file("x.bin", &content);
    let entry = {
        let (server, _log) = service(&scene, config(), |server| server);
        take(&mut alice(&server), &path)
    };
    let record = record_of(&scene, &entry.entry);
    let as_written = fs::read(&record).unwrap();
    let asked: Asked = serde_json::from_slice(&as_written).unwrap();
    let elsewhere = scene.root.join("files").join("elsewhere.bin");

    // The record names another place than the entry itself does: the
    // record lies beside the entry and is not under its digest, so it
    // is not gone by.
    let moved = Asked {
        written: text(&scene.root.join("files").join("y.bin")),
        ..asked.clone()
    };
    fs::write(&record, serde_json::to_vec(&moved).unwrap()).unwrap();
    {
        let (server, _log) = service(&scene, config(), |server| server);
        let mut root = root(&server);
        let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
        assert_eq!(code, ErrorCode::NeedsAPlace);
        assert_eq!(
            why,
            format!(
                "the quarantine entry {} was not put back: the record of where its file \
                 really was does not say what the entry itself says, so the place is not gone \
                 by; --to names a place",
                entry.entry
            )
        );
        assert!(!path.exists());
        scene.the_store_holds_nothing_but(1);
    }

    // A record of a layout that this program does not know: a later
    // Warden took the file, and puts it back. Not this one, to any
    // place.
    let later = Asked {
        layout: ASKED_LAYOUT + 1,
        ..asked.clone()
    };
    fs::write(&record, serde_json::to_vec(&later).unwrap()).unwrap();
    {
        let (server, _log) = service(&scene, config(), |server| server);
        let mut root = root(&server);
        for to in [None, Some(text(&elsewhere))] {
            let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), to, false));
            assert_eq!(code, ErrorCode::NotPutBack);
            assert_eq!(
                why,
                format!(
                    "the quarantine entry {} was not put back: its record of who asked is of \
                     layout {}, and this service knows layout {ASKED_LAYOUT}: a later Warden \
                     took the file, and puts it back",
                    entry.entry,
                    ASKED_LAYOUT + 1
                )
            );
        }
        // The same if the rest of such a record is not to be read
        // here at all.
        fs::write(&record, br#"{"layout": 7, "user": 5}"#).unwrap();
        let (code, why) =
            refused(root.quarantine_restore(entry.entry.clone(), Some(text(&elsewhere)), false));
        assert_eq!(code, ErrorCode::NotPutBack);
        assert!(why.contains("is of layout 7"), "{why}");
        assert!(!path.exists() && !elsewhere.exists());
        scene.the_store_holds_nothing_but(1);
    }

    // No record at all: where the file really was is not known, and
    // the administrator names a place.
    fs::remove_file(&record).unwrap();
    let (server, _log) = service(&scene, config(), |server| server);
    let mut root = root(&server);
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NeedsAPlace);
    assert_eq!(
        why,
        format!(
            "the quarantine entry {} was not put back: it has no record of who asked, so \
             where its file really was is not known; --to names a place",
            entry.entry
        )
    );
    let back = root
        .quarantine_restore(entry.entry.clone(), Some(text(&elsewhere)), false)
        .unwrap();
    assert_eq!(back.path, text(&elsewhere));
    assert_eq!(fs::read(&elsewhere).unwrap(), content);
    for folder in ["items", "attached", "journal", "tmp"] {
        assert_eq!(scene.in_the_store(folder), Vec::<String>::new(), "{folder}");
    }
}

#[test]
fn an_entry_whose_content_is_not_what_its_record_says_is_not_put_back_and_can_be_removed() {
    let scene = Scene::new();
    let path = scene.file("x.bin", &fixture(8, 30_000));
    let entry = {
        let (server, _log) = service(&scene, config(), |server| server);
        take(&mut alice(&server), &path)
    };
    // One byte of the content, changed where it lies.
    let file = scene
        .store()
        .join("items")
        .join(format!("{}.wq", entry.entry));
    let mut bytes = fs::read(&file).unwrap();
    bytes[200] ^= 0x01;
    fs::write(&file, bytes).unwrap();

    let (server, log) = service(&scene, config(), |server| server);
    let mut root = root(&server);
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotPutBack);
    assert!(
        why.starts_with(&format!(
            "the quarantine entry {} was not put back: its content is not what its record says",
            entry.entry
        )) && why.ends_with(
            "and a file whose content cannot be checked is not put back; the entry can be removed"
        ),
        "{why}"
    );
    // Nothing is left at the place, not under any name.
    assert_eq!(names_in(path.parent().unwrap()), Vec::<String>::new());
    scene.the_store_holds_nothing_but(1);

    // And it can be removed.
    let (removed, notes) = root.quarantine_delete(entry.entry[..5].to_owned()).unwrap();
    assert_eq!(removed, entry.entry);
    assert_eq!(notes, Vec::<String>::new());
    scene.the_store_holds_nothing();
    assert_eq!(root.quarantine_list().unwrap().0, []);
    let log = log.lock().unwrap().clone();
    assert!(
        log.iter().any(|line| *line
            == format!(
                "quarantine: root removed entry {} for good: \"{}\", 30000 bytes",
                entry.entry,
                text(&path)
            )),
        "{log:?}"
    );
    let record = scene.record(RECORD_FILE);
    let gone = record
        .iter()
        .find(|line| line["what"] == "quarantine.removed")
        .unwrap();
    assert_eq!(gone["who"], "root");
    assert_eq!(gone["from"]["entry"], entry.entry.as_str());
    assert_eq!(gone["from"]["taken_from"], text(&path));
    assert_eq!(gone["from"]["size"], 30_000);
    assert!(gone["to"].is_null());
}

#[test]
fn an_entry_file_that_cannot_be_used_is_told_to_administrators_and_can_be_removed() {
    let scene = Scene::new();
    let path = scene.file("x.bin", &fixture(9, 2_000));
    let other = scene.file("other.bin", &fixture(10, 2_000));
    let (entry, whole) = {
        let (server, _log) = service(&scene, config(), |server| server);
        let mut alice = alice(&server);
        (take(&mut alice, &path), take(&mut alice, &other))
    };
    // The beginning of the entry file is not that of one any more.
    let file = scene
        .store()
        .join("items")
        .join(format!("{}.wq", entry.entry));
    let mut bytes = fs::read(&file).unwrap();
    bytes[..8].copy_from_slice(b"not this");
    fs::write(&file, bytes).unwrap();

    let (server, _log) = service(&scene, config(), |server| server);
    let mut root = root(&server);
    // It is no entry to anybody, and an administrator is told that it
    // is there and how it goes.
    let (entries, notes) = root.quarantine_list().unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].entry, whole.entry);
    assert!(
        notes.iter().any(|note| note.starts_with(&format!(
            "the entry file {}.wq cannot be used: ",
            entry.entry
        )) && note
            .ends_with(&format!("it can be removed as entry {}", entry.entry))),
        "{notes:?}"
    );
    assert_eq!(
        alice(&server).quarantine_list().unwrap().1,
        Vec::<String>::new()
    );
    // Nothing is put back from it.
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotPutBack);
    assert!(
        why.contains("so nothing can be put back from it; it can be removed"),
        "{why}"
    );
    // It is removed by its identifier in full, and by nothing less.
    let (code, _) = refused(root.quarantine_delete(entry.entry[..8].to_owned()));
    assert_eq!(code, ErrorCode::NotFound);
    let (removed, _) = root.quarantine_delete(entry.entry.clone()).unwrap();
    assert_eq!(removed, entry.entry);
    assert!(!file.exists());
    // What was kept with it is gone too, and the note about it.
    scene.the_store_holds_nothing_but(1);
    assert_eq!(root.quarantine_list().unwrap().1, Vec::<String>::new());
    let record = scene.record(RECORD_FILE);
    let gone = record
        .iter()
        .find(|line| line["what"] == "quarantine.removed")
        .unwrap();
    assert_eq!(gone["from"], serde_json::json!({ "entry": entry.entry }));
}

/// A file as the store is handed one, with the service's record of
/// who asked: for a test that puts something into the store before
/// the service starts.
fn handed_as<'a>(open: &'a mut File, path: &Path, user: &str) -> Handed<'a> {
    let kept = KeptWith::of_open(open, None).unwrap();
    let asked = Asked {
        layout: ASKED_LAYOUT,
        user: user.to_owned(),
        administrator: false,
        administers: false,
        named: text(path),
        place: warden_service::places::of_this_computer()
            .place_of(open)
            .unwrap(),
        written: text(path),
        other_names: 0,
        notes: Vec::new(),
    };
    Handed {
        content: open,
        path: path.to_path_buf(),
        times: kept.times,
        unix: kept.unix,
        windows: kept.windows,
        reason: Reason::default(),
        looked_at: None,
        at_most: None,
        records: vec![(ASKED.to_owned(), serde_json::to_vec(&asked).unwrap())],
    }
}

/// What a service leaves whose putting back of `path` was cut off
/// after `step`: the entry of alice's file in the store, with the note
/// of the putting back, and whatever was made at the place by then.
/// Done as the service does it, by the system's own side, and the
/// store is closed again. Returns the entry's identifier and the name
/// of the moment.
fn cut_off_after(scene: &Scene, path: &Path, step: Step) -> (String, String) {
    let (mut store, _) = Quarantine::open_keeping_to_itself(scene.store()).unwrap();
    let id = {
        let mut open = File::open(path).unwrap();
        let removed = |_: &EntryInfo| fs::remove_file(path).map_err(|error| error.to_string());
        let handed = handed_as(&mut open, path, "alice");
        // On Windows a file that is open cannot be removed by its
        // name: the entry is made first, and the file goes after.
        let entry = store.add_handed(handed, &mut |_| Ok(())).unwrap();
        drop(open);
        removed(&entry.info).unwrap();
        entry.info.id
    };
    let folder = path.parent().unwrap();
    let name = path.file_name().unwrap().to_str().unwrap();
    let place = place_of(folder);
    let held = quarantine::returns_of_this_computer()
        .open(&place, None)
        .unwrap();
    let moment = warden_quarantine::name_of_the_moment().unwrap();
    let shown = text(folder);
    let mut put = IntoTheFolder::new(held.as_ref(), &shown, &moment, name, false);
    store.interrupt_after(step);
    let cut = store.restore_handed(
        &id,
        &BackTo {
            path: &text(path),
            moment: &moment,
            place: &BackAt::written(&place, name),
        },
        &mut put,
    );
    assert!(
        matches!(cut, Err(QuarantineError::Interrupted(at)) if at == step),
        "{cut:?}"
    );
    (id, moment)
}

/// What an administrator and the user are told of an entry.
fn told(server: &Arc<Server>, id: &str) -> (Quarantined, Quarantined) {
    (
        root(server).quarantine_info(id.to_owned()).unwrap(),
        alice(server).quarantine_info(id.to_owned()).unwrap(),
    )
}

#[test]
fn a_putting_back_that_was_cut_off_before_the_file_had_its_name_is_finished_by_the_next() {
    let scene = Scene::new();
    let content = fixture(11, 12_000);
    let path = scene.file("x.bin", &content);
    let folder = path.parent().unwrap().to_path_buf();
    let (id, moment) = cut_off_after(&scene, &path, Step::RestoreWritten);
    // What the cut left: the whole file under its name of the moment,
    // and the entry with the note of the putting back.
    assert_eq!(names_in(&folder), std::slice::from_ref(&moment));
    assert_eq!(scene.in_the_store("journal").len(), 1);

    let (server, log) = service(&scene, config(), |server| server);
    // The start touched nothing at the place, and says what it found.
    assert_eq!(names_in(&folder), std::slice::from_ref(&moment));
    let said = log.lock().unwrap().clone();
    assert!(
        said.iter().any(|line| *line
            == format!(
                "quarantine: Restoring {} had been cut off. Entry {id} is still in \
                 quarantine, and what may lie at the place was not looked at. An \
                 administrator can look, and remove the file or the entry",
                text(&path)
            )),
        "{said:?}"
    );
    assert_eq!(scene.in_the_store("journal"), Vec::<String>::new());

    // The mark is told to both, the place and the name to the
    // administrator alone, and the status counts it for both.
    let (for_root, for_alice) = told(&server, &id);
    assert!(for_root.back_cut_off && for_alice.back_cut_off);
    assert!(!for_root.cut_off && !for_alice.cut_off);
    assert_eq!(
        for_alice.notes,
        [
            "a putting back by an administrator was cut off: the file may be back where it was \
          put, and the entry is whole"
        ]
    );
    assert_eq!(
        for_root.notes,
        [
            format!(
                "a putting back was cut off: the file may be back at \"{}\", or lie in that \
                 folder under the name \"{moment}\", whole or not; the entry is whole",
                text(&path)
            ),
            // The look, with the administrator's rights: nothing at
            // the name, and the whole file under the other.
            format!(
                "looked at just now: in \"{}\", under the name \"x.bin\" nothing is there; \
                 under the name \"{moment}\", which it had while it was written, a file of \
                 the entry's size is there (12000 bytes; its content was not read)",
                text(&folder)
            ),
        ]
    );
    for mut caller in [root(&server), alice(&server)] {
        let status = caller.status().unwrap();
        assert_eq!(status.quarantine_entries, Some(1));
        assert_eq!(status.quarantine_marked, Some(1));
    }
    // The list has the mark and no look: a list opens no folder.
    let (entries, _) = root(&server).quarantine_list().unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].back_cut_off);
    assert_eq!(entries[0].notes.len(), 1, "{:?}", entries[0].notes);
    // And the look changed nothing.
    assert_eq!(names_in(&folder), std::slice::from_ref(&moment));

    // Putting back again finishes it, and takes away what was left.
    let back = root(&server)
        .quarantine_restore(id.clone(), None, false)
        .unwrap();
    assert_eq!(
        back.notes,
        [format!(
            "a putting back into \"{}\" was cut off: what it had left there under the name \
             \"{moment}\" was removed",
            text(&folder)
        )]
    );
    assert_eq!(names_in(&folder), ["x.bin"]);
    assert_eq!(fs::read(&path).unwrap(), content);
    scene.the_store_holds_nothing();
    assert_eq!(root(&server).status().unwrap().quarantine_marked, Some(0));
}

#[test]
fn a_putting_back_that_was_cut_off_after_the_file_had_its_name_leaves_an_entry_to_remove() {
    let scene = Scene::new();
    let content = fixture(12, 12_000);
    let path = scene.file("x.bin", &content);
    let folder = path.parent().unwrap().to_path_buf();
    let (id, moment) = cut_off_after(&scene, &path, Step::RestoreCommitted);
    // The file is back, and the entry is still there.
    assert_eq!(names_in(&folder), ["x.bin"]);
    assert_eq!(fs::read(&path).unwrap(), content);

    let (server, _log) = service(&scene, config(), |server| server);
    let (for_root, _) = told(&server, &id);
    assert!(for_root.back_cut_off);
    assert_eq!(
        for_root.notes[1],
        format!(
            "looked at just now: in \"{}\", under the name \"x.bin\" a file of the entry's \
             size is there (12000 bytes; its content was not read); under the name \
             \"{moment}\", which it had while it was written, nothing is there",
            text(&folder)
        )
    );
    // A second putting back is refused: something is at the place.
    let mut root = root(&server);
    let (code, _) = refused(root.quarantine_restore(id.clone(), None, false));
    assert_eq!(code, ErrorCode::SomethingThere);
    // The administrator removes the entry, and the file stays.
    let (removed, notes) = root.quarantine_delete(id.clone()).unwrap();
    assert_eq!(removed, id);
    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(fs::read(&path).unwrap(), content);
    assert_eq!(names_in(&folder), ["x.bin"]);
    scene.the_store_holds_nothing();
}

#[test]
fn removing_an_entry_takes_what_a_cut_putting_back_left_with_it_and_nothing_else() {
    let scene = Scene::new();
    let path = scene.file("x.bin", &fixture(13, 12_000));
    let folder = path.parent().unwrap().to_path_buf();
    let (id, moment) = cut_off_after(&scene, &path, Step::RestoreWritten);
    // Another file in the folder, with a name of another kind.
    fs::write(folder.join("neighbour.bin"), b"stays").unwrap();

    let (server, log) = service(&scene, config(), |server| server);
    let (removed, notes) = root(&server).quarantine_delete(id.clone()).unwrap();
    assert_eq!(removed, id);
    assert_eq!(
        notes,
        [format!(
            "a putting back into \"{}\" was cut off: what it had left there under the name \
             \"{moment}\" was removed",
            text(&folder)
        )]
    );
    // Nothing lies there any more, so the log has nothing to keep of
    // what the mark knew.
    let log = log.lock().unwrap().clone();
    assert!(
        !log.iter().any(|line| line.contains("its mark with it")),
        "{log:?}"
    );
    assert_eq!(names_in(&folder), ["neighbour.bin"]);
    assert_eq!(fs::read(folder.join("neighbour.bin")).unwrap(), b"stays");
    scene.the_store_holds_nothing();
}

#[test]
fn what_a_mark_names_is_removed_only_under_a_name_of_the_quarantines_own_making() {
    let scene = Scene::new();
    let path = scene.file("x.bin", &fixture(14, 2_000));
    let folder = path.parent().unwrap().to_path_buf();
    let (id, moment) = cut_off_after(&scene, &path, Step::RestoreWritten);
    {
        // The start of a service makes the mark.
        let (_server, _log) = service(&scene, config(), |server| server);
    }
    // Somebody who can write into the store rewrites the mark, to
    // have a file of another name removed with an administrator's
    // rights.
    let mark = scene
        .store()
        .join("attached")
        .join(format!("{id}.{}", warden_quarantine::PUT_BACK_CUT_OFF));
    let as_made = fs::read_to_string(&mark).unwrap();
    assert!(as_made.contains(&moment), "{as_made}");
    fs::write(folder.join("precious.bin"), b"not the quarantine's").unwrap();
    fs::write(&mark, as_made.replace(&moment, "precious.bin")).unwrap();

    let (server, log) = service(&scene, config(), |server| server);
    let (_, notes) = root(&server).quarantine_delete(id.clone()).unwrap();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].ends_with(
            "under the name \"precious.bin\" was not looked for, because the name is not one \
             of the quarantine's own making"
        ),
        "{notes:?}"
    );
    // The mark is gone with the entry, and something may lie there:
    // the log keeps what the answer said.
    let log = log.lock().unwrap().clone();
    assert!(
        log.contains(&format!(
            "quarantine: entry {id} is gone, and its mark with it: {}",
            notes[0]
        )),
        "{log:?}"
    );
    assert_eq!(
        fs::read(folder.join("precious.bin")).unwrap(),
        b"not the quarantine's"
    );
    // What the cut really left is still there: nothing names it now.
    assert_eq!(names_in(&folder), [moment, "precious.bin".to_owned()]);
    scene.the_store_holds_nothing();
}

/// Changes one byte of the content of the entry `entry` where it
/// lies in the store, and changes it back when called again.
fn change_a_byte(scene: &Scene, entry: &str) {
    let file = scene.store().join("items").join(format!("{entry}.wq"));
    let mut bytes = fs::read(&file).unwrap();
    bytes[200] ^= 0x01;
    fs::write(&file, bytes).unwrap();
}

#[test]
fn a_file_that_does_not_go_is_named_on_every_way_out_and_in_the_log() {
    // What was written is thrown away when the content turns out not
    // to be what its record says, or when the disk does not take it.
    // If it does not go then, a file lies in somebody's folder under
    // a name of the moment, and nothing in the store remembers it:
    // whoever asked is told, whatever else the answer is about, and
    // the log has it.
    let scene = Scene::new();
    let content = fixture(24, 30_000);
    let path = scene.file("x.bin", &content);
    let folder = path.parent().unwrap().to_path_buf();
    let entry = {
        let (server, _log) = service(&scene, config(), |server| server);
        take(&mut alice(&server), &path).entry
    };
    change_a_byte(&scene, &entry);

    let (watches, watching) = Watching::new();
    let (server, log) = service(&scene, config(), |server| server.returning_with(watches));
    let mut root = root(&server);
    let left = format!(
        "; a file was left in \"{}\" under the name \".warden-restore-",
        text(&folder)
    );
    let not_gone = "\": it was emptied, and it could not be removed (a program holds it)";
    let logged = |log: &Arc<Mutex<Vec<String>>>| {
        log.lock()
            .unwrap()
            .iter()
            .filter(|line| {
                line.starts_with(&format!(
                    "quarantine: root asked to have the file of entry {entry} put back, and \
                     it was not{left}"
                )) && line.ends_with(not_gone)
            })
            .count()
    };

    // The content is not what the record says, and the file that was
    // begun goes: nothing is said of one.
    let (code, why) = refused(root.quarantine_restore(entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotPutBack);
    assert!(
        why.ends_with("is not put back; the entry can be removed"),
        "{why}"
    );
    assert_eq!(logged(&log), 0);

    // It does not go.
    watching
        .what_was_written_does_not_go
        .store(true, Ordering::SeqCst);
    let (code, why) = refused(root.quarantine_restore(entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotPutBack);
    assert!(
        why.starts_with(&format!(
            "the quarantine entry {entry} was not put back: its content is not what its \
             record says"
        )),
        "{why}"
    );
    assert!(
        why.contains(&format!("is not put back; the entry can be removed{left}"))
            && why.ends_with(not_gone),
        "{why}"
    );
    assert_eq!(logged(&log), 1);
    scene.the_store_holds_nothing_but(1);

    // The content is what the record says again, and the disk takes
    // none of it.
    change_a_byte(&scene, &entry);
    watching
        .the_content_is_refused
        .store(true, Ordering::SeqCst);
    let (code, why) = refused(root.quarantine_restore(entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotPutBack);
    assert!(
        why.starts_with(&format!(
            "the quarantine entry {entry} was not put back: cannot write {}: the disk is \
             full{left}",
            text(&path)
        )) && why.ends_with(not_gone),
        "{why}"
    );
    assert_eq!(logged(&log), 2);
    // And where the file goes, nothing is said of one here either.
    watching
        .what_was_written_does_not_go
        .store(false, Ordering::SeqCst);
    let (code, why) = refused(root.quarantine_restore(entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotPutBack);
    assert!(why.ends_with(": the disk is full"), "{why}");
    assert_eq!(logged(&log), 2);
    assert_eq!(names_in(&folder), Vec::<String>::new());
    scene.the_store_holds_nothing_but(1);

    // The entry took no harm from any of it.
    watching
        .the_content_is_refused
        .store(false, Ordering::SeqCst);
    root.quarantine_restore(entry.clone(), None, false).unwrap();
    assert_eq!(fs::read(&path).unwrap(), content);
    assert_eq!(names_in(&folder), ["x.bin"]);
    scene.the_store_holds_nothing();
}

#[test]
fn a_file_that_is_open_at_the_place_is_a_file_in_use_and_windows_one_answer_says_both() {
    let scene = Scene::new();
    let (watches, watching) = Watching::new();
    let (server, _log) = service(&scene, config(), |server| server.returning_with(watches));
    let content = fixture(27, 4_000);
    let path = scene.file("x.bin", &content);
    let folder = path.parent().unwrap().to_path_buf();
    let mut root = root(&server);
    let entry = take(&mut alice(&server), &path).entry;
    fs::write(&path, b"another file").unwrap();

    // The system's side found a program that has the file open, and
    // could not name it; then one that it names, and two.
    for (programs, named) in [
        (1, ""),
        (
            2,
            "; the program that Windows names as having the file: 4001",
        ),
        (
            3,
            "; the programs that Windows names as having the file: 4001, 4002",
        ),
    ] {
        watching
            .the_file_at_the_place_is_open_by
            .store(programs, Ordering::SeqCst);
        let (code, why) = refused(root.quarantine_restore(entry.clone(), None, true));
        assert_eq!(code, ErrorCode::InUse);
        assert_eq!(
            why,
            format!(
                "the quarantine entry {entry} was not put back: a program has the file open \
                 that has the name \"x.bin\" in \"{}\", and nothing is put in the place of a \
                 file that is open{named}",
                text(&folder)
            )
        );
    }
    watching
        .the_file_at_the_place_is_open_by
        .store(0, Ordering::SeqCst);

    // It found none, and Windows' answer is the one that it has for
    // two things: both are said, under the code for what Windows
    // said.
    watching
        .one_answer_for_two_things
        .store(true, Ordering::SeqCst);
    let (code, why) = refused(root.quarantine_restore(entry.clone(), None, true));
    assert_eq!(code, ErrorCode::NotWithTheseRights);
    assert!(
        why.starts_with(&format!(
            "the quarantine entry {entry} was not put back: the system does not let this \
             caller put it in the place of the file \"x.bin\" in \"{}\" (",
            text(&folder)
        )) && why.ends_with(
            "): this caller's rights do not reach that file, or a program uses it, and the \
             system has one answer for both"
        ),
        "{why}"
    );
    watching
        .one_answer_for_two_things
        .store(false, Ordering::SeqCst);

    // The caller may not remove the file that is there. That is said
    // as missing rights, alone and with a program on the file as
    // well: ending the program would not be enough, so the answer is
    // not the one that says to end it.
    for (with, besides) in [
        (1, ""),
        (
            2,
            ", and a program has that file open as well; the program that Windows names as \
             having the file: 5001",
        ),
    ] {
        watching
            .may_not_remove_the_file_at_the_place
            .store(with, Ordering::SeqCst);
        let (code, why) = refused(root.quarantine_restore(entry.clone(), None, true));
        assert_eq!(code, ErrorCode::NotWithTheseRights);
        assert!(
            why.starts_with(&format!(
                "the quarantine entry {entry} was not put back: the system does not let this \
                 caller remove the file \"x.bin\" in \"{}\", in whose place it was to go (",
                text(&folder)
            )) && why.ends_with(&format!("){besides}")),
            "{why}"
        );
    }
    watching
        .may_not_remove_the_file_at_the_place
        .store(0, Ordering::SeqCst);
    // None of it is asked of a file that takes nobody's place.
    assert_eq!(fs::read(&path).unwrap(), b"another file");
    assert_eq!(names_in(&folder), ["x.bin"]);
    scene.the_store_holds_nothing_but(1);
    fs::remove_file(&path).unwrap();
    root.quarantine_restore(entry.clone(), None, false).unwrap();
    assert_eq!(fs::read(&path).unwrap(), content);
    scene.the_store_holds_nothing();
}

#[test]
fn a_cut_putting_back_is_cleared_up_with_an_entry_file_that_cannot_be_used() {
    // The mark of a putting back that was cut off is read by itself:
    // what the cut left goes with the entry, whatever has become of
    // the entry file since.
    let scene = Scene::new();
    let path = scene.file("x.bin", &fixture(25, 12_000));
    let folder = path.parent().unwrap().to_path_buf();
    let (id, moment) = cut_off_after(&scene, &path, Step::RestoreWritten);
    {
        // The start of a service makes the mark.
        let (_server, _log) = service(&scene, config(), |server| server);
    }
    assert_eq!(names_in(&folder), std::slice::from_ref(&moment));
    // The beginning of the entry file is not that of one any more.
    let file = scene.store().join("items").join(format!("{id}.wq"));
    let mut bytes = fs::read(&file).unwrap();
    bytes[..8].copy_from_slice(b"not this");
    fs::write(&file, bytes).unwrap();

    let (server, _log) = service(&scene, config(), |server| server);
    let mut root = root(&server);
    let (_, notes) = root.quarantine_list().unwrap();
    assert!(
        notes
            .iter()
            .any(|note| note.ends_with(&format!("it can be removed as entry {id}"))),
        "{notes:?}"
    );
    let (removed, notes) = root.quarantine_delete(id.clone()).unwrap();
    assert_eq!(removed, id);
    assert_eq!(
        notes,
        [format!(
            "a putting back into \"{}\" was cut off: what it had left there under the name \
             \"{moment}\" was removed",
            text(&folder)
        )]
    );
    assert_eq!(names_in(&folder), Vec::<String>::new());
    scene.the_store_holds_nothing();
}

#[test]
fn a_mark_of_a_cut_putting_back_that_cannot_be_read_is_said_when_it_goes() {
    // A mark goes with its entry, when the entry is removed and when
    // its file is back. One that cannot be read says nothing of where
    // a file may lie, and what a cut left has its content: that
    // something may lie somewhere is said then, or never.
    let not_read = "a putting back of this entry was cut off, and what it may have left where \
                    the file was going was not looked for: the mark that says where cannot be \
                    read (";
    for put_back in [false, true] {
        let scene = Scene::new();
        let content = fixture(26, 2_000);
        let path = scene.file("x.bin", &content);
        let folder = path.parent().unwrap().to_path_buf();
        let (id, moment) = cut_off_after(&scene, &path, Step::RestoreWritten);
        {
            let (_server, _log) = service(&scene, config(), |server| server);
        }
        let mark = scene
            .store()
            .join("attached")
            .join(format!("{id}.{}", warden_quarantine::PUT_BACK_CUT_OFF));
        assert!(mark.is_file());
        fs::write(&mark, b"{ this is no mark").unwrap();

        let (server, log) = service(&scene, config(), |server| server);
        let mut root = root(&server);
        // It is a mark still, to the list and to the count.
        let (entries, _) = root.quarantine_list().unwrap();
        assert!(entries[0].back_cut_off);
        assert_eq!(root.status().unwrap().quarantine_marked, Some(1));

        let notes = if put_back {
            root.quarantine_restore(id.clone(), None, false)
                .unwrap()
                .notes
        } else {
            root.quarantine_delete(id.clone()).unwrap().1
        };
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with(not_read) && notes[0].ends_with(')'),
            "{notes:?}"
        );
        // And the log keeps it: the answer is the one time that
        // anybody is told, and it can be read by nobody.
        let log = log.lock().unwrap().clone();
        assert!(
            log.contains(&format!(
                "quarantine: entry {id} is gone, and its mark with it: {}",
                notes[0]
            )),
            "{log:?}"
        );
        // What the cut left is where it was, whole: nothing said
        // where to look.
        let mut there = vec![moment.clone()];
        if put_back {
            there.push("x.bin".to_owned());
            assert_eq!(fs::read(&path).unwrap(), content);
        }
        assert_eq!(names_in(&folder), there);
        assert_eq!(fs::read(folder.join(&moment)).unwrap(), content);
        scene.the_store_holds_nothing();
    }
}

#[test]
fn an_administrator_is_told_what_is_at_the_place_of_an_entry_whose_taking_was_cut_off() {
    let scene = Scene::new();
    let content = fixture(15, 8_000);
    let path = scene.file("cut.bin", &content);
    let id = {
        // A taking that was cut off after its copy had its name: the
        // file is still at its place.
        let (mut store, _) = Quarantine::open_keeping_to_itself(scene.store()).unwrap();
        store.interrupt_after(Step::EntryCommitted);
        let mut open = File::open(&path).unwrap();
        let taken = store.add_handed(handed_as(&mut open, &path, "alice"), &mut |_| {
            panic!("the test cuts the taking off before the removal")
        });
        assert!(
            matches!(taken, Err(QuarantineError::Interrupted(_))),
            "{taken:?}"
        );
        // Closed, and opened as the next start would: that settles
        // what the cut left, and the entry has its name.
        drop(store);
        let (store, _) = Quarantine::open_keeping_to_itself(scene.store()).unwrap();
        let entries = store.list().unwrap().entries;
        assert_eq!(entries.len(), 1);
        entries[0].info.id.clone()
    };

    let (server, _log) = service(&scene, config(), |server| server);
    let look = |server: &Arc<Server>| told(server, &id).0.notes.last().unwrap().clone();
    // The user is told of the mark, and of no look: where a file
    // really is, is an administrator's to be told.
    let (for_root, for_alice) = told(&server, &id);
    assert!(for_root.cut_off && for_alice.cut_off);
    assert_eq!(for_alice.notes.len(), 1, "{:?}", for_alice.notes);
    assert_eq!(for_root.notes.len(), 2, "{:?}", for_root.notes);
    assert_eq!(
        look(&server),
        format!(
            "looked at just now: at its place, \"{}\", a file of the entry's size is there \
             (8000 bytes; its content was not read)",
            text(&path)
        )
    );
    // Another file there, a folder, nothing, and a folder that is
    // gone: each look says what there is at that moment.
    fs::write(&path, b"shorter").unwrap();
    assert!(
        look(&server)
            .ends_with("a file of another size is there (7 bytes, and the entry's file has 8000)"),
        "{}",
        look(&server)
    );
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(
        look(&server).ends_with("there is a folder"),
        "{}",
        look(&server)
    );
    fs::remove_dir(&path).unwrap();
    assert!(
        look(&server).ends_with("nothing is there"),
        "{}",
        look(&server)
    );
    fs::remove_dir(path.parent().unwrap()).unwrap();
    assert!(
        look(&server).contains("could not be looked at: the folder")
            && look(&server).contains("nothing has the name \"files\" on the way to it"),
        "{}",
        look(&server)
    );
    // Nothing was changed by any of it: the entry, its record of who
    // asked and its mark.
    assert_eq!(scene.in_the_store("items").len(), 1);
    assert_eq!(scene.in_the_store("attached").len(), 2);
    assert_eq!(scene.in_the_store("journal"), Vec::<String>::new());
}

#[test]
fn two_requests_do_not_take_the_same_entry_out_at_once() {
    // The second is told that the first is at it, and what the first
    // does is not disturbed.
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let content = fixture(16, 3_000_000);
    let path = scene.file("large.bin", &content);
    let entry = take(&mut alice(&server), &path);

    let workers: Vec<_> = (0..4)
        .map(|_| {
            let server = Arc::clone(&server);
            let id = entry.entry.clone();
            std::thread::spawn(move || root(&server).quarantine_restore(id, None, false))
        })
        .collect();
    let answers: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    // One put it back. The others found it held, or gone, or the file
    // at its place already: none of them made a second file or left
    // anything behind.
    assert_eq!(
        answers.iter().filter(|answer| answer.is_ok()).count(),
        1,
        "{answers:?}"
    );
    for answer in answers.into_iter().filter(Result::is_err) {
        let (code, why) = refused(answer);
        assert!(
            matches!(
                code,
                ErrorCode::Busy | ErrorCode::NotFound | ErrorCode::SomethingThere
            ),
            "{code:?}: {why}"
        );
    }
    assert_eq!(fs::read(&path).unwrap(), content);
    assert_eq!(names_in(path.parent().unwrap()), ["large.bin"]);
    scene.the_store_holds_nothing();
}

#[test]
fn a_caller_whose_rights_are_not_to_be_had_has_nothing_put_back_with_the_services() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let path = scene.file("x.bin", &fixture(17, 2_000));
    let entry = take(&mut alice(&server), &path);

    let (mut root, _service) = caller_lending(&server, administrator("root"), Lends::Nothing);
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotAllowed);
    assert_eq!(
        why,
        "the service puts a file back with the caller's own rights, and this caller's are \
         not to be had; nothing was done with the service's rights instead"
    );
    assert!(!path.exists());
    scene.the_store_holds_nothing_but(1);
    // Removing an entry opens nothing outside the store, and needs no
    // rights of the caller's but to be an administrator.
    let (removed, notes) = root.quarantine_delete(entry.entry.clone()).unwrap();
    assert_eq!(removed, entry.entry);
    assert_eq!(notes, Vec::<String>::new());
    scene.the_store_holds_nothing();
}

#[test]
fn the_service_asks_the_system_with_no_rights_on_and_the_system_takes_them_on_for_each_opening() {
    let scene = Scene::new();
    let (watches, watching) = Watching::new();
    let (server, _log) = service(&scene, config(), |server| server.returning_with(watches));
    let content = fixture(18, 40_000);
    let path = scene.file("x.bin", &content);
    let entry = take(&mut alice(&server), &path);

    let rights = Counted::new();
    let (mut root, _service) =
        caller_lending(&server, administrator("root"), Lends::These(rights.clone()));
    // Every call of the service to the system's side goes through
    // what watches, which fails the request's thread if a caller's
    // rights are on when the service asks or still on when the system
    // has answered. To where it was, and to a place that is named.
    let on_before = rights.taken();
    root.quarantine_restore(entry.entry.clone(), None, false)
        .unwrap();
    let for_one = rights.taken() - on_before;
    // The folders of the way, the look at the name, the making, the
    // naming: more than a handful, and the same number every time.
    assert!(for_one >= 4, "{for_one}");
    assert_eq!(watching.held.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(&path).unwrap(), content);
    assert!(!rights_are_on());

    let entry = take(&mut alice(&server), &path);
    let to = scene.root.join("files").join("named.bin");
    root.quarantine_restore(entry.entry.clone(), Some(text(&to)), false)
        .unwrap();
    assert_eq!(fs::read(&to).unwrap(), content);
    assert_eq!(watching.held.load(Ordering::SeqCst), 2);
    // Nothing was looked at: no entry had a mark.
    assert_eq!(watching.looks.load(Ordering::SeqCst), 0);
    scene.the_store_holds_nothing();
}

#[test]
fn a_name_that_something_takes_at_the_last_moment_is_not_taken_from_it() {
    // Between the service's look at the name and the naming, something
    // else gets the name. The file does not take its place: what was
    // written is removed again, and the entry stays.
    let scene = Scene::new();
    let (watches, watching) = Watching::new();
    let (server, _log) = service(&scene, config(), |server| server.returning_with(watches));
    let content = fixture(19, 9_000);
    let path = scene.file("x.bin", &content);
    let mut root = root(&server);
    let entry = take(&mut alice(&server), &path);

    *watching.takes_the_name.lock().unwrap() = Some(path.clone());
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::SomethingThere);
    assert_eq!(
        why,
        format!(
            "the quarantine entry {} was not put back: something has taken the name \"x.bin\" \
             in \"{}\" meanwhile",
            entry.entry,
            text(path.parent().unwrap())
        )
    );
    assert_eq!(fs::read(&path).unwrap(), b"somebody was quicker");
    assert_eq!(names_in(path.parent().unwrap()), ["x.bin"]);
    scene.the_store_holds_nothing_but(1);
    // And the next start of a service finds nothing that was cut off.
    drop(root);
    drop(server);
    let (server, log) = service(&scene, config(), |server| server);
    assert!(
        !log.lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("cut off")),
        "{:?}",
        log.lock().unwrap()
    );
    assert_eq!(
        crate::root(&server).status().unwrap().quarantine_marked,
        Some(0)
    );
}

#[test]
fn a_program_that_holds_a_file_of_the_naming_is_a_file_in_use_and_the_entry_stays() {
    // The system's side gives a naming up when a program holds the
    // file that was written, or the one that is to be replaced, and
    // does not let go when the system asks it. That is a file in use:
    // what was written is thrown away again, and the entry stays.
    let scene = Scene::new();
    let (watches, watching) = Watching::new();
    let (server, _log) = service(&scene, config(), |server| server.returning_with(watches));
    let content = fixture(23, 9_000);
    let path = scene.file("x.bin", &content);
    let folder = path.parent().unwrap();
    let mut root = root(&server);
    let entry = take(&mut alice(&server), &path);

    // Nothing has the name: the file that is held is the one that was
    // written.
    watching
        .a_program_holds_a_file
        .store(true, Ordering::SeqCst);
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::InUse);
    assert_eq!(
        why,
        format!(
            "the quarantine entry {} was not put back: it could not be given the name \
             \"x.bin\" in \"{}\": a program holds the file that was written and did not let go \
             of it when the system asked it to; the service waits 3 seconds for that, and no \
             longer",
            entry.entry,
            text(folder)
        )
    );
    assert_eq!(names_in(folder), Vec::<String>::new());
    scene.the_store_holds_nothing_but(1);

    // A file has the name and was to be replaced: which of the two is
    // held the system does not say, and neither do the words.
    fs::write(&path, b"another file").unwrap();
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, true));
    assert_eq!(code, ErrorCode::InUse);
    assert!(
        why.ends_with(
            ": a program holds the file that has the name, or the one that was written to \
             take its place, and did not let go of it when the system asked it to; the service \
             waits 3 seconds for that, and no longer"
        ),
        "{why}"
    );
    assert_eq!(fs::read(&path).unwrap(), b"another file");
    assert_eq!(names_in(folder), ["x.bin"]);
    scene.the_store_holds_nothing_but(1);

    // What was written does not go when it is thrown away: whoever
    // asked is told its name, and that it was emptied.
    watching
        .what_was_written_does_not_go
        .store(true, Ordering::SeqCst);
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, true));
    assert_eq!(code, ErrorCode::InUse);
    assert!(
        why.contains(&format!(
            "and no longer; a file was left in \"{}\" under the name \".warden-restore-",
            text(folder)
        )),
        "{why}"
    );
    assert!(
        why.ends_with("\": it was emptied, and it could not be removed (a program holds it)"),
        "{why}"
    );
    scene.the_store_holds_nothing_but(1);

    // Let go, the file takes the place, and nothing was marked on the
    // way.
    watching
        .a_program_holds_a_file
        .store(false, Ordering::SeqCst);
    watching
        .what_was_written_does_not_go
        .store(false, Ordering::SeqCst);
    let back = root
        .quarantine_restore(entry.entry.clone(), None, true)
        .unwrap();
    assert!(back.replaced);
    assert_eq!(fs::read(&path).unwrap(), content);
    assert_eq!(names_in(folder), ["x.bin"]);
    scene.the_store_holds_nothing();
    assert_eq!(root.status().unwrap().quarantine_marked, Some(0));
}

#[test]
fn a_file_whose_name_its_disk_did_not_take_is_back_and_its_entry_is_kept() {
    let scene = Scene::new();
    let (watches, watching) = Watching::new();
    let (server, log) = service(&scene, config(), |server| server.returning_with(watches));
    let content = fixture(20, 9_000);
    let path = scene.file("x.bin", &content);
    let mut root = root(&server);
    let entry = take(&mut alice(&server), &path);

    watching
        .names_are_not_written_through
        .store(true, Ordering::SeqCst);
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotPutBack);
    assert_eq!(
        why,
        format!(
            "the file of the quarantine entry {} is back at \"{}\", but that could not be \
             written through to its disk (the disk did not answer), so the entry was kept; it \
             can be removed once the file is seen to be there",
            entry.entry,
            text(&path)
        )
    );
    // Both are there, and both are written down.
    assert_eq!(fs::read(&path).unwrap(), content);
    scene.the_store_holds_nothing_but(1);
    assert_eq!(root.quarantine_list().unwrap().0.len(), 1);
    let record = scene.record(RECORD_FILE);
    let restored = record
        .iter()
        .find(|line| line["what"] == "quarantine.restored")
        .unwrap();
    assert_eq!(restored["to"]["entry_kept"], true);
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("so the entry was kept")),
        "{:?}",
        log.lock().unwrap()
    );
    // The administrator sees the file, and removes the entry.
    watching
        .names_are_not_written_through
        .store(false, Ordering::SeqCst);
    root.quarantine_delete(entry.entry.clone()).unwrap();
    assert_eq!(fs::read(&path).unwrap(), content);
    scene.the_store_holds_nothing();
}

#[test]
fn a_file_that_the_disk_does_not_take_in_full_is_removed_again_and_its_entry_stays() {
    let scene = Scene::new();
    let (watches, watching) = Watching::new();
    let (server, _log) = service(&scene, config(), |server| server.returning_with(watches));
    let content = fixture(21, 9_000);
    let path = scene.file("x.bin", &content);
    let mut root = root(&server);
    let entry = take(&mut alice(&server), &path);

    watching
        .content_is_not_written_out
        .store(true, Ordering::SeqCst);
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    assert_eq!(code, ErrorCode::NotPutBack);
    assert_eq!(
        why,
        format!(
            "the quarantine entry {} was not put back: its content could not be written out in \
             full (the disk is full)",
            entry.entry
        )
    );
    // Nothing is at the place under any name, and the entry is whole:
    // it goes back at the next try.
    assert_eq!(names_in(path.parent().unwrap()), Vec::<String>::new());
    scene.the_store_holds_nothing_but(1);
    watching
        .content_is_not_written_out
        .store(false, Ordering::SeqCst);
    root.quarantine_restore(entry.entry.clone(), None, false)
        .unwrap();
    assert_eq!(fs::read(&path).unwrap(), content);
    scene.the_store_holds_nothing();
}

#[test]
fn a_file_that_is_back_is_let_go_before_anybody_is_told_of_it() {
    // The first run of these tests on Windows found the service still
    // holding a file that it had answered for: the file is made so
    // that nobody else can open it while it is written, and it was
    // let go when the request ended, a moment after the answer. Here
    // the hand that puts a file back has finished and is still there,
    // with the folder that it holds, and the file can be opened by
    // somebody who shares it with nobody.
    let scene = Scene::new();
    let folder = scene.root.join("files");
    let info = {
        let path = scene.root.join("for-a-record.bin");
        fs::write(&path, b"the content").unwrap();
        let (by_paths, _) = Quarantine::open(scene.root.join("of-the-test")).unwrap();
        by_paths.add(&path, Reason::default()).unwrap().info
    };
    let held = quarantine::returns_of_this_computer()
        .open(&place_of(&folder), None)
        .unwrap();
    let shown = text(&folder);
    let moment = warden_quarantine::name_of_the_moment().unwrap();
    let mut put = IntoTheFolder::new(held.as_ref(), &shown, &moment, "back.bin", false);
    put.make(&info).unwrap();
    io::Write::write_all(put.content(), b"the content").unwrap();
    let notes = put.finish(&info).unwrap();
    assert_eq!(notes, Vec::<String>::new());

    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let open = options.open(folder.join("back.bin")).unwrap();
    assert_eq!(open.metadata().unwrap().len(), 11);
    drop(open);
    assert!(!put.replaced());
    assert_eq!(put.refusal(), None);
    drop(put);
    drop(held);
    assert_eq!(names_in(&folder), ["back.bin"]);
    assert_eq!(fs::read(folder.join("back.bin")).unwrap(), b"the content");
}
