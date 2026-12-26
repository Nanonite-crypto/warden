//! The quarantine that the service keeps for the whole computer: how a
//! caller's file is taken into it, who is told of which entry, what it
//! holds at most, and what a refusal leaves behind.
//!
//! The service's side is the real one, and the connection is two ends
//! in the same process. A caller is who the test says it is, and lends
//! the rights that the test says: stand-ins that change nothing about
//! what a thread may open, and that say whether they are on. The files
//! are real ones, taken by the means of the system that the tests run
//! on: Linux's on Linux, Windows' on Windows. What no real file does on
//! demand, a stand-in for the system does: a removal that waits, one
//! that is refused, an opening that fails in the middle.
//!
//! What Windows does at the removal, with a program that runs from the
//! file, a reader and a second name, is in `quarantine_windows.rs`. The
//! same with two real users of a Windows and the installed service is
//! in `installed_quarantine.rs`.
//!
//! Nothing here is malware: see `common`.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use warden_engine::Rights;
use warden_ipc::{
    ClientError, ClientMessage, Connection, ErrorCode, PROTOCOL, Past, ServerMessage,
};
use warden_quarantine::{Handed, KeptWith, Quarantine, QuarantineError, Reason, Step};
use warden_service::quarantine::guards::{Guard, Verdict, Which};
use warden_service::quarantine::{
    self, ASKED, ASKED_LAYOUT, Asked, Held, Limits, Measures, NotGone, NotHeld, Removed, Takes,
};
use warden_service::{Config, QUARANTINE_USERS_FILE, RECORD_FILE, ScansAs};

use common::taking::{PATIENCE, Says, Scene, asked, config, hex, ids, refused, service, take};
use common::{
    Counted, Lends, administrator, caller_from, caller_lending, connection_from, fixture, folder,
    rights_are_on, scanner, text, user,
};

/// A megabyte, as the limits count.
const MIB: u64 = 1024 * 1024;

/// The system's own side of a taking, watched: no caller's rights are
/// on when the service asks for anything, and a test can say what
/// happens at the removal of one file.
struct Watching {
    real: Arc<dyn Takes>,
    opened: AtomicUsize,
    at_removal: Mutex<Option<(PathBuf, AtRemoval)>>,
}

/// What a test has happen at a removal: nothing more, or the refusal
/// that comes back.
type AtRemoval = Arc<dyn Fn() -> Option<NotGone> + Send + Sync>;

impl Watching {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            real: quarantine::of_this_computer(),
            opened: AtomicUsize::new(0),
            at_removal: Mutex::new(None),
        })
    }

    /// At the removal of the file at `path`, `does` is called first.
    fn at_the_removal_of(&self, path: &Path, does: AtRemoval) {
        *self.at_removal.lock().unwrap() = Some((exact(path), does));
    }
}

/// A path as the service hands it to the system.
fn exact(path: &Path) -> PathBuf {
    warden_path::exact(path).unwrap()
}

impl Takes for Watching {
    fn open(&self, path: &Path, rights: Option<Arc<dyn Rights>>) -> Result<Box<dyn Held>, NotHeld> {
        assert!(!rights_are_on(), "the service asks with no rights on");
        self.opened.fetch_add(1, Ordering::SeqCst);
        let held = self.real.open(path, rights);
        assert!(
            !rights_are_on(),
            "the rights are laid down after the opening"
        );
        let at_removal = self
            .at_removal
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(of, _)| of == path)
            .map(|(_, does)| Arc::clone(does));
        Ok(Box::new(Watched {
            held: held?,
            at_removal,
        }))
    }
}

struct Watched {
    held: Box<dyn Held>,
    at_removal: Option<AtRemoval>,
}

impl Held for Watched {
    fn file(&self) -> &File {
        assert!(!rights_are_on());
        self.held.file()
    }

    fn kept_with(&self) -> io::Result<(KeptWith, Vec<String>)> {
        assert!(!rights_are_on());
        let kept = self.held.kept_with();
        assert!(!rights_are_on());
        kept
    }

    fn other_names(&self) -> io::Result<Vec<String>> {
        assert!(!rights_are_on());
        let names = self.held.other_names();
        assert!(!rights_are_on());
        names
    }

    fn remove(&self) -> Result<Removed, NotGone> {
        // The store has just written the entry, on this thread: had a
        // caller's rights been on for that, they would be on now.
        assert!(!rights_are_on(), "the store is written with no rights on");
        if let Some(refusal) = self.at_removal.as_ref().and_then(|does| does()) {
            return Err(refusal);
        }
        let removed = self.held.remove();
        assert!(
            !rights_are_on(),
            "the rights are laid down after the removal"
        );
        removed
    }
}

/// A guard that leaves every file whose content begins with its mark,
/// and reads the others to their end.
#[derive(Debug)]
struct Leaves {
    which: Which,
    mark: &'static [u8],
}

impl Guard for Leaves {
    fn which(&self) -> Which {
        self.which
    }

    fn look_at(&self, mut open: &File, written: &Path) -> Verdict {
        assert!(!rights_are_on(), "a guard looks with no rights on");
        assert!(written.is_absolute(), "{written:?}");
        let mut content = Vec::new();
        open.seek(SeekFrom::Start(0)).unwrap();
        open.read_to_end(&mut content).unwrap();
        if content.starts_with(self.mark) {
            Verdict::Leave(format!(
                "the computer may not start without it ({})",
                String::from_utf8_lossy(self.mark)
            ))
        } else {
            Verdict::Take {
                sha256: Some(warden_engine::sha256(&content)),
            }
        }
    }
}

/// A guard that says it looked at another content than the file's.
#[derive(Debug)]
struct SawAnother;

impl Guard for SawAnother {
    fn which(&self) -> Which {
        Which::SystemFiles
    }

    fn look_at(&self, _open: &File, _written: &Path) -> Verdict {
        Verdict::Take {
            sha256: Some([9; 32]),
        }
    }
}

#[test]
fn a_callers_file_goes_into_the_store_and_is_gone_from_its_place() {
    let scene = Scene::new();
    let watching = Watching::new();
    let (server, log) = service(&scene, config(), |server| {
        server.taking_with(watching.clone())
    });
    let rights = Counted::new();
    let (mut alice, _service) =
        caller_lending(&server, user("alice"), Lends::These(rights.clone()));

    let content = fixture(1, 70_000);
    let path = scene.file("a.bin", &content);
    let taken = asked(&mut alice, &path, Past::default(), Some("a try".to_owned())).unwrap();

    // What the caller is told: the entry, and nothing that is for an
    // administrator.
    let entry = &taken.entry;
    assert_eq!(entry.entry.len(), 16, "{entry:?}");
    assert!(entry.entry.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(entry.path, text(&path));
    assert_eq!(entry.size, 70_000);
    assert_eq!(entry.sha256, hex(&warden_engine::sha256(&content)));
    assert_eq!(entry.note.as_deref(), Some("a try"));
    assert!(!entry.cut_off);
    assert_eq!(entry.other_names, 0);
    assert_eq!(entry.asked_by, None);
    assert_eq!(entry.place, None);
    assert!(taken.names.is_empty());
    assert!(entry.taken.ends_with('Z'), "{}", entry.taken);

    // The file is gone from its place, and lies in the store in a form
    // that is not the file.
    assert!(!path.exists());
    assert_eq!(scene.in_the_store("items"), [format!("{}.wq", entry.entry)]);
    assert_eq!(
        scene.in_the_store("attached"),
        [format!("{}.{ASKED}", entry.entry)]
    );
    assert_eq!(scene.in_the_store("journal"), Vec::<String>::new());
    assert_eq!(scene.in_the_store("tmp"), Vec::<String>::new());
    let stored = fs::read(
        scene
            .store()
            .join("items")
            .join(format!("{}.wq", entry.entry)),
    )
    .unwrap();
    assert!(!stored.windows(64).any(|window| window == &content[..64]));

    // The caller's rights were on for the openings and for nothing
    // else, and are laid down: the stand-in counts, and what watches
    // the system's side looked at every step.
    assert!(rights.taken() >= 2, "{}", rights.taken());
    assert_eq!(watching.opened.load(Ordering::SeqCst), 1);
    assert!(!rights_are_on());

    // The list and the one entry say the same.
    let (entries, notes) = alice.quarantine_list().unwrap();
    assert_eq!(entries, std::slice::from_ref(entry));
    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(alice.quarantine_info(entry.entry.clone()).unwrap(), *entry);
    assert_eq!(
        alice.quarantine_info(entry.entry[..6].to_owned()).unwrap(),
        *entry
    );

    // The log has it, and the record of what users changed: a user's
    // request is not in the record of who changed what.
    let log = log.lock().unwrap().clone();
    assert!(
        log.iter()
            .any(|line| line.starts_with("quarantine: alice took ")
                && line.ends_with(&format!(" as {}", entry.entry))),
        "{log:?}"
    );
    let users = scene.record(QUARANTINE_USERS_FILE);
    assert_eq!(users.len(), 1, "{users:?}");
    assert_eq!(users[0]["by"], "user");
    assert_eq!(users[0]["who"], "alice");
    assert_eq!(users[0]["what"], "quarantine.added");
    assert_eq!(users[0]["to"]["entry"], entry.entry.as_str());
    assert_eq!(users[0]["to"]["as"], text(&path));
    assert_eq!(users[0]["to"]["size"], 70_000);
    assert_eq!(users[0]["to"]["sha256"], entry.sha256.as_str());
    assert!(
        scene
            .record(RECORD_FILE)
            .iter()
            .all(|line| line["what"] != "quarantine.added")
    );

    // And a program that works by paths does not get into the folder,
    // while the service runs or after it.
    let by_paths = Quarantine::open(scene.store()).unwrap_err();
    assert!(
        matches!(by_paths, QuarantineError::KeptThroughHandles { .. }),
        "{by_paths:?}"
    );
}

#[test]
fn a_caller_is_told_of_its_own_entries_and_an_administrator_of_all() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let (mut bob, _b) = caller_from(&server, user("bob"));
    let (mut root, _r) = caller_from(&server, administrator("root"));
    // The same user as the first, with an administrator's rights
    // switched on.
    let (mut alice_elevated, _e) = caller_from(&server, administrator("alice"));

    let of_alice = take(&mut alice, &scene.file("alice.bin", &fixture(1, 100)));
    let of_bob = take(&mut bob, &scene.file("bob.bin", &fixture(2, 200)));
    let of_root = take(&mut root, &scene.file("root.bin", &fixture(3, 300)));
    let of_alice_elevated = take(
        &mut alice_elevated,
        &scene.file("elevated.bin", &fixture(4, 400)),
    );

    // Each user: what that user asked for without an administrator's
    // rights, and nothing else. Not what the same user asked for with
    // them.
    let (entries, notes) = alice.quarantine_list().unwrap();
    assert_eq!(ids(&entries), [of_alice.entry.as_str()]);
    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(entries[0].asked_by, None);
    assert_eq!(entries[0].place, None);
    let (entries, _) = bob.quarantine_list().unwrap();
    assert_eq!(ids(&entries), [of_bob.entry.as_str()]);

    // With an administrator's rights: every entry, the oldest first,
    // with who asked and where the file really was.
    for caller in [&mut root, &mut alice_elevated] {
        let (entries, _) = caller.quarantine_list().unwrap();
        assert_eq!(
            ids(&entries),
            [
                of_alice.entry.as_str(),
                of_bob.entry.as_str(),
                of_root.entry.as_str(),
                of_alice_elevated.entry.as_str()
            ]
        );
        let asked: Vec<(&str, bool)> = entries
            .iter()
            .map(|entry| {
                let by = entry.asked_by.as_ref().unwrap();
                (by.user.as_str(), by.administrator)
            })
            .collect();
        assert_eq!(
            asked,
            [
                ("alice", false),
                ("bob", false),
                ("root", true),
                ("alice", true)
            ]
        );
        assert_eq!(
            entries[1].place.as_deref(),
            Some(text(&scene.root.join("files").join("bob.bin")).as_str())
        );
    }

    // Asked about an entry that is somebody else's, the service says
    // what it says of an entry that is not there: the same code and
    // the same words, whether the identifier is one in full, the
    // beginning of one, or none that any entry has.
    let nobodys = "0123456789abcdef".to_owned();
    assert!(
        ![&of_alice, &of_bob, &of_root, &of_alice_elevated]
            .iter()
            .any(|entry| entry.entry == nobodys)
    );
    let not_there = |named: &str| {
        (
            ErrorCode::NotFound,
            format!("there is no quarantine entry {named}"),
        )
    };
    for named in [
        nobodys.clone(),
        of_bob.entry.clone(),
        of_bob.entry[..15].to_owned(),
        of_root.entry.clone(),
        of_alice_elevated.entry.clone(),
    ] {
        assert_eq!(
            refused(alice.quarantine_info(named.clone())),
            not_there(&named),
            "{named}"
        );
    }
    // What is no identifier is not there either, to everybody.
    for named in ["", "xyz", "0123456789abcdef0", "ABCDEF", "../lock"] {
        assert_eq!(
            refused(root.quarantine_info(named.to_owned())),
            not_there(named),
            "{named:?}"
        );
    }
    // An administrator is shown each of them.
    assert_eq!(
        root.quarantine_info(of_bob.entry.clone()).unwrap().entry,
        of_bob.entry
    );
    assert_eq!(
        alice_elevated
            .quarantine_info(of_root.entry[..12].to_owned())
            .unwrap()
            .entry,
        of_root.entry
    );
}

#[test]
fn the_beginning_of_an_identifier_counts_only_the_entries_that_the_caller_may_know_of() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let (mut bob, _b) = caller_from(&server, user("bob"));
    let (mut root, _r) = caller_from(&server, administrator("root"));

    let of_alice = take(&mut alice, &scene.file("alice.bin", b"alice"));
    let first = &of_alice.entry[..1];
    // Bob takes files until two of his entries begin as hers does. An
    // identifier is sixteen random digits, so that comes soon.
    let mut of_bob: Vec<String> = Vec::new();
    let mut number = 0;
    while of_bob.len() < 2 {
        number += 1;
        assert!(number < 2_000, "no two identifiers that begin alike");
        let taken = take(
            &mut bob,
            &scene.file(&format!("bob-{number}.bin"), &fixture(number, 16)),
        );
        if taken.entry.starts_with(first) {
            of_bob.push(taken.entry);
        }
    }

    // For her, the one digit names her entry: his are not counted, and
    // she is not told that there are any.
    assert_eq!(
        alice.quarantine_info(first.to_owned()).unwrap().entry,
        of_alice.entry
    );
    // For him it names two, which are his.
    assert_eq!(
        refused(bob.quarantine_info(first.to_owned())),
        (
            ErrorCode::BadRequest,
            format!("2 quarantine entries start with {first}; give more of the identifier")
        )
    );
    // And for an administrator all three.
    assert_eq!(
        refused(root.quarantine_info(first.to_owned())),
        (
            ErrorCode::BadRequest,
            format!("3 quarantine entries start with {first}; give more of the identifier")
        )
    );
}

#[test]
fn a_guard_leaves_a_file_where_it_is_unless_the_caller_waves_the_file_past_it() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| {
        server.guarded_by(vec![
            Arc::new(Leaves {
                which: Which::BootDrivers,
                mark: b"DRIVER",
            }),
            Arc::new(Leaves {
                which: Which::SystemFiles,
                mark: b"SYSTEM",
            }),
        ])
    });
    let rights = Counted::new();
    let (mut alice, _a) = caller_lending(&server, user("alice"), Lends::These(rights.clone()));

    let driver = scene.file("driver.sys", b"DRIVER of a disk");
    let system = scene.file("system.dll", b"SYSTEM file");
    let plain = scene.file("plain.bin", &fixture(5, 5_000));

    // Each guard leaves its file, and says which word takes it.
    let (code, why) = refused(asked(&mut alice, &driver, Past::default(), None));
    assert_eq!(code, ErrorCode::LeftByAGuard);
    assert_eq!(
        why,
        format!(
            "\"{}\" was left where it is: the computer may not start without it (DRIVER); --even-if-loaded-at-boot takes it all the same",
            text(&driver)
        )
    );
    let (code, why) = refused(asked(&mut alice, &system, Past::default(), None));
    assert_eq!(code, ErrorCode::LeftByAGuard);
    assert!(
        why.ends_with("(SYSTEM); --even-if-signed-by-windows takes it all the same"),
        "{why}"
    );
    // The word for the other guard takes nothing past this one.
    let other = Past {
        system_files: true,
        boot_drivers: false,
    };
    assert_eq!(
        refused(asked(&mut alice, &driver, other, None)).0,
        ErrorCode::LeftByAGuard
    );
    assert_eq!(fs::read(&driver).unwrap(), b"DRIVER of a disk");
    assert_eq!(fs::read(&system).unwrap(), b"SYSTEM file");
    scene.the_store_holds_nothing();

    // A file that neither leaves is taken, held to the content that
    // the guards read.
    take(&mut alice, &plain);
    assert!(!plain.exists());
    // And with its word, a file goes past its guard.
    let past = Past {
        system_files: false,
        boot_drivers: true,
    };
    let taken = asked(&mut alice, &driver, past, None).unwrap();
    assert_eq!(taken.entry.size, 16);
    assert!(!driver.exists());
    assert_eq!(scene.in_the_store("items").len(), 2);
    assert!(!rights_are_on());
    rights.taken();
}

#[test]
fn a_file_whose_content_is_not_the_one_that_a_guard_looked_at_is_not_taken() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| {
        server.guarded_by(vec![Arc::new(SawAnother)])
    });
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let path = scene.file("other.bin", &fixture(6, 3_000));
    let (code, why) = refused(asked(&mut alice, &path, Past::default(), None));
    assert_eq!(code, ErrorCode::NotTaken);
    assert_eq!(
        why,
        format!(
            "\"{}\" was not taken: its content is not the one that the guards looked at",
            text(&path)
        )
    );
    assert_eq!(fs::read(&path).unwrap(), fixture(6, 3_000));
    scene.the_store_holds_nothing();
    assert_eq!(alice.quarantine_list().unwrap().0, []);
}

#[test]
fn a_file_with_more_names_is_taken_by_the_one_that_was_given_and_the_answer_says_so() {
    let scene = Scene::new();
    let (server, log) = service(&scene, config(), |server| server);
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let (mut root, _r) = caller_from(&server, administrator("root"));

    let content = fixture(7, 9_000);
    for (caller, name, administers) in [(&mut alice, "users", false), (&mut root, "admins", true)] {
        let given = scene.file(&format!("{name}.bin"), &content);
        let second = scene.root.join("files").join(format!("{name}-second.bin"));
        let third = scene.root.join("files").join(format!("{name}-third.bin"));
        fs::hard_link(&given, &second).unwrap();
        fs::hard_link(&given, &third).unwrap();

        let taken = asked(caller, &given, Past::default(), None).unwrap();
        // The name that was given is gone, and the content is still on
        // the disk under the others.
        assert!(!given.exists());
        assert_eq!(fs::read(&second).unwrap(), content);
        assert_eq!(fs::read(&third).unwrap(), content);
        assert_eq!(taken.entry.other_names, 2, "{name}");
        // Which names, an administrator is told where the system names
        // them: Windows does, of the open file. A user is told the
        // number, because a name can lie in a folder that the user may
        // not read.
        if administers && cfg!(windows) {
            let mut named = taken.names.clone();
            named.sort();
            assert_eq!(named, [text(&second), text(&third)], "{name}");
        } else {
            assert_eq!(taken.names, Vec::<String>::new(), "{name}");
        }
        assert_eq!(taken.entry.notes, Vec::<String>::new(), "{name}");
        // The entry goes on saying it.
        assert_eq!(
            caller
                .quarantine_info(taken.entry.entry.clone())
                .unwrap()
                .other_names,
            2
        );
    }
    let log = log.lock().unwrap().clone();
    assert_eq!(
        log.iter()
            .filter(|line| line.ends_with("; 2 other names lead to its content still"))
            .count(),
        2,
        "{log:?}"
    );
}

#[test]
fn the_store_takes_no_more_than_its_limits_leave() {
    let scene = Scene::new();
    // A disk of 64 MiB: 5 hundredths of it are kept free, which is
    // more than the megabyte that is kept free at least, and 10
    // hundredths are for what users put in.
    let total = 64 * MIB;
    let disk = Says::room(60 * MIB, total);
    let limits = Limits {
        keep_free_bytes: MIB,
        keep_free_hundredths: 5,
        users_hundredths: 10,
        entries_of_one_user: 3,
        one_file_bytes: 4 * MIB,
    };
    let (server, _log) = service(
        &scene,
        Config {
            quarantine: limits,
            ..config()
        },
        |server| server.measuring_room_with(disk.clone()),
    );
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let (mut bob, _b) = caller_from(&server, user("bob"));
    let (mut root, _r) = caller_from(&server, administrator("root"));
    let megabytes = |seed: u32, count: u64| fixture(seed, usize::try_from(count * MIB).unwrap());
    let users_share = total / 100 * 10;
    let kept_free = total / 100 * 5;

    // One file is at most so large, for everybody.
    let large = scene.file("large.bin", &megabytes(1, 5));
    for caller in [&mut alice, &mut root] {
        let (code, why) = refused(asked(caller, &large, Past::default(), None));
        assert_eq!(code, ErrorCode::TooLarge);
        assert_eq!(
            why,
            format!(
                "\"{}\" was not taken: it has {} bytes, and the largest file that is taken has {}: no scan reads a larger one",
                text(&large),
                5 * MIB,
                4 * MIB
            )
        );
    }
    assert!(large.exists());

    // What users put in is at most their share of the disk together:
    // two files of hers fit, and then a megabyte of his does not.
    assert!((6 * MIB..7 * MIB).contains(&users_share));
    take(&mut alice, &scene.file("a1.bin", &megabytes(2, 3)));
    take(&mut alice, &scene.file("a2.bin", &megabytes(3, 3)));
    let his = scene.file("b1.bin", &megabytes(4, 1));
    let (code, why) = refused(asked(&mut bob, &his, Past::default(), None));
    assert_eq!(code, ErrorCode::OverALimit);
    // He is not told how much is in there: that is the sum of what
    // every user put in, and not his to know.
    assert_eq!(
        why,
        format!(
            "\"{}\" was not taken: the share of the quarantine's disk that users' requests may fill together does not have the room for this file of {} bytes; an administrator can remove entries",
            text(&his),
            MIB
        )
    );
    assert!(!why.contains(&(6 * MIB).to_string()), "{why}");
    assert!(his.exists());
    // An administrator's request is not held to that share.
    take(&mut root, &scene.file("r1.bin", &megabytes(5, 3)));

    // One user has at most so many entries: her third fits, small as
    // it is, and her fourth is refused whatever its size.
    take(&mut alice, &scene.file("a3.bin", b"small"));
    let fourth = scene.file("a4.bin", b"small too");
    let (code, why) = refused(asked(&mut alice, &fourth, Past::default(), None));
    assert_eq!(code, ErrorCode::OverALimit);
    assert_eq!(
        why,
        format!(
            "\"{}\" was not taken: this user has 3 entries in the quarantine, which is as many as one user's requests may put in; an administrator can remove entries",
            text(&fourth)
        )
    );
    assert!(fourth.exists());
    // His first still fits, if it is small: the limit is each user's.
    take(&mut bob, &scene.file("b2.bin", b"small"));

    // And the disk keeps its room, for an administrator too: with
    // 100 KiB more than is kept free, a file of 200 KiB does not go.
    disk.now_has(kept_free + 100 * 1024);
    let tight = scene.file("tight.bin", &fixture(6, 200 * 1024));
    let (code, why) = refused(asked(&mut root, &tight, Past::default(), None));
    assert_eq!(code, ErrorCode::NoRoom);
    assert_eq!(
        why,
        format!(
            "\"{}\" was not taken: taking it would leave the disk that the quarantine is on with less than the {kept_free} bytes that are kept free: {} are free, and the file has {}",
            text(&tight),
            kept_free + 100 * 1024,
            200 * 1024
        )
    );
    assert!(tight.exists());
    disk.now_has(60 * MIB);
    take(&mut root, &tight);

    // Nothing that was refused left anything behind.
    assert_eq!(scene.in_the_store("items").len(), 6);
    assert_eq!(scene.in_the_store("journal"), Vec::<String>::new());
    assert_eq!(scene.in_the_store("tmp"), Vec::<String>::new());
    let (entries, _) = root.quarantine_list().unwrap();
    assert_eq!(entries.len(), 6);
}

#[test]
fn the_limits_hold_when_two_requests_come_at_once_and_one_does_not_hold_up_another() {
    let scene = Scene::new();
    let watching = Watching::new();
    let limits = Limits {
        entries_of_one_user: 1,
        ..Limits::default()
    };
    let (server, _log) = service(
        &scene,
        Config {
            quarantine: limits,
            ..config()
        },
        |server| server.taking_with(watching.clone()),
    );
    let first = scene.file("first.bin", &fixture(1, 40_000));
    let second = scene.file("second.bin", &fixture(2, 40_000));

    // Her first request waits at its removal: the entry is on the disk
    // by then, and its room is held.
    let (arrived, has_arrived) = mpsc::channel::<()>();
    let (go_on, may_go_on) = mpsc::channel::<()>();
    let may_go_on = Mutex::new(may_go_on);
    watching.at_the_removal_of(
        &first,
        Arc::new(move || {
            arrived.send(()).unwrap();
            may_go_on
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(60))
                .unwrap();
            None
        }),
    );
    let asking = {
        let server = Arc::clone(&server);
        let first = first.clone();
        std::thread::spawn(move || {
            let (mut alice, _a) = caller_from(&server, user("alice"));
            take(&mut alice, &first)
        })
    };
    has_arrived
        .recv_timeout(Duration::from_secs(60))
        .expect("the first request comes to its removal");

    // Meanwhile, over another connection: her second request finds
    // her one place held, and is refused. The entry that is on its way
    // is in no list yet, hers included: it may still be taken out.
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let (code, why) = refused(asked(&mut alice, &second, Past::default(), None));
    assert_eq!(code, ErrorCode::OverALimit);
    assert!(why.contains("this user has 1 entries"), "{why}");
    assert!(second.exists());
    assert_eq!(alice.quarantine_list().unwrap().0, []);
    // And nobody else waits for her request: another user's file is
    // taken and listed while hers is where it is.
    let (mut bob, _b) = caller_from(&server, user("bob"));
    let of_bob = take(&mut bob, &scene.file("bob.bin", &fixture(3, 500)));
    assert_eq!(
        ids(&bob.quarantine_list().unwrap().0),
        [of_bob.entry.as_str()]
    );
    assert!(
        first.exists(),
        "the first file is still held at its removal"
    );

    go_on.send(()).unwrap();
    let of_alice = asking.join().unwrap();
    assert!(!first.exists());
    assert_eq!(
        ids(&alice.quarantine_list().unwrap().0),
        [of_alice.entry.as_str()]
    );
    // Her place is taken now, by the entry.
    assert_eq!(
        refused(asked(&mut alice, &second, Past::default(), None)).0,
        ErrorCode::OverALimit
    );
}

#[test]
fn a_file_that_does_not_go_at_its_removal_leaves_no_entry_and_its_room_is_given_back() {
    let scene = Scene::new();
    let watching = Watching::new();
    let limits = Limits {
        entries_of_one_user: 1,
        ..Limits::default()
    };
    let (server, _log) = service(
        &scene,
        Config {
            quarantine: limits,
            ..config()
        },
        |server| server.taking_with(watching.clone()),
    );
    let rights = Counted::new();
    let (mut alice, _a) = caller_lending(&server, user("alice"), Lends::These(rights.clone()));
    let path = scene.file("runs.exe", &fixture(1, 20_000));

    // A program uses it: the one refusal that says so has a code of
    // its own.
    let seen_at_the_removal = Arc::new(Mutex::new(Vec::new()));
    let (seen, store) = (Arc::clone(&seen_at_the_removal), scene.store());
    watching.at_the_removal_of(
        &path,
        Arc::new(move || {
            // The moment of the removal: the entry and its record are
            // on the disk.
            for folder in ["items", "attached", "journal"] {
                seen.lock()
                    .unwrap()
                    .push(fs::read_dir(store.join(folder)).unwrap().count());
            }
            Some(NotGone {
                in_use: true,
                why: "a program uses it; the program that Windows names as having the file: 4312"
                    .to_owned(),
            })
        }),
    );
    let (code, why) = refused(asked(&mut alice, &path, Past::default(), None));
    assert_eq!(code, ErrorCode::InUse);
    assert_eq!(
        why,
        format!(
            "\"{}\" was not taken: it could not be removed from its place: a program uses it; the program that Windows names as having the file: 4312",
            text(&path)
        )
    );
    assert_eq!(*seen_at_the_removal.lock().unwrap(), [1, 1, 1]);
    // Neither an entry nor a changed file.
    scene.the_store_holds_nothing();
    assert_eq!(fs::read(&path).unwrap(), fixture(1, 20_000));
    assert_eq!(alice.quarantine_list().unwrap().0, []);
    assert!(scene.record(QUARANTINE_USERS_FILE).is_empty());

    // Another answer of the system is said as what it is, under the
    // code for that.
    watching.at_the_removal_of(
        &path,
        Arc::new(|| {
            Some(NotGone {
                in_use: false,
                why: "the removal failed: the stick was pulled out".to_owned(),
            })
        }),
    );
    let (code, why) = refused(asked(&mut alice, &path, Past::default(), None));
    assert_eq!(code, ErrorCode::NotTaken);
    assert!(
        why.ends_with("the removal failed: the stick was pulled out"),
        "{why}"
    );
    scene.the_store_holds_nothing();

    // Her one place was given back each time: the file goes now.
    watching.at_the_removal_of(&path, Arc::new(|| None));
    take(&mut alice, &path);
    assert!(!path.exists());
    rights.taken();
}

#[test]
fn what_cannot_be_taken_is_refused_in_words_and_nothing_is_changed() {
    let scene = Scene::new();
    let watching = Watching::new();
    let (server, _log) = service(&scene, config(), |server| {
        server.taking_with(watching.clone())
    });
    let rights = Counted::new();
    let (mut alice, _a) = caller_lending(&server, user("alice"), Lends::These(rights.clone()));
    let files = scene.root.join("files");
    let not_taken = |path: &Path, why: &str| format!("\"{}\" was not taken: {why}", text(path));

    // Nothing there, in a folder that is and in one that is not.
    for path in [files.join("nothing"), files.join("nowhere").join("file")] {
        assert_eq!(
            refused(asked(&mut alice, &path, Past::default(), None)),
            (ErrorCode::NotFound, not_taken(&path, "nothing is there"))
        );
    }
    // A folder.
    fs::create_dir(files.join("folder")).unwrap();
    assert_eq!(
        refused(asked(
            &mut alice,
            &files.join("folder"),
            Past::default(),
            None
        )),
        (
            ErrorCode::NotFound,
            not_taken(
                &files.join("folder"),
                "it is a folder, and only a file can be taken"
            )
        )
    );
    // A link at the end is not gone through. One on the way is: the
    // path is the caller's.
    #[cfg(unix)]
    {
        let target = scene.file("target.bin", b"what the link leads to");
        std::os::unix::fs::symlink(&target, files.join("link")).unwrap();
        assert_eq!(
            refused(asked(
                &mut alice,
                &files.join("link"),
                Past::default(),
                None
            )),
            (
                ErrorCode::NotFound,
                not_taken(
                    &files.join("link"),
                    "it is a link, and a link is not gone through: name the file itself"
                )
            )
        );
        assert_eq!(fs::read(&target).unwrap(), b"what the link leads to");
        assert!(files.join("link").is_symlink());

        std::os::unix::fs::symlink(&files, scene.root.join("way")).unwrap();
        let through = scene.root.join("way").join("target.bin");
        let (mut root, _r) = caller_from(&server, administrator("root"));
        let taken = asked(&mut root, &through, Past::default(), None).unwrap();
        // The entry says what the file was called, and where it really
        // was.
        assert_eq!(taken.entry.path, text(&through));
        assert_eq!(taken.entry.place.as_deref(), Some(text(&target).as_str()));
        assert!(!target.exists());
    }

    // A path that is none for the service is refused before anything
    // is opened.
    let opened_so_far = watching.opened.load(Ordering::SeqCst);
    for path in ["relative/file", ""] {
        assert_eq!(
            refused(alice.quarantine_add(path.to_owned(), Past::default(), None)).0,
            ErrorCode::BadRequest,
            "{path:?}"
        );
    }
    let back_up = format!("{}/../files/x", text(&files));
    assert_eq!(
        refused(alice.quarantine_add(back_up, Past::default(), None)).0,
        ErrorCode::BadRequest
    );
    let long = format!("{}/{}", text(&files), "x".repeat(2_000));
    assert_eq!(
        refused(alice.quarantine_add(long, Past::default(), None)).0,
        ErrorCode::BadRequest
    );
    // And so is a reason that is longer than one is kept.
    let path = scene.file("kept.bin", b"content");
    assert_eq!(
        refused(asked(
            &mut alice,
            &path,
            Past::default(),
            Some("x".repeat(501))
        ))
        .0,
        ErrorCode::BadRequest
    );
    assert_eq!(watching.opened.load(Ordering::SeqCst), opened_so_far);
    assert!(path.exists());

    scene.the_store_holds_nothing_but(usize::from(cfg!(unix)));
    assert!(!rights_are_on());
    rights.taken();
}

#[test]
fn a_caller_whose_rights_are_not_to_be_had_has_no_file_opened_with_the_services() {
    let scene = Scene::new();
    let watching = Watching::new();
    let (server, _log) = service(&scene, config(), |server| {
        server.taking_with(watching.clone())
    });
    let path = scene.file("kept.bin", &fixture(1, 1_000));

    // The connection hands over no rights, because the caller did not
    // let it or because the system did not: nothing is opened at all.
    // The code is the one that a scan is refused with for the same
    // reason.
    for (lends, with) in [
        (Lends::Nothing, ErrorCode::NotAllowed),
        (Lends::Fails, ErrorCode::Internal),
    ] {
        let (mut caller, _c) = caller_lending(&server, user("alice"), lends);
        let (code, why) = refused(asked(&mut caller, &path, Past::default(), None));
        assert_eq!(code, with);
        assert_eq!(
            why,
            "the service opens the file with the caller's own rights, and this caller's are not to be had; nothing was opened with the service's rights instead"
        );
        // Its own entries it may still ask for: there are none.
        assert_eq!(caller.quarantine_list().unwrap().0, []);
    }
    assert_eq!(watching.opened.load(Ordering::SeqCst), 0);

    // The rights are handed over and cannot be taken on, at the first
    // opening or at the second: refused, and nothing is opened with
    // the service's own in their place.
    for (times, opened) in [(0, 1), (1, 2)] {
        let rights = Counted::that_last(times);
        let (mut caller, _c) = caller_lending(&server, user("alice"), Lends::These(rights.clone()));
        let (code, why) = refused(asked(&mut caller, &path, Past::default(), None));
        assert_eq!(code, ErrorCode::NotAllowed, "{times}");
        assert!(
            why.contains("the caller's rights could not be taken on (the stand-in refuses), and nothing is opened with the service's own instead"),
            "{why}"
        );
        assert_eq!(rights.taken(), times);
        assert_eq!(watching.opened.load(Ordering::SeqCst), opened);
        assert!(!rights_are_on());
    }
    assert_eq!(fs::read(&path).unwrap(), fixture(1, 1_000));
    scene.the_store_holds_nothing();
}

/// A system whose opening fails in the middle, with the caller's
/// rights on.
struct FailsInTheMiddle;

impl Takes for FailsInTheMiddle {
    fn open(
        &self,
        _path: &Path,
        rights: Option<Arc<dyn Rights>>,
    ) -> Result<Box<dyn Held>, NotHeld> {
        let opened: io::Result<()> = warden_engine::rights::with(rights.as_deref(), || {
            assert!(rights_are_on());
            panic!("the opening fails in the middle");
        });
        opened.map_err(NotHeld::Rights)?;
        Err(NotHeld::NotThere)
    }
}

#[test]
fn the_callers_rights_are_laid_down_when_the_opening_fails_in_the_middle() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| {
        server.taking_with(Arc::new(FailsInTheMiddle))
    });
    let rights = Counted::new();
    let path = scene.file("kept.bin", b"content");
    let (mut alice, at_the_service) =
        caller_lending(&server, user("alice"), Lends::These(rights.clone()));
    // The conversation ends with the failure, and the thread that had
    // the rights on has laid them down on its way out.
    let answer = asked(&mut alice, &path, Past::default(), None);
    assert!(
        matches!(answer, Err(ClientError::Connection(_))),
        "{answer:?}"
    );
    assert!(at_the_service.join().is_err(), "the failure was a panic");
    assert_eq!(rights.taken(), 1);
    // The service goes on for everybody else, and nothing was touched.
    let (mut bob, _b) = caller_from(&server, user("bob"));
    assert_eq!(bob.quarantine_list().unwrap().0, []);
    assert!(path.exists());
    scene.the_store_holds_nothing();
}

/// A guard that takes every file, after the test has had its turn: it
/// says that the taking has got as far as the guards, and waits to be
/// let on.
#[derive(Debug)]
struct WaitsForTheTest {
    reached: Mutex<mpsc::Sender<()>>,
    go_on: Mutex<mpsc::Receiver<()>>,
}

impl WaitsForTheTest {
    /// The guard, what tells the test that a taking has reached it,
    /// and what lets that taking go on.
    fn new() -> (Arc<Self>, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (reached, was_reached) = mpsc::channel();
        let (go_on, may_go_on) = mpsc::channel();
        (
            Arc::new(Self {
                reached: Mutex::new(reached),
                go_on: Mutex::new(may_go_on),
            }),
            was_reached,
            go_on,
        )
    }
}

impl Guard for WaitsForTheTest {
    fn which(&self) -> Which {
        Which::SystemFiles
    }

    fn look_at(&self, _open: &File, _written: &Path) -> Verdict {
        self.reached.lock().unwrap().send(()).unwrap();
        self.go_on
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(60))
            .unwrap();
        Verdict::Take { sha256: None }
    }
}

/// Says `hello` on a connection before the first request.
fn greeted<S: Read + io::Write>(stream: S) -> Connection<S> {
    let mut raw = Connection::new(stream);
    raw.send(&ClientMessage::Hello {
        protocol: PROTOCOL,
        client: "test".to_owned(),
    })
    .unwrap();
    assert!(matches!(
        raw.receive::<ServerMessage>().unwrap(),
        ServerMessage::Hello { .. }
    ));
    raw
}

#[test]
fn a_caller_is_told_that_the_file_goes_right_before_it_does_and_of_nothing_that_stays() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let path = scene.file("taken.bin", &fixture(1, 5_000));
    let (stream, _at_the_service) = connection_from(&server, user("alice"));
    let mut raw = greeted(stream);
    let add = |id: u64, path: &Path| ClientMessage::QuarantineAdd {
        id,
        path: text(path),
        past: Past::default(),
        note: None,
    };

    // Taken: first that the file goes now, then that it is taken.
    raw.send(&add(7, &path)).unwrap();
    let first = raw.receive::<ServerMessage>().unwrap();
    assert!(
        matches!(first, ServerMessage::QuarantineRemoving { id: 7 }),
        "{first:?}"
    );
    let second = raw.receive::<ServerMessage>().unwrap();
    assert!(
        matches!(&second, ServerMessage::Quarantined { id: 7, taken } if taken.entry.path == text(&path)),
        "{second:?}"
    );
    assert!(!path.exists());

    // Refused: the refusal, and no word of a removal before it.
    raw.send(&add(8, &path)).unwrap();
    let only = raw.receive::<ServerMessage>().unwrap();
    assert!(
        matches!(
            only,
            ServerMessage::Error {
                id: 8,
                code: ErrorCode::NotFound,
                ..
            }
        ),
        "{only:?}"
    );
}

#[test]
fn a_caller_that_goes_away_before_the_removal_has_asked_for_nothing() {
    // The command that asked is ended while the service is at work, as
    // Ctrl-C ends it. A user cannot get a file back without an
    // administrator, so ending the command has to mean something: the
    // service tells its caller right before the removal, and a caller
    // that is not there to be told keeps its file.
    let scene = Scene::new();
    let (guard, was_reached, go_on) = WaitsForTheTest::new();
    let (server, log) = service(&scene, config(), |server| server.guarded_by(vec![guard]));
    let path = scene.file("large.bin", &fixture(1, 200_000));
    let (stream, at_the_service) = connection_from(&server, user("alice"));
    let mut raw = greeted(stream);
    raw.send(&ClientMessage::QuarantineAdd {
        id: 7,
        path: text(&path),
        past: Past::default(),
        note: None,
    })
    .unwrap();
    // The taking is under way: the file is held, and the guards look.
    was_reached
        .recv_timeout(Duration::from_secs(60))
        .expect("the taking got as far as the guards");
    drop(raw);
    go_on.send(()).unwrap();
    at_the_service.join().unwrap();

    // The copy was made and is out of the store again, and the file
    // was not touched.
    assert_eq!(fs::read(&path).unwrap(), fixture(1, 200_000));
    scene.the_store_holds_nothing();
    let log = log.lock().unwrap().clone();
    assert!(
        log.iter().any(|line| line.contains(
            "went away before it was removed; it is where it was, and nothing of it is in the quarantine"
        )),
        "{log:?}"
    );
    assert!(!log.iter().any(|line| line.contains(" took ")), "{log:?}");
    let (mut alice, _a) = caller_from(&server, user("alice"));
    assert_eq!(alice.quarantine_list().unwrap().0, []);
    // Her room is given back: the next taking of hers goes.
    go_on.send(()).unwrap();
    take(&mut alice, &path);
}

#[test]
fn a_caller_that_goes_away_after_it_was_told_of_the_removal_has_a_file_that_is_taken() {
    let scene = Scene::new();
    let (server, log) = service(&scene, config(), |server| server);
    let path = scene.file("taken.bin", &fixture(2, 5_000));
    let (stream, at_the_service) = connection_from(&server, user("alice"));
    let mut raw = greeted(stream);
    raw.send(&ClientMessage::QuarantineAdd {
        id: 7,
        path: text(&path),
        past: Past::default(),
        note: None,
    })
    .unwrap();
    let told = raw.receive::<ServerMessage>().unwrap();
    assert!(
        matches!(told, ServerMessage::QuarantineRemoving { id: 7 }),
        "{told:?}"
    );
    // She does not wait for the answer.
    drop(raw);
    at_the_service.join().unwrap();

    // The file is taken all the same, and she finds it in the list.
    assert!(!path.exists());
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let (entries, _) = alice.quarantine_list().unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].path, text(&path));
    let log = log.lock().unwrap().clone();
    assert!(log.iter().any(|line| line.contains(" took ")), "{log:?}");
}

#[test]
fn the_message_before_the_removal_is_not_taken_by_a_real_endpoint_whose_caller_has_gone() {
    // The same as in memory, where it is the system that says whether
    // a message can still be sent: a named pipe on Windows, a socket
    // elsewhere, with the other end closed.
    let scene = Scene::new();
    let (guard, was_reached, go_on) = WaitsForTheTest::new();
    // With the service's own rights: whose rights open the file is not
    // what this is about, and a caller that connects to a pipe of the
    // tests the plain way lets the other end see who it is and no
    // more. The service takes nothing for such a caller, which the
    // first run of this test on Windows showed by never getting as
    // far as the guards.
    let config = Config {
        scans_as: ScansAs::Itself,
        ..config()
    };
    let (server, log) = service(&scene, config, |server| server.guarded_by(vec![guard]));
    let at = common::endpoint();
    let listener = warden_service::Listener::bind(&at.endpoint).unwrap();
    let stopper = warden_service::Stopper::new(&server, &at.endpoint);
    let serving = {
        let server = Arc::clone(&server);
        std::thread::spawn(move || warden_service::serve(&server, &listener))
    };

    let path = scene.file("large.bin", &fixture(3, 200_000));
    let mut raw = greeted(at.endpoint.connect().unwrap());
    // Asked until the taking has got as far as the guards. A file that
    // was written a moment ago can be held by a resident antivirus,
    // and the service does not wait for that: it answers, and the
    // answer is read here, so that what stops the test is what the
    // service said.
    let started = std::time::Instant::now();
    loop {
        raw.send(&ClientMessage::QuarantineAdd {
            id: 7,
            path: text(&path),
            past: Past::default(),
            note: None,
        })
        .unwrap();
        if was_reached.recv_timeout(Duration::from_secs(5)).is_ok() {
            break;
        }
        let answer = raw.receive::<ServerMessage>().unwrap();
        assert!(
            matches!(
                &answer,
                ServerMessage::Error {
                    code: ErrorCode::InUse,
                    ..
                }
            ) && started.elapsed() < PATIENCE,
            "the taking did not get as far as the guards: {answer:?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    drop(raw);
    go_on.send(()).unwrap();

    // The service says in its log what became of the request.
    let started = std::time::Instant::now();
    let said = loop {
        let lines = log.lock().unwrap().clone();
        if lines
            .iter()
            .any(|line| line.contains("went away before it was removed") || line.contains(" took "))
        {
            break lines;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the service said nothing about the taking: {lines:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        said.iter()
            .any(|line| line.contains("went away before it was removed")),
        "{said:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), fixture(3, 200_000));
    scene.the_store_holds_nothing();

    stopper.stop();
    serving.join().unwrap().unwrap();
}

#[test]
fn the_disk_of_the_machine_says_how_much_room_it_has() {
    // The services of these tests ask a stand-in, so that a machine
    // with a full disk fails no test that is about something else.
    // This asks the disk itself, by the means of the system that the
    // tests run on, as a service does.
    let scene = Scene::new();
    let room = quarantine::OfTheDisk.room_of(&scene.state()).unwrap();
    assert!(room.total > 0, "{room:?}");
    assert!(room.free <= room.total, "{room:?}");
    assert!(
        quarantine::OfTheDisk
            .room_of(&scene.root.join("nothing"))
            .is_err()
    );
}

#[test]
fn a_service_that_keeps_nothing_keeps_no_quarantine_and_says_so() {
    let server = common::server(scanner(), config());
    let (dir, root) = folder();
    let path = root.join("kept.bin");
    fs::write(&path, b"content").unwrap();
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let said = "this service keeps no state, and so no quarantine: it was started without a folder for that";
    assert_eq!(
        refused(asked(&mut alice, &path, Past::default(), None)),
        (ErrorCode::Unavailable, said.to_owned())
    );
    assert_eq!(
        refused(alice.quarantine_list()),
        (ErrorCode::Unavailable, said.to_owned())
    );
    assert_eq!(
        refused(alice.quarantine_info("0123".to_owned())),
        (ErrorCode::Unavailable, said.to_owned())
    );
    assert!(path.exists());
    drop(dir);
}

#[test]
fn a_store_that_another_program_holds_is_not_waited_for_and_the_service_says_what_is_so() {
    let scene = Scene::new();
    let (first, _log) = service(&scene, config(), |server| server);
    // A second service on the same folder: it starts, without its
    // quarantine, and says so to everybody.
    let (second, log) = service(&scene, config(), |server| server);
    let log = log.lock().unwrap().clone();
    assert!(
        log.iter().any(|line| line.starts_with(
            "quarantine: it could not be opened, and nothing is taken until the service has started with one that can:"
        ) && line.ends_with("is held by another program at this moment")),
        "{log:?}"
    );
    let path = scene.file("kept.bin", b"content");
    let (mut alice, _a) = caller_from(&second, user("alice"));
    let (code, why) = refused(asked(&mut alice, &path, Past::default(), None));
    assert_eq!(code, ErrorCode::Unavailable);
    assert!(
        why.starts_with("the quarantine could not be opened when the service started: ")
            && why.ends_with("is held by another program at this moment"),
        "{why}"
    );
    assert!(path.exists());
    let status = alice.status().unwrap();
    assert!(
        status
            .notes
            .iter()
            .any(|note| note
                .starts_with("the quarantine could not be opened when the service started")),
        "{:?}",
        status.notes
    );
    // The first one has it, and takes the file.
    let (mut alice, _a) = caller_from(&first, user("alice"));
    take(&mut alice, &path);
}

/// A file as the store is handed one, with the service's record of who
/// asked: for a test that puts something into the store before the
/// service starts.
fn handed_as<'a>(open: &'a mut File, path: &Path, who: Option<(&str, bool)>) -> Handed<'a> {
    let kept = KeptWith::of_open(open, None).unwrap();
    let records = who
        .map(|(user, administers)| {
            let asked = Asked {
                layout: ASKED_LAYOUT,
                user: user.to_owned(),
                administrator: administers,
                administers,
                named: text(path),
                place: warden_service::places::of_this_computer()
                    .place_of(open)
                    .unwrap(),
                written: text(path),
                other_names: 0,
                notes: Vec::new(),
            };
            vec![(ASKED.to_owned(), serde_json::to_vec(&asked).unwrap())]
        })
        .unwrap_or_default();
    Handed {
        content: open,
        path: path.to_path_buf(),
        times: kept.times,
        unix: kept.unix,
        windows: kept.windows,
        reason: Reason::default(),
        looked_at: None,
        at_most: None,
        records,
    }
}

#[test]
fn what_a_cut_left_is_settled_inside_the_store_and_the_entry_says_that_the_file_may_still_be_there()
{
    let scene = Scene::new();
    let cut = scene.file("cut.bin", &fixture(1, 8_000));
    let early = scene.file("early.bin", &fixture(2, 8_000));
    let nobodys = scene.file("nobodys.bin", &fixture(3, 8_000));
    let first = scene.file("first.bin", &fixture(4, 8_000));
    {
        // What a service that was cut off leaves: one taking of
        // alice's after its copy had its name, one whose copy was
        // whole and had not got its name yet, one right after its
        // note, and an entry without the record of who asked, which a
        // service does not make.
        let (mut store, _) = Quarantine::open_keeping_to_itself(scene.store()).unwrap();
        let untouched = |_: &warden_quarantine::EntryInfo| -> Result<(), String> {
            panic!("the test cuts the taking off before the removal")
        };
        for (step, file) in [
            (Step::EntryCommitted, &cut),
            (Step::EntryWritten, &early),
            (Step::Noted, &first),
        ] {
            store.interrupt_after(step);
            let mut open = File::open(file).unwrap();
            let taken = store
                .add_handed(handed_as(&mut open, file, Some(("alice", false))), &mut {
                    untouched
                });
            assert!(
                matches!(taken, Err(QuarantineError::Interrupted(_))),
                "{taken:?}"
            );
        }
    }
    {
        let (store, _) = Quarantine::open_keeping_to_itself(scene.store()).unwrap();
        let mut open = File::open(&nobodys).unwrap();
        store
            .add_handed(handed_as(&mut open, &nobodys, None), &mut |_| Ok(()))
            .unwrap();
    }

    let (server, log) = service(&scene, config(), |server| server);
    // Nothing outside of the store was touched: all four files are
    // where they were, whole.
    assert_eq!(fs::read(&cut).unwrap(), fixture(1, 8_000));
    assert_eq!(fs::read(&early).unwrap(), fixture(2, 8_000));
    assert_eq!(fs::read(&nobodys).unwrap(), fixture(3, 8_000));
    assert_eq!(fs::read(&first).unwrap(), fixture(4, 8_000));
    // The log says what was found. The second opening above settled
    // what was cut off, so the service finds the entries as they are:
    // the two whose copies were whole, each with its mark, the one
    // that is nobody's, and nothing of the taking that had only its
    // note.
    let log = log.lock().unwrap().clone();
    assert!(
        log.iter().any(|line| line.starts_with("quarantine: entry ")
            && line
                .ends_with(": it has no record of who asked; it is shown to administrators only")),
        "{log:?}"
    );
    assert!(
        log.iter()
            .any(|line| line == "quarantine: the quarantine has 3 entries"),
        "{log:?}"
    );

    // She is told of her two entries, each with its mark and what the
    // mark means. A whole copy is kept whether it had its name or not:
    // whether its file is still at its place is not known to a store
    // that does not go and look.
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let (entries, notes) = alice.quarantine_list().unwrap();
    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(entries.len(), 2, "{entries:?}");
    let mut paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    paths.sort_unstable();
    let mut expected = [text(&cut), text(&early)];
    expected.sort_unstable();
    assert_eq!(paths, expected);
    for entry in &entries {
        assert!(entry.cut_off, "{entry:?}");
        assert_eq!(
            entry.notes,
            [
                "the taking was cut off after the copy was safe: the file may still be at its place, which the service does not go and look at"
            ]
        );
    }
    // Nobody but an administrator is told of the entry that is
    // nobody's, and an administrator is told what is so about it.
    let (mut bob, _b) = caller_from(&server, user("bob"));
    assert_eq!(bob.quarantine_list().unwrap().0, []);
    let (mut root, _r) = caller_from(&server, administrator("root"));
    let (entries, notes) = root.quarantine_list().unwrap();
    assert_eq!(entries.len(), 3, "{entries:?}");
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].ends_with(": it has no record of who asked; it is shown to administrators only"),
        "{notes:?}"
    );
    let of_nobody = entries
        .iter()
        .find(|entry| entry.path == text(&nobodys))
        .unwrap();
    assert_eq!(of_nobody.asked_by, None);
    assert!(!of_nobody.cut_off);
}

#[test]
fn the_entries_are_there_after_the_service_was_stopped_and_started_and_count_as_before() {
    let scene = Scene::new();
    let limits = Limits {
        entries_of_one_user: 2,
        ..Limits::default()
    };
    let with_limits = Config {
        quarantine: limits,
        ..config()
    };
    let (first, second) = {
        let (server, _log) = service(&scene, with_limits, |server| server);
        let (mut alice, at_the_service) = caller_from(&server, user("alice"));
        let first = take(&mut alice, &scene.file("1.bin", &fixture(1, 1_000)));
        let second = take(&mut alice, &scene.file("2.bin", &fixture(2, 2_000)));
        drop(alice);
        at_the_service.join().unwrap();
        (first, second)
    };

    let (server, log) = service(&scene, with_limits, |server| server);
    assert_eq!(
        *log.lock().unwrap(),
        ["quarantine: the quarantine has 2 entries"]
    );
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let (entries, notes) = alice.quarantine_list().unwrap();
    assert_eq!(entries, [first, second]);
    assert_eq!(notes, Vec::<String>::new());
    // Her two places are taken, as they were.
    let third = scene.file("3.bin", b"content");
    let (code, why) = refused(asked(&mut alice, &third, Past::default(), None));
    assert_eq!(code, ErrorCode::OverALimit);
    assert!(why.contains("this user has 2 entries"), "{why}");
    assert!(third.exists());
}

#[test]
fn a_long_list_goes_out_in_parts_and_keeps_its_order() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut root, _r) = caller_from(&server, administrator("root"));
    // Files with long paths, so that not many entries fill a part: an
    // entry says what its file was called, and to an administrator
    // where it really was.
    let mut deep = scene.root.join("files");
    let room = 1_500_usize.saturating_sub(text(&deep).len());
    for _ in 0..room / 120 {
        deep = deep.join("d".repeat(119));
        fs::create_dir(&deep).unwrap();
    }
    let mut taken = Vec::new();
    for number in 0..200_u32 {
        let path = deep.join(format!("{number:03}.bin"));
        fs::write(&path, fixture(number, 32)).unwrap();
        taken.push(take(&mut root, &path).entry);
    }

    // The answer, message by message.
    let (stream, _c) = connection_from(&server, administrator("root"));
    let mut raw = Connection::new(stream);
    raw.send(&ClientMessage::Hello {
        protocol: PROTOCOL,
        client: "test".to_owned(),
    })
    .unwrap();
    assert!(matches!(
        raw.receive::<ServerMessage>().unwrap(),
        ServerMessage::Hello { .. }
    ));
    raw.send(&ClientMessage::QuarantineList { id: 7 }).unwrap();
    let mut parts = Vec::new();
    let said_at_the_end = loop {
        match raw.receive::<ServerMessage>().unwrap() {
            ServerMessage::QuarantinePart { id: 7, entries } => {
                let bytes = serde_json::to_vec(&entries).unwrap().len();
                assert!(bytes <= warden_ipc::PART_BYTES + 4_096, "{bytes}");
                assert!(!entries.is_empty());
                parts.push(entries);
            }
            ServerMessage::QuarantineList {
                id: 7,
                entries,
                notes,
            } => break (entries, notes),
            other => panic!("{other:?}"),
        }
    };
    assert!(parts.len() >= 2, "one part of {} entries", parts[0].len());
    assert_eq!(said_at_the_end, (200, Vec::new()));
    let in_order: Vec<String> = parts
        .into_iter()
        .flatten()
        .map(|entry| entry.entry)
        .collect();
    assert_eq!(in_order, taken);
    // And the caller's half puts them together again.
    let (entries, _) = root.quarantine_list().unwrap();
    assert_eq!(ids(&entries), taken);
}
