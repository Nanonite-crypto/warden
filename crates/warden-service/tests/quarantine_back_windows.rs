//! The way back out of the service's quarantine, as Windows does it:
//! what Windows keeps with a file comes back with it, a junction where
//! a folder was ends the way, a folder that is held for a file cannot
//! be taken away meanwhile, and a file takes the place of a file and
//! of nothing else.
//!
//! The service runs in the test's own process, with the rights of
//! whoever runs the tests, and its callers are stand-ins. What these
//! tests are about is what Windows does with the calls, and each says
//! what it saw in a line that begins with `BACK`: the documents quote
//! those lines. The installed service, with a second user who swaps a
//! folder for a junction, is in `installed_quarantine`.
//!
//! Nothing here is malware. The files are harmless bytes.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs::{self, File, FileTimes};
use std::os::windows::fs::{FileTimesExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use warden_engine::places::Place;
use warden_ipc::{Client, ErrorCode, Past, memory};
use warden_quarantine::KeptWith;
use warden_service::Server;
use warden_service::quarantine::{self, At, NotMade};

use common::media::{Disk, may_be_changed, tool};
use common::second::{ADMINISTRATORS, THE_SYSTEM, USERS, icacls};
use common::taking::{Scene, asked, config, hex, refused, service};
use common::{Counted, Lends, administrator, caller_from, caller_lending, fixture, text};

/// One line of what a test saw, for the documents.
fn say(what: &str) {
    println!("BACK {what}");
}

/// A caller with an administrator's rights.
fn root(server: &Arc<Server>) -> Client<memory::Stream> {
    caller_from(server, administrator("root")).0
}

/// Where a folder really is.
fn place_of(folder: &Path) -> Place {
    warden_service::places::of_this_computer()
        .place_of(&warden_service::places::open_to_ask(folder).unwrap())
        .unwrap()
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

/// What Windows keeps with the file at `path`, asked of the file open,
/// and the mark of the internet read from its stream.
fn kept_with(path: &Path) -> (KeptWith, Option<Vec<u8>>) {
    let mark = fs::read(format!("{}:Zone.Identifier", text(path))).ok();
    // To be asked, and to read who may do what with it: a read-only
    // file is opened for no more.
    let open = File::options().read(true).open(path).unwrap();
    (KeptWith::of_open(&open, mark.as_deref()).unwrap(), mark)
}

/// The number that Windows gives an error.
fn number(error: &std::io::Error) -> String {
    error
        .raw_os_error()
        .map_or_else(|| error.to_string(), |code| format!("error {code}"))
}

#[test]
fn what_windows_kept_with_a_file_comes_back_with_it() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let rights = Counted::new();
    let (mut root, _r) =
        caller_lending(&server, administrator("root"), Lends::These(rights.clone()));

    // A file with everything that Windows keeps beside a content: the
    // mark of the internet in its stream, access rights of its own and
    // none from its folder, times of long ago, and the marks for
    // hidden and read-only.
    let content = fixture(1, 300_000);
    let path = scene.file("dressed.bin", &content);
    let mark = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/x\r\n";
    fs::write(format!("{}:Zone.Identifier", text(&path)), mark).unwrap();
    icacls(
        &path,
        &[
            "/inheritance:r",
            "/grant",
            &format!("{ADMINISTRATORS}:F"),
            "/grant",
            &format!("{THE_SYSTEM}:F"),
            "/grant",
            &format!("{USERS}:R"),
        ],
    );
    let made = SystemTime::UNIX_EPOCH + Duration::from_secs(1_400_000_000);
    let written = SystemTime::UNIX_EPOCH + Duration::from_secs(1_500_000_000);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(
            FileTimes::new()
                .set_created(made)
                .set_modified(written)
                .set_accessed(written),
        )
        .unwrap();
    let (marked, said) = tool("attrib", &["+h", "+r", &text(&path)]);
    assert!(marked, "{said}");
    let (before, _) = kept_with(&path);
    let before_windows = before.windows.clone().unwrap();
    assert_eq!(before_windows.attributes & 0x3, 0x3, "hidden and read-only");

    let entry = asked(&mut root, &path, Past::default(), None)
        .unwrap()
        .entry;
    assert!(!path.exists());
    let on = rights.taken();
    let back = root
        .quarantine_restore(entry.entry.clone(), None, false)
        .unwrap();
    let openings = rights.taken() - on;
    say(&format!(
        "a file with a mark of the internet, access rights of its own, old times, hidden and \
         read-only: put back with {openings} takings-on of the caller's rights; notes: {:?}",
        back.notes
    ));
    assert_eq!(back.path, text(&path));
    assert_eq!(back.notes, Vec::<String>::new());

    // All of it is back.
    assert_eq!(fs::read(&path).unwrap(), content);
    assert_eq!(names_in(path.parent().unwrap()), ["dressed.bin"]);
    let (after, mark_now) = kept_with(&path);
    let after_windows = after.windows.clone().unwrap();
    let about = fs::metadata(&path).unwrap();
    say(&format!(
        "what came back with it: attributes {:#x} (were {:#x}); the mark of the internet, {} \
         bytes; the access rights as they were: {}; made and last written when it was: {}",
        after_windows.attributes,
        before_windows.attributes,
        mark_now.as_ref().map_or(0, Vec::len),
        after_windows.security_descriptor == before_windows.security_descriptor,
        about.created().unwrap() == made && about.modified().unwrap() == written,
    ));
    assert_eq!(mark_now.as_deref(), Some(&mark[..]));
    assert_eq!(after_windows.zone_identifier, Some(hex(mark)));
    assert_eq!(
        after_windows.attributes & 0x27,
        before_windows.attributes & 0x27,
        "read-only, hidden, system and archive"
    );
    assert_eq!(
        after_windows.security_descriptor,
        before_windows.security_descriptor
    );
    assert_eq!(about.created().unwrap(), made);
    assert_eq!(about.modified().unwrap(), written);
    assert_eq!(about.file_attributes() & 0x3, 0x3);
    scene.the_store_holds_nothing();
    assert!(!common::rights_are_on());
}

#[test]
fn a_junction_where_a_folder_was_ends_the_way_and_nothing_is_made_behind_it() {
    let scene = Scene::new();
    let (server, log) = service(&scene, config(), |server| server);
    let mut root = root(&server);
    let below = scene.root.join("files").join("one").join("two");
    fs::create_dir_all(&below).unwrap();
    let content = fixture(2, 3_000);
    let path = below.join("x.bin");
    fs::write(&path, &content).unwrap();
    let entry = asked(&mut root, &path, Past::default(), None)
        .unwrap()
        .entry;

    // Somebody puts a junction where the last folder was: to a folder
    // of another name, and nothing in it.
    let behind = scene.root.join("behind");
    fs::create_dir_all(behind.join("two")).unwrap();
    fs::remove_dir(&below).unwrap();
    let (made, said) = tool(
        "cmd",
        &[
            "/c",
            "mklink",
            "/J",
            &text(&below),
            &text(&behind.join("two")),
        ],
    );
    assert!(made, "{said}");
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, false));
    say(&format!(
        "a junction where the file's folder was: {code:?}: {}",
        why.replace(&text(&scene.root), "<scene>")
            .replace(&entry.entry, "<entry>")
    ));
    assert_eq!(code, ErrorCode::ALinkOnTheWay);
    assert!(
        why.contains("a link has the name \"two\" on the way to"),
        "{why}"
    );
    // And where the folder above it was.
    fs::remove_dir(&below).unwrap();
    fs::remove_dir(below.parent().unwrap()).unwrap();
    let (made, said) = tool(
        "cmd",
        &[
            "/c",
            "mklink",
            "/J",
            &text(below.parent().unwrap()),
            &text(&behind),
        ],
    );
    assert!(made, "{said}");
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, true));
    say(&format!(
        "a junction where the folder above it was: {code:?}: {}",
        why.replace(&text(&scene.root), "<scene>")
            .replace(&entry.entry, "<entry>")
    ));
    assert_eq!(code, ErrorCode::ALinkOnTheWay);
    assert!(
        why.contains("a link has the name \"one\" on the way to"),
        "{why}"
    );
    // Nothing was made behind either, and the entry is whole.
    assert_eq!(names_in(&behind.join("two")), Vec::<String>::new());
    assert_eq!(names_in(&behind), ["two"]);
    scene.the_store_holds_nothing_but(1);
    // And the service's log has both.
    let said = log.lock().unwrap().clone();
    assert_eq!(
        said.iter()
            .filter(|line| line.contains(" and it was not: a link has the name "))
            .count(),
        2,
        "{said:?}"
    );

    // By a path that the administrator names, the junction is the
    // administrator's own word: the file goes to where the folder
    // really is, and the answer says where that is.
    let back = root
        .quarantine_restore(entry.entry.clone(), Some(text(&path)), false)
        .unwrap();
    say(&format!(
        "the same place named with --to, through the junction: put back at {}",
        back.path.replace(&text(&scene.root), "<scene>")
    ));
    assert_eq!(back.path, text(&behind.join("two").join("x.bin")));
    assert_eq!(fs::read(behind.join("two").join("x.bin")).unwrap(), content);
    scene.the_store_holds_nothing();
}

#[test]
fn a_folder_that_is_held_for_a_file_stays_where_it_is_until_it_is_let_go() {
    // What the way back rests on, asked of Windows with the service's
    // own calls: while the folder that a file goes into is held, it
    // cannot be renamed or removed, and neither can a folder above it.
    let scene = Scene::new();
    let above = scene.root.join("files").join("above");
    let folder = above.join("held");
    fs::create_dir_all(&folder).unwrap();
    let place = place_of(&folder);
    let returns = quarantine::returns_of_this_computer();

    let held = returns.open(&place, None).unwrap();
    assert_eq!(held.place().unwrap(), place);
    let renamed = fs::rename(&folder, above.join("renamed"));
    let removed = fs::remove_dir(&folder);
    let above_renamed = fs::rename(&above, scene.root.join("files").join("above-renamed"));
    say(&format!(
        "while a folder is held for a file: renaming it: {}; removing it, empty: {}; renaming \
         the folder above it: {}",
        renamed.as_ref().map_or_else(
            |error| format!("refused, {}", number(error)),
            |()| "goes".to_owned()
        ),
        removed.as_ref().map_or_else(
            |error| format!("refused, {}", number(error)),
            |()| "goes".to_owned()
        ),
        above_renamed.as_ref().map_or_else(
            |error| format!("refused, {}", number(error)),
            |()| "goes".to_owned()
        ),
    ));
    assert!(renamed.is_err() && removed.is_err() && above_renamed.is_err());
    // A second holding of the same folder goes beside the first, and a
    // look too: neither asks for more than the first shares.
    let again = returns.open(&place, None);
    let looked = returns.look(&place, "nothing", None);
    say(&format!(
        "a second holding of the same folder beside the first: {}; a look into it: {}",
        if again.is_ok() { "goes" } else { "refused" },
        looked
            .as_ref()
            .map_or_else(|no_way| format!("{no_way:?}"), |at| format!("{at:?}"))
    ));
    assert!(again.is_ok());
    assert_eq!(looked.unwrap(), At::Nothing);
    drop(again);

    // A file made in it holds it too, by itself.
    let info = an_entry(&scene);
    let mut made = held.make(".warden-restore-test", &info).unwrap();
    assert!(matches!(
        held.make(".warden-restore-test", &info),
        Err(NotMade::Taken)
    ));
    made.discard().unwrap();
    drop(made);
    assert_eq!(names_in(&folder), Vec::<String>::new());

    // Let go, it is a folder like any other.
    drop(held);
    let renamed = fs::rename(&folder, above.join("renamed"));
    say(&format!(
        "the same once it is let go: {}",
        renamed.as_ref().map_or_else(
            |error| format!("refused, {}", number(error)),
            |()| "goes".to_owned()
        )
    ));
    renamed.unwrap();
    // The way to where it was ends at its name now.
    assert!(matches!(
        returns.open(&place, None),
        Err(quarantine::NoWay::NotThere(name)) if name == "held"
    ));
}

/// The record of a file of this computer, as an entry has one.
fn an_entry(scene: &Scene) -> warden_quarantine::EntryInfo {
    let path = scene.root.join("for-a-record.bin");
    fs::write(&path, b"x").unwrap();
    let (quarantine, _) = warden_quarantine::Quarantine::open(scene.root.join("q")).unwrap();
    quarantine
        .add(&path, warden_quarantine::Reason::default())
        .unwrap()
        .info
}

#[test]
fn a_file_takes_the_place_of_a_file_and_of_nothing_else() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let mut root = root(&server);
    let content = fixture(3, 5_000);
    let path = scene.file("x.bin", &content);
    let folder = path.parent().unwrap().to_path_buf();
    let entry = asked(&mut root, &path, Past::default(), None)
        .unwrap()
        .entry;

    // A read-only file has the name, and a program holds it open so
    // that nobody may remove it: the putting back is refused, and the
    // file keeps its mark.
    fs::write(&path, b"another file").unwrap();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&path, permissions).unwrap();
    let holder = File::options()
        .read(true)
        .share_mode(1)
        .open(&path)
        .unwrap();
    let (code, why) = refused(root.quarantine_restore(entry.entry.clone(), None, true));
    say(&format!(
        "in the place of a read-only file that a program holds open: {code:?}: {}",
        why.replace(&text(&scene.root), "<scene>")
            .replace(&entry.entry, "<entry>")
    ));
    assert!(
        matches!(code, ErrorCode::NotPutBack | ErrorCode::NotWithTheseRights),
        "{code:?}: {why}"
    );
    drop(holder);
    assert_eq!(fs::read(&path).unwrap(), b"another file");
    assert!(
        fs::metadata(&path).unwrap().permissions().readonly(),
        "the mark is back"
    );
    assert_eq!(names_in(&folder), ["x.bin"]);
    scene.the_store_holds_nothing_but(1);

    // The file goes: its read-only mark keeps it, so that is taken
    // off first.
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    fs::set_permissions(&path, permissions).unwrap();
    fs::remove_file(&path).unwrap();

    // A symbolic link has the name. It takes a right that not every
    // user has: where this one has not, that part is said and left.
    let target = scene.root.join("the-links-target.bin");
    fs::write(&target, b"not to be touched").unwrap();
    match std::os::windows::fs::symlink_file(&target, &path) {
        Ok(()) => {
            for overwrite in [false, true] {
                let (code, why) =
                    refused(root.quarantine_restore(entry.entry.clone(), None, overwrite));
                assert_eq!(code, ErrorCode::SomethingThere, "{why}");
                assert!(why.contains("there is a link at"), "{why}");
            }
            say("a symbolic link at the place, with and without --overwrite: SomethingThere");
            assert!(path.is_symlink());
            assert_eq!(fs::read(&target).unwrap(), b"not to be touched");
            fs::remove_file(&path).unwrap();
        }
        Err(error) => say(&format!(
            "a symbolic link at the place: not tried, this user may not make one ({error})"
        )),
    }

    // The same asked of Windows itself, below the service's look: a
    // file that is made in the folder is given the name of a folder,
    // of a junction, and of a read-only file, with the word to
    // replace.
    let place = place_of(&folder);
    let held = quarantine::returns_of_this_computer()
        .open(&place, None)
        .unwrap();
    let info = an_entry(&scene);
    fs::create_dir(folder.join("a-folder")).unwrap();
    let (made, said) = tool(
        "cmd",
        &[
            "/c",
            "mklink",
            "/J",
            &text(&folder.join("a-junction")),
            &text(&scene.root.join("state")),
        ],
    );
    assert!(made, "{said}");
    fs::write(folder.join("read-only.bin"), b"old").unwrap();
    let mut permissions = fs::metadata(folder.join("read-only.bin"))
        .unwrap()
        .permissions();
    permissions.set_readonly(true);
    fs::set_permissions(folder.join("read-only.bin"), permissions).unwrap();
    let mut file = held.make(".warden-restore-test", &info).unwrap();
    std::io::Write::write_all(file.content(), b"new").unwrap();
    file.dress(&info).unwrap();
    let over_a_folder = file.name("a-folder", true);
    let over_a_junction = file.name("a-junction", true);
    let beside = file.name("read-only.bin", false);
    let over_a_file = file.name("read-only.bin", true);
    let words = |outcome: &Result<(), NotMade>| match outcome {
        Ok(()) => "goes".to_owned(),
        Err(not_made) => format!("{not_made:?}"),
    };
    say(&format!(
        "a made file given a name with the word to replace: a folder's: {}; a junction's: {}; \
         a read-only file's without the word: {}; and with it: {}",
        words(&over_a_folder),
        words(&over_a_junction),
        words(&beside),
        words(&over_a_file)
    ));
    assert!(matches!(over_a_folder, Err(NotMade::Taken)));
    assert!(matches!(over_a_junction, Err(NotMade::Taken)));
    assert!(matches!(beside, Err(NotMade::Taken)));
    over_a_file.unwrap();
    let (_, through) = file.seal(&info);
    through.unwrap();
    drop(file);
    drop(held);
    assert_eq!(fs::read(folder.join("read-only.bin")).unwrap(), b"new");
    assert!(folder.join("a-folder").is_dir());
    assert!(scene.root.join("state").join("quarantine").is_dir());
    assert_eq!(
        names_in(&folder),
        ["a-folder", "a-junction", "read-only.bin"]
    );

    // And through the service, in the place of a plain file.
    fs::write(&path, b"another file").unwrap();
    let back = root
        .quarantine_restore(entry.entry.clone(), None, true)
        .unwrap();
    assert!(back.replaced);
    assert_eq!(fs::read(&path).unwrap(), content);
    scene.the_store_holds_nothing();
}

#[test]
fn on_the_file_systems_of_a_stick_a_file_comes_back_with_what_they_keep() {
    if !may_be_changed() {
        println!(
            "not run: this test has Windows make disks, and does so only where \
             WARDEN_DISK_TESTS says that the machine may be changed"
        );
        return;
    }
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let mut root = root(&server);

    for file_system in ["fat32", "exfat"] {
        let mut disk = Disk::make(&scene.root, file_system);
        let top = disk.top();

        // A file at the top of the stick: taken, and put back to the
        // top of its volume, which is a folder without a name.
        let content = fixture(4, 40_000);
        let plain = top.join("plain.bin");
        fs::write(&plain, &content).unwrap();
        let entry = asked(&mut root, &plain, Past::default(), None)
            .unwrap()
            .entry;
        assert!(!plain.exists());
        let back = root
            .quarantine_restore(entry.entry.clone(), None, false)
            .unwrap();
        say(&format!(
            "[{file_system}] a file at the top of the volume: put back; notes: {:?}",
            back.notes
        ));
        assert_eq!(back.path, text(&plain));
        assert_eq!(fs::read(&plain).unwrap(), content);
        assert_eq!(
            names_in(&top)
                .iter()
                .filter(|name| *name == "plain.bin")
                .count(),
            1
        );
        assert!(
            !names_in(&top)
                .iter()
                .any(|name| name.starts_with(".warden-restore-")),
            "{:?}",
            names_in(&top)
        );

        // A file from the disk of Windows, with a mark of the internet
        // and access rights, sent to a folder on the stick: it comes,
        // and the notes say what the stick does not keep.
        let dressed = scene.file(&format!("dressed-{file_system}.bin"), &content);
        fs::write(
            format!("{}:Zone.Identifier", text(&dressed)),
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
        )
        .unwrap();
        let entry = asked(&mut root, &dressed, Past::default(), None)
            .unwrap()
            .entry;
        fs::create_dir(top.join("a folder")).unwrap();
        let to = top.join("a folder").join("from the disk.bin");
        let back = root
            .quarantine_restore(entry.entry.clone(), Some(text(&to)), false)
            .unwrap();
        say(&format!(
            "[{file_system}] a file from the disk of Windows, with a mark of the internet, put \
             back into a folder of the stick; notes: {:?}",
            back.notes
        ));
        assert_eq!(fs::read(&to).unwrap(), content);
        assert!(
            back.notes
                .iter()
                .any(|note| note.contains("came from the internet could not be put back")),
            "{:?}",
            back.notes
        );

        // And in the place of a read-only file there, with the word.
        let mut permissions = fs::metadata(&to).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&to, permissions).unwrap();
        let again = scene.file(&format!("again-{file_system}.bin"), b"the newer one");
        let entry = asked(&mut root, &again, Past::default(), None)
            .unwrap()
            .entry;
        let (code, _) =
            refused(root.quarantine_restore(entry.entry.clone(), Some(text(&to)), false));
        assert_eq!(code, ErrorCode::SomethingThere);
        let back = root
            .quarantine_restore(entry.entry.clone(), Some(text(&to)), true)
            .unwrap();
        say(&format!(
            "[{file_system}] in the place of a read-only file on the stick, with --overwrite: \
             put back; replaced: {}",
            back.replaced
        ));
        assert!(back.replaced);
        assert_eq!(fs::read(&to).unwrap(), b"the newer one");

        if let Err(why) = disk.take_away() {
            panic!("the disk with {file_system} stays: {why}");
        }
    }
    scene.the_store_holds_nothing();
}
