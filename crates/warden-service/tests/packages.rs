//! The way to a file's package by where the open file is.
//!
//! A scan that the service makes with its own rights goes by no name,
//! so the check of who signed a file cannot find a file's package by
//! the folders above the file's path. The service has another way,
//! `packages::ByWhereItIs`: the open file is asked where it is, the
//! folders on that way are opened from the top of its volume, and the
//! two files of a package are asked for by their names from the file's
//! own folder upwards.
//!
//! Here the search is held against folders that the tests make, with
//! the computer's own answers: which folder is the package, what stands
//! under one of the two names and what the search does then, how many
//! folders it asks, and what it writes to a log. Where the computer
//! cannot be made to give an answer, a stand-in gives it: a name that
//! is refused, one that is held, and a file that is said to be where it
//! is not. And one scan with the program's own rights shows the whole
//! of it, with a stand-in for what Windows says of a signature.
//!
//! Nothing here is malware: see `common`.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{Asked, GivesWay, PUBLISHED, folder};
use warden_engine::{CancelToken, NoObserver, ScanOptions, Scanner, Start, TrustAnswer, Whose};
use warden_service::packages::ByWhereItIs;
use warden_service::places::{DEEPEST, Place, System, of_this_computer, open_to_ask};
use warden_trust::package::{BLOCK_MAP_FILE, ByPlace, FOLDERS_ASKED, SIGNATURE_FILE, Sought};

/// What a search came to, in words. For a package: where it is, the
/// name of the file in it, and what the two files hold that were handed
/// over, read through what was handed over.
fn in_words(sought: Sought) -> String {
    match sought {
        Sought::NoPackage => "no package".to_owned(),
        Sought::Ended(why) => format!("ended: {why}"),
        Sought::Package(mut reached) => {
            let (mut block_map, mut signature) = (String::new(), String::new());
            reached.block_map.read_to_string(&mut block_map).unwrap();
            reached.signature.read_to_string(&mut signature).unwrap();
            format!(
                "the package at {}, in which the file is {}; {block_map}; {signature}",
                reached.place, reached.name
            )
        }
    }
}

/// The search for the package of the file at `path`, which is opened
/// here as a scan has a file: open, by whatever way.
fn sought(system: &Arc<dyn System>, path: &Path) -> String {
    in_words(ByWhereItIs::new(system.clone()).package_of(&File::open(path).unwrap()))
}

/// The same with a stand-in for the system.
fn sought_asking(asked: &Arc<Asked>, path: &Path) -> String {
    let system: Arc<dyn System> = asked.clone();
    sought(&system, path)
}

/// Puts the two files of a package into `folder`, each with a text
/// that says whose it is. Nothing in them is what a package's files
/// hold: the search hands them over and does not read them.
fn make_a_package_of(folder: &Path, called: &str) {
    fs::write(
        folder.join(BLOCK_MAP_FILE),
        format!("the block map of {called}"),
    )
    .unwrap();
    fs::write(
        folder.join(SIGNATURE_FILE),
        format!("the signature of {called}"),
    )
    .unwrap();
}

/// What a search says that came to the package in `folder`, made by
/// [`make_a_package_of`] as `called`, for a file that is `name` in it.
fn the_package(folder: &Path, called: &str, name: &str) -> String {
    let computer = of_this_computer();
    let place = computer.place_of(&open_to_ask(folder).unwrap()).unwrap();
    format!(
        "the package at {}, in which the file is {name}; the block map of {called}; the \
         signature of {called}",
        computer.written(&place)
    )
}

/// A file with something in it at `path`, in folders that are made for
/// it.
fn a_file(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, b"something").unwrap();
}

/// Where the file or folder at `path` really is.
fn place_at(path: &Path) -> Place {
    let computer = of_this_computer();
    if path.is_dir() {
        computer.place_of(&open_to_ask(path).unwrap()).unwrap()
    } else {
        computer.place_of(&File::open(path).unwrap()).unwrap()
    }
}

/// A link at `at` that leads to the folder `to`: a symbolic link where
/// anybody may make one, and on Windows a junction, which takes no
/// right that a user lacks.
fn a_link_to_a_folder(at: &Path, to: &Path) {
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

/// What the search stands on: every folder on the way to a place, open,
/// from the top of the volume down, each the folder that it should be.
#[test]
fn every_folder_on_the_way_to_a_place_is_opened_from_the_top_of_its_volume() {
    let (_keep, dir) = folder();
    let deep = dir.join("a").join("b").join("c");
    fs::create_dir_all(&deep).unwrap();
    let computer = of_this_computer();
    let place = place_at(&deep);

    let way = computer.open_the_way(&place).unwrap();
    assert_eq!(way.len(), place.names.len() + 1);
    for (names, folder) in way.iter().enumerate() {
        assert_eq!(
            computer.place_of(folder).unwrap(),
            Place {
                volume: place.volume.clone(),
                names: place.names[..names].to_vec(),
            },
            "the folder that is {names} names below the top"
        );
    }
    // The last is the folder at the place itself, and no other that
    // has its names: by the number that it has for as long as it is
    // that folder.
    assert_eq!(
        computer.number_of(&way[way.len() - 1]).unwrap(),
        computer.number_of(&open_to_ask(&deep).unwrap()).unwrap()
    );
    // The top of a volume is a way of one folder.
    let top = Place {
        volume: place.volume.clone(),
        names: Vec::new(),
    };
    assert_eq!(computer.open_the_way(&top).unwrap().len(), 1);
}

#[test]
fn the_nearest_folder_above_a_file_that_has_both_files_is_its_package() {
    let (_keep, dir) = folder();
    let asked = Asked::new();
    asked.asked_for_as_files();

    // A file in no package: every folder above it is asked for the
    // first of the two names, up to the top of its volume, and none for
    // the second.
    let plain = dir.join("plain").join("deeper").join("file.bin");
    a_file(&plain);
    assert_eq!(sought_asking(&asked, &plain), "no package");
    let names = asked.asked_for_as_files();
    assert_eq!(
        names.len(),
        place_at(&plain).names.len().min(FOLDERS_ASKED),
        "{names:?}"
    );
    assert_eq!(
        (names[0].0.as_str(), names[1].0.as_str()),
        ("deeper", "plain")
    );
    assert!(
        names.iter().all(|(_, name)| name == BLOCK_MAP_FILE),
        "{names:?}"
    );

    // A folder that is called as a package's folder is and has neither
    // file: what it is called says nothing.
    let app = dir.join("Contoso.App_1.0.0.0_x64__0123456789abc");
    let two_below = app.join("bin").join("deeper").join("app.bin");
    a_file(&two_below);
    assert_eq!(sought_asking(&asked, &two_below), "no package");

    // One of the two files is no package, whichever it is. A folder
    // without the first is not asked for the second.
    fs::write(app.join(BLOCK_MAP_FILE), "a list and no signature").unwrap();
    asked.asked_for_as_files();
    assert_eq!(sought_asking(&asked, &two_below), "no package");
    let names = asked.asked_for_as_files();
    assert_eq!(
        names[..4],
        [
            ("deeper".to_owned(), BLOCK_MAP_FILE.to_owned()),
            ("bin".to_owned(), BLOCK_MAP_FILE.to_owned()),
            (
                "Contoso.App_1.0.0.0_x64__0123456789abc".to_owned(),
                BLOCK_MAP_FILE.to_owned()
            ),
            (
                "Contoso.App_1.0.0.0_x64__0123456789abc".to_owned(),
                SIGNATURE_FILE.to_owned()
            ),
        ],
        "{names:?}"
    );
    assert_eq!(
        names
            .iter()
            .filter(|(_, name)| name == SIGNATURE_FILE)
            .count(),
        1,
        "{names:?}"
    );
    fs::remove_file(app.join(BLOCK_MAP_FILE)).unwrap();
    fs::write(app.join(SIGNATURE_FILE), "a signature and no list").unwrap();
    assert_eq!(sought_asking(&asked, &two_below), "no package");
    let names = asked.asked_for_as_files();
    assert!(
        names.iter().all(|(_, name)| name == BLOCK_MAP_FILE),
        "{names:?}"
    );

    // Both: the folder is the package of every file below it, and of a
    // file beside the two. The file's name in the package is the names
    // that lead from the package's folder to it.
    make_a_package_of(&app, "the app");
    assert_eq!(
        sought_asking(&asked, &two_below),
        the_package(&app, "the app", "bin\\deeper\\app.bin")
    );
    let beside = app.join("beside.bin");
    a_file(&beside);
    assert_eq!(
        sought_asking(&asked, &beside),
        the_package(&app, "the app", "beside.bin")
    );
    // The two files themselves are files beside the two.
    assert_eq!(
        sought_asking(&asked, &app.join(BLOCK_MAP_FILE)),
        the_package(&app, "the app", BLOCK_MAP_FILE)
    );

    // Of two folders that have both, the nearer one is the package, and
    // nothing above it is asked.
    make_a_package_of(&app.join("bin"), "its folder of programs");
    asked.asked_for_as_files();
    assert_eq!(
        sought_asking(&asked, &two_below),
        the_package(
            &app.join("bin"),
            "its folder of programs",
            "deeper\\app.bin"
        )
    );
    assert_eq!(
        asked.asked_for_as_files(),
        [
            ("deeper".to_owned(), BLOCK_MAP_FILE.to_owned()),
            ("bin".to_owned(), BLOCK_MAP_FILE.to_owned()),
            ("bin".to_owned(), SIGNATURE_FILE.to_owned()),
        ]
    );
}

#[test]
fn a_folder_under_one_of_the_two_names_is_not_the_file_and_the_search_goes_on() {
    let (_keep, dir) = folder();
    let computer = of_this_computer();
    let app = dir.join("app");
    let in_programs = app.join("programs").join("app.bin");
    let in_libraries = app.join("libraries").join("app.bin");
    a_file(&in_programs);
    a_file(&in_libraries);
    make_a_package_of(&app, "the app");

    // A folder under the first name, beside a file under the second.
    fs::create_dir(app.join("programs").join(BLOCK_MAP_FILE)).unwrap();
    fs::write(
        app.join("programs").join(SIGNATURE_FILE),
        "a signature beside a folder",
    )
    .unwrap();
    assert_eq!(
        sought(&computer, &in_programs),
        the_package(&app, "the app", "programs\\app.bin")
    );

    // A file under the first name, beside a folder under the second.
    fs::write(
        app.join("libraries").join(BLOCK_MAP_FILE),
        "a list beside a folder",
    )
    .unwrap();
    fs::create_dir(app.join("libraries").join(SIGNATURE_FILE)).unwrap();
    assert_eq!(
        sought(&computer, &in_libraries),
        the_package(&app, "the app", "libraries\\app.bin")
    );

    // Nothing is gone into: a folder under one of the two names that
    // has both files in it is no package of a file beside it.
    make_a_package_of(
        &app.join("libraries").join(SIGNATURE_FILE),
        "a folder that is called as the signature is",
    );
    assert_eq!(
        sought(&computer, &in_libraries),
        the_package(&app, "the app", "libraries\\app.bin")
    );
}

/// Every link is a link on these systems, whatever it leads to, and the
/// search ends at one under either name: it does not go through the
/// link to see whether a file is behind it.
#[cfg(unix)]
#[test]
fn a_link_under_one_of_the_two_names_ends_the_search() {
    use std::os::unix::fs::symlink;

    let (_keep, dir) = folder();
    let computer = of_this_computer();
    let app = dir.join("app");
    let own = app.join("bin").join("app.bin");
    let one_below = app.join("bin").join("deeper").join("app.bin");
    let two_below = app.join("bin").join("deeper").join("still").join("app.bin");
    for file in [&own, &one_below, &two_below] {
        a_file(file);
    }
    // A package above, which the search would come to if it went on.
    make_a_package_of(&app, "the app");
    let elsewhere = dir.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    make_a_package_of(&elsewhere, "another folder");
    let link = app.join("bin").join(BLOCK_MAP_FILE);
    let is_a_link = |above: &str| {
        format!(
            "ended: {BLOCK_MAP_FILE}, {above}, is a link, and the service does not go through \
             a link to see what is behind it"
        )
    };

    // To a file, to a folder and to nothing: each ends the search, in
    // whichever folder the link is.
    for leads_to in [
        elsewhere.join(BLOCK_MAP_FILE),
        elsewhere.clone(),
        dir.join("nothing"),
    ] {
        symlink(&leads_to, &link).unwrap();
        assert_eq!(
            sought(&computer, &own),
            is_a_link("in the file's own folder"),
            "{}",
            leads_to.display()
        );
        assert_eq!(
            sought(&computer, &one_below),
            is_a_link("in the folder above the file's")
        );
        assert_eq!(
            sought(&computer, &two_below),
            is_a_link("2 folders above the file's")
        );
        fs::remove_file(&link).unwrap();
    }

    // Under the second name, beside a file under the first.
    fs::write(&link, "a list beside a link").unwrap();
    symlink(
        elsewhere.join(SIGNATURE_FILE),
        app.join("bin").join(SIGNATURE_FILE),
    )
    .unwrap();
    assert_eq!(
        sought(&computer, &own),
        format!(
            "ended: {SIGNATURE_FILE}, in the file's own folder, is a link, and the service \
             does not go through a link to see what is behind it"
        )
    );
    // Without a file under the first name the folder is no package,
    // and what stands under the second is not asked: the search goes
    // on, to the package above.
    fs::remove_file(&link).unwrap();
    assert_eq!(
        sought(&computer, &own),
        the_package(&app, "the app", "bin\\app.bin")
    );
}

/// Each folder on the way is opened to be told about it and for no
/// more. So a folder above a file that the program may pass through
/// and may not list is passed, and the package below it or above it is
/// come to. Whoever may list every folder, as the administrator of a
/// computer may, cannot make such a folder: there the test says that
/// it was not run.
#[cfg(unix)]
#[test]
fn a_folder_on_the_way_that_may_be_passed_through_and_not_listed_is_passed() {
    use std::os::unix::fs::PermissionsExt;

    let (_keep, dir) = folder();
    let computer = of_this_computer();
    let app = dir.join("app");
    let own = app.join("bin").join("deeper").join("app.bin");
    a_file(&own);
    make_a_package_of(&app, "the app");
    let expected = the_package(&app, "the app", "bin\\deeper\\app.bin");
    let open = File::open(&own).unwrap();

    // To pass through, and for nothing else: the file's own folder,
    // the package's, and the one between the two.
    let closed = [app.join("bin").join("deeper"), app.join("bin"), app.clone()];
    for folder in &closed {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o100)).unwrap();
    }
    let listed = fs::read_dir(&app).is_ok();
    let sought = in_words(ByWhereItIs::new(computer.clone()).package_of(&open));
    for folder in closed.iter().rev() {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    }
    if listed {
        println!(
            "not run: whoever runs the tests may list a folder that is closed to its owner, so \
             no folder here can be passed through and not listed"
        );
        return;
    }
    assert_eq!(sought, expected);
}

/// On Windows the rows are cut where Windows cuts them: it answers by
/// what a link was made as, and not by what it leads to. A link that
/// was made as a folder's is answered as a folder is, and the search
/// goes on past it. A link that was made as a file's is answered as a
/// link, and the search ends.
///
/// A junction takes no right that a user lacks. A symbolic link takes
/// one that only an administrator has, or a computer in the mode for
/// developers: where it is missing, that part says that it was not
/// run.
#[cfg(windows)]
#[test]
fn on_windows_a_link_made_as_a_files_ends_the_search_and_one_made_as_a_folders_does_not() {
    use std::os::windows::fs::{symlink_dir, symlink_file};

    /// What Windows says to whoever makes a symbolic link without the
    /// right to.
    const A_PRIVILEGE_IS_NOT_HELD: i32 = 1314;

    let (_keep, dir) = folder();
    let computer = of_this_computer();
    let app = dir.join("app");
    let own = app.join("bin").join("app.bin");
    a_file(&own);
    make_a_package_of(&app, "the app");
    let elsewhere = dir.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    make_a_package_of(&elsewhere, "another folder");
    let link = app.join("bin").join(BLOCK_MAP_FILE);
    let goes_on = the_package(&app, "the app", "bin\\app.bin");

    // A junction, to a folder and to nothing.
    a_link_to_a_folder(&link, &elsewhere);
    assert_eq!(sought(&computer, &own), goes_on);
    fs::remove_dir(&link).unwrap();
    let gone = dir.join("gone");
    fs::create_dir(&gone).unwrap();
    a_link_to_a_folder(&link, &gone);
    fs::remove_dir(&gone).unwrap();
    assert_eq!(sought(&computer, &own), goes_on);
    fs::remove_dir(&link).unwrap();

    // A symbolic link for a folder, to a folder and to a file.
    match symlink_dir(&elsewhere, &link) {
        Err(error) if error.raw_os_error() == Some(A_PRIVILEGE_IS_NOT_HELD) => {
            println!(
                "not run: the rows about a symbolic link. Making one takes a right that \
                 whoever runs the tests does not have: {error}"
            );
            return;
        }
        made => made.unwrap(),
    }
    assert_eq!(sought(&computer, &own), goes_on);
    fs::remove_dir(&link).unwrap();
    symlink_dir(elsewhere.join(BLOCK_MAP_FILE), &link).unwrap();
    assert_eq!(sought(&computer, &own), goes_on);
    fs::remove_dir(&link).unwrap();

    // A symbolic link for a file, to a file, to a folder and to
    // nothing: the search ends at each.
    let ends = format!(
        "ended: {BLOCK_MAP_FILE}, in the file's own folder, is a link, and the service does \
         not go through a link to see what is behind it"
    );
    for leads_to in [
        elsewhere.join(BLOCK_MAP_FILE),
        elsewhere.clone(),
        dir.join("nothing"),
    ] {
        symlink_file(&leads_to, &link).unwrap();
        assert_eq!(sought(&computer, &own), ends, "{}", leads_to.display());
        fs::remove_file(&link).unwrap();
    }

    // Under the second name, beside a file under the first.
    fs::write(&link, "a list beside a link").unwrap();
    let second = app.join("bin").join(SIGNATURE_FILE);
    symlink_file(elsewhere.join(SIGNATURE_FILE), &second).unwrap();
    assert_eq!(
        sought(&computer, &own),
        format!(
            "ended: {SIGNATURE_FILE}, in the file's own folder, is a link, and the service \
             does not go through a link to see what is behind it"
        )
    );
}

/// A file whose content is not on this disk. Windows lets a program
/// mark a file so, and the mark is all that this test makes. No
/// listing is there to say it beforehand, so the file is opened, asked,
/// and not read: the search ends.
#[cfg(windows)]
#[test]
fn one_of_the_two_files_whose_content_is_not_on_this_disk_ends_the_search() {
    let (_keep, dir) = folder();
    let computer = of_this_computer();
    let app = dir.join("app");
    let own = app.join("app.bin");
    a_file(&own);
    make_a_package_of(&app, "the app");
    let mark = |file: &Path, how: &str| {
        let marked = std::process::Command::new("attrib")
            .arg(how)
            .arg(file)
            .output()
            .unwrap();
        assert!(marked.status.success(), "{marked:?}");
    };
    let is_elsewhere = |name: &str| {
        format!(
            "ended: the content of {name}, in the file's own folder, is not on this disk, and \
             the service does not fetch it"
        )
    };

    mark(&app.join(BLOCK_MAP_FILE), "+O");
    assert_eq!(sought(&computer, &own), is_elsewhere(BLOCK_MAP_FILE));
    mark(&app.join(BLOCK_MAP_FILE), "-O");
    assert_eq!(
        sought(&computer, &own),
        the_package(&app, "the app", "app.bin")
    );
    mark(&app.join(SIGNATURE_FILE), "+O");
    assert_eq!(sought(&computer, &own), is_elsewhere(SIGNATURE_FILE));
    mark(&app.join(SIGNATURE_FILE), "-O");

    // And a folder that is marked so: no name is asked for in it. The
    // file's own folder, in a package that it would otherwise have.
    // Whether Windows lets a program mark a folder so was not known
    // when this was written: if it does not, that is said, and the
    // rule is shown by the test with a stand-in alone.
    use std::os::windows::fs::MetadataExt;
    /// The mark of a file or folder whose content is kept elsewhere,
    /// as a program may set it.
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
    let deeper = app.join("deeper");
    let below = deeper.join("app.bin");
    a_file(&below);
    assert_eq!(
        sought(&computer, &below),
        the_package(&app, "the app", "deeper\\app.bin")
    );
    let marked = std::process::Command::new("attrib")
        .arg("+O")
        .arg(&deeper)
        .output()
        .unwrap();
    let is_marked = fs::metadata(&deeper)
        .is_ok_and(|about| about.file_attributes() & FILE_ATTRIBUTE_OFFLINE != 0);
    if !is_marked {
        println!(
            "not run: Windows did not mark a folder as one whose content is not on this disk \
             ({marked:?})"
        );
        return;
    }
    assert_eq!(
        sought(&computer, &below),
        "ended: the content of the file's own folder is not on this disk, and the service asks \
         for no name in such a folder"
    );
}

/// The two names are asked for as they are written, in the layer of
/// Windows that can tell upper and lower case apart. As Windows is set
/// up unless somebody changed it, it takes the two for the same there
/// as well, and a package whose two files are written in other letters
/// is a package. A review found such packages among those that a
/// person had installed: 9 of 177 on one computer.
#[cfg(windows)]
#[test]
fn on_windows_the_two_files_are_found_under_their_names_in_other_letters() {
    let (_keep, dir) = folder();
    let computer = of_this_computer();
    let app = dir.join("app");
    let own = app.join("bin").join("app.bin");
    a_file(&own);
    fs::write(
        app.join(BLOCK_MAP_FILE.to_lowercase()),
        "the block map of the app",
    )
    .unwrap();
    fs::write(
        app.join(SIGNATURE_FILE.to_uppercase()),
        "the signature of the app",
    )
    .unwrap();
    assert_eq!(
        sought(&computer, &own),
        the_package(&app, "the app", "bin\\app.bin")
    );
}

#[test]
fn a_name_that_the_system_refuses_or_that_a_program_holds_ends_the_search() {
    let (_keep, dir) = folder();
    let app = dir.join("app");
    let own = app.join("bin").join("app.bin");
    a_file(&own);
    make_a_package_of(&app, "the app");
    make_a_package_of(&app.join("bin"), "its folder of programs");

    // Refused, under the first name. The package above is not come to.
    let asked = Asked::new();
    asked.is_refused_as_a_file(BLOCK_MAP_FILE);
    assert_eq!(
        sought_asking(&asked, &own),
        format!(
            "ended: {BLOCK_MAP_FILE}, in the file's own folder, was not opened: the stand-in \
             does not open it"
        )
    );

    // Held, under the second.
    let asked = Asked::new();
    asked.is_held_as_a_file(SIGNATURE_FILE);
    assert_eq!(
        sought_asking(&asked, &own),
        format!(
            "ended: {SIGNATURE_FILE}, in the file's own folder, is held back by another \
             program, and the service does not wait for that"
        )
    );

    // And the other way round, one folder further up: the file's own
    // folder has neither, so it is the folder above that is asked.
    fs::remove_file(app.join("bin").join(BLOCK_MAP_FILE)).unwrap();
    let asked = Asked::new();
    asked.is_held_as_a_file(BLOCK_MAP_FILE);
    assert_eq!(
        sought_asking(&asked, &own),
        format!(
            "ended: {BLOCK_MAP_FILE}, in the file's own folder, is held back by another \
             program, and the service does not wait for that"
        )
    );
    let asked = Asked::new();
    asked.is_refused_as_a_file(SIGNATURE_FILE);
    assert_eq!(
        sought_asking(&asked, &own),
        format!(
            "ended: {SIGNATURE_FILE}, in the folder above the file's, was not opened: the \
             stand-in does not open it"
        )
    );
}

/// A scan does not go into a folder whose content a cloud service
/// keeps, so no file that it reads lies below one that a listing
/// showed it. The folders above where a scan starts were listed by
/// nobody, and the search goes up through them: it asks each before it
/// asks for a name in it, and at such a folder it ends. A name that is
/// not there can be a question to the service that fills the folder
/// in, which answers when it likes.
///
/// And a file of the two that is kept elsewhere is opened, asked, and
/// not read. What marks either so is a stand-in's to say here, since
/// only Windows marks anything so.
#[test]
fn nothing_is_asked_for_in_a_folder_whose_content_is_kept_elsewhere_and_no_such_file_is_read() {
    let (_keep, dir) = folder();
    let app = dir.join("app");
    let own = app.join("programs").join("deeper").join("app.bin");
    a_file(&own);
    make_a_package_of(&app, "the app");
    let no_name_in = |the_folder: &str| {
        format!(
            "ended: the content of {the_folder} is not on this disk, and the service asks for \
             no name in such a folder"
        )
    };

    // The file's own folder, the one above it, and the package's own,
    // which is two above: the search ends at each, and no name was
    // asked for in it.
    for (kept_elsewhere, said, asked_in) in [
        ("deeper", no_name_in("the file's own folder"), vec![]),
        (
            "programs",
            no_name_in("the folder above the file's"),
            vec!["deeper"],
        ),
        (
            "app",
            no_name_in("the folder 2 above the file's"),
            vec!["deeper", "programs"],
        ),
    ] {
        let asked = Asked::new();
        asked.is_kept_elsewhere(kept_elsewhere);
        asked.asked_for_as_files();
        assert_eq!(sought_asking(&asked, &own), said);
        let folders: Vec<String> = asked
            .asked_for_as_files()
            .into_iter()
            .map(|(folder, _)| folder)
            .collect();
        assert_eq!(folders, asked_in, "{kept_elsewhere}");
    }

    // A folder above the package's is not come to: the search has its
    // answer before it.
    let asked = Asked::new();
    asked.is_kept_elsewhere(dir.file_name().unwrap().to_str().unwrap());
    assert_eq!(
        sought_asking(&asked, &own),
        the_package(&app, "the app", "programs\\deeper\\app.bin")
    );
    // But for a file in no package it is, and the search ends there
    // and does not go on to the top.
    let plain = dir.join("plain").join("file.bin");
    a_file(&plain);
    assert_eq!(
        sought_asking(&asked, &plain),
        no_name_in("the folder above the file's")
    );

    // A folder that does not say ends the search as well.
    let asked = Asked::new();
    asked.does_not_say_where_its_content_is("programs");
    assert_eq!(
        sought_asking(&asked, &own),
        "ended: the folder above the file's did not say whether its content is on this disk: \
         the stand-in does not say"
    );

    // One of the two files, in the package's own folder: opened, asked,
    // and the search ends.
    for name in [BLOCK_MAP_FILE, SIGNATURE_FILE] {
        let asked = Asked::new();
        asked.is_kept_elsewhere(name);
        assert_eq!(
            sought_asking(&asked, &own),
            format!(
                "ended: the content of {name}, 2 folders above the file's, is not on this \
                 disk, and the service does not fetch it"
            )
        );
        let asked = Asked::new();
        asked.does_not_say_where_its_content_is(name);
        assert_eq!(
            sought_asking(&asked, &own),
            format!(
                "ended: {name}, 2 folders above the file's, did not say whether its content \
                 is on this disk: the stand-in does not say"
            )
        );
    }
}

/// The search goes by where the system says that the open file is, and
/// the folders on that way are opened anew. So what the system says can
/// be a moment old: the file's folder was moved, a link was put in its
/// place. And a system can say nothing. Each ends the search with what
/// was found.
#[test]
fn a_file_that_is_not_where_the_system_says_it_is_has_no_package() {
    let (_keep, dir) = folder();
    let app = dir.join("app");
    let own = app.join("bin").join("app.bin");
    a_file(&own);
    make_a_package_of(&app, "the app");
    let real = place_at(&own);
    let said_to_be_at = |names: &[&str]| {
        let mut place = place_at(&dir);
        place
            .names
            .extend(names.iter().map(|name| (*name).to_owned()));
        let asked = Asked::new();
        asked.says_that_it_is_at("app.bin", place);
        sought_asking(&asked, &own)
    };

    // Where it is: the control.
    assert_eq!(
        said_to_be_at(&["app", "bin", "app.bin"]),
        the_package(&app, "the app", "bin\\app.bin")
    );

    // The system does not say.
    let asked = Asked::new();
    asked.has_no_place("app.bin");
    assert_eq!(
        sought_asking(&asked, &own),
        "ended: the open file was not told where it is: the stand-in does not say"
    );

    // Its folder is not there, or a folder above that.
    assert_eq!(
        said_to_be_at(&["app", "gone", "app.bin"]),
        "ended: nothing is where the system said that the file's folder is"
    );
    assert_eq!(
        said_to_be_at(&["gone", "bin", "app.bin"]),
        "ended: nothing is where the system said that the file's folder is"
    );

    // A file is where its folder was.
    a_file(&app.join("a file"));
    assert_eq!(
        said_to_be_at(&["app", "a file", "app.bin"]),
        "ended: there is a file where the system said that the file's folder is"
    );

    // A link is where its folder was, or where a folder above it was.
    // The link leads to a folder that has the file and both files of a
    // package, and none of it is come to.
    let behind = dir.join("behind");
    a_file(&behind.join("bin").join("app.bin"));
    make_a_package_of(&behind, "what is behind the link");
    make_a_package_of(&behind.join("bin"), "what is behind the link");
    a_link_to_a_folder(&dir.join("link"), &behind.join("bin"));
    assert_eq!(
        said_to_be_at(&["link", "app.bin"]),
        "ended: there is a link where the system said that the file's folder is"
    );
    a_link_to_a_folder(&dir.join("link-above"), &behind);
    let on_the_way = said_to_be_at(&["link-above", "bin", "app.bin"]);
    let names = place_at(&dir).names.len();
    assert_eq!(
        on_the_way,
        format!(
            "ended: a folder on the way to the file was not opened: there is a link on the way \
             to it, at name {} of {} from the top, and the service does not go through a link \
             to see what is behind it",
            names + 1,
            names + 2
        )
    );

    // Its volume is not there.
    let asked = Asked::new();
    asked.says_that_it_is_at(
        "app.bin",
        Place {
            volume: if cfg!(windows) {
                r"\\?\Volume{00000000-0000-0000-0000-000000000000}\".to_owned()
            } else {
                "device 4294967295".to_owned()
            },
            names: real.names.clone(),
        },
    );
    assert_eq!(
        sought_asking(&asked, &own),
        "ended: the volume that the file is on is not there"
    );

    // The top of a volume is no file.
    let asked = Asked::new();
    asked.says_that_it_is_at(
        "app.bin",
        Place {
            volume: real.volume.clone(),
            names: Vec::new(),
        },
    );
    assert_eq!(
        sought_asking(&asked, &own),
        "ended: what is open is the top of a volume, and no file"
    );
}

#[test]
fn as_many_folders_are_asked_as_the_search_by_names_asks_and_no_more() {
    let (_keep, dir) = folder();
    let app = dir.join("app");
    fs::create_dir(&app).unwrap();
    make_a_package_of(&app, "the app");
    // A file whose own folder is so many folders below the package's.
    let below = |folders: usize| {
        let mut path = app.clone();
        path.extend(std::iter::repeat_n("d", folders));
        path.join("app.bin")
    };
    let name_in_it = |folders: usize| {
        let mut names = vec!["d"; folders];
        names.push("app.bin");
        names.join("\\")
    };
    let last_asked = below(FOLDERS_ASKED - 1);
    let one_further = below(FOLDERS_ASKED);
    a_file(&last_asked);
    a_file(&one_further);

    // The file's own folder and 31 above it: the last of them is the
    // package's.
    let asked = Asked::new();
    asked.asked_for_as_files();
    assert_eq!(
        sought_asking(&asked, &last_asked),
        the_package(&app, "the app", &name_in_it(FOLDERS_ASKED - 1))
    );
    let names = asked.asked_for_as_files();
    assert_eq!(names.len(), FOLDERS_ASKED + 1, "{names:?}");

    // One folder further down, the package's folder would be the 33rd,
    // and is not asked.
    assert_eq!(sought_asking(&asked, &one_further), "no package");
    let names = asked.asked_for_as_files();
    assert_eq!(names.len(), FOLDERS_ASKED, "{names:?}");
    assert!(
        names.iter().all(|(folder, _)| folder == "d"),
        "a folder above the 32 was asked: {names:?}"
    );
}

/// A file has the names that were made for it, and the system says of
/// an open file the name that it was opened by. So a file that has one
/// name in a package and another outside it has the package of the
/// name by which the scan came to it.
#[test]
fn a_file_with_two_names_has_the_package_of_the_name_that_it_was_opened_by() {
    let (_keep, dir) = folder();
    let computer = of_this_computer();
    let app = dir.join("app");
    let inside = app.join("bin").join("app.bin");
    a_file(&inside);
    make_a_package_of(&app, "the app");
    let outside = dir.join("outside").join("another name.bin");
    fs::create_dir(dir.join("outside")).unwrap();
    fs::hard_link(&inside, &outside).unwrap();

    assert_eq!(
        sought(&computer, &inside),
        the_package(&app, "the app", "bin\\app.bin")
    );
    assert_eq!(sought(&computer, &outside), "no package");
}

#[test]
fn a_log_is_told_why_a_search_ended_and_where_the_file_is_and_of_no_other_search() {
    let (_keep, dir) = folder();
    let app = dir.join("app");
    let own = app.join("bin").join("app.bin");
    a_file(&own);
    make_a_package_of(&app, "the app");
    let plain = dir.join("plain").join("file.bin");
    a_file(&plain);
    let lines = Arc::new(Mutex::new(Vec::new()));
    let way_asking = |asked: &Arc<Asked>| {
        let system: Arc<dyn System> = asked.clone();
        let lines = lines.clone();
        ByWhereItIs::new(system).telling(Arc::new(move |line: &str| {
            lines.lock().unwrap().push(line.to_owned());
        }))
    };
    let written = |path: &Path| of_this_computer().written(&place_at(path));

    // A search that comes to a package, and one that comes to none.
    let asked = Asked::new();
    let way = way_asking(&asked);
    assert!(matches!(
        way.package_of(&File::open(&own).unwrap()),
        Sought::Package(_)
    ));
    assert!(matches!(
        way.package_of(&File::open(&plain).unwrap()),
        Sought::NoPackage
    ));
    assert_eq!(*lines.lock().unwrap(), Vec::<String>::new());
    assert_eq!(way.take_ended(), (0, 0));

    // One that ends: a line, with why and then where the file is. The
    // reason is first, because a line is cut at a length and the place
    // is the long part of it.
    asked.is_held_as_a_file(SIGNATURE_FILE);
    assert!(matches!(
        way.package_of(&File::open(&own).unwrap()),
        Sought::Ended(_)
    ));
    let of_the_held_one = format!(
        "the search for a file's package ended before it came to one: {SIGNATURE_FILE}, in the \
         folder above the file's, is held back by another program, and the service does not \
         wait for that; the file is at {}",
        written(&own)
    );
    assert_eq!(
        *lines.lock().unwrap(),
        std::slice::from_ref(&of_the_held_one)
    );

    // And one for a file that was not told where it is, which names no
    // place.
    lines.lock().unwrap().clear();
    asked.has_no_place("file.bin");
    assert!(matches!(
        way.package_of(&File::open(&plain).unwrap()),
        Sought::Ended(_)
    ));
    assert_eq!(
        *lines.lock().unwrap(),
        [
            "the search for a file's package ended before it came to one: the open file was \
             not told where it is: the stand-in does not say"
        ]
    );

    // Whoever can write files can have as many searches end as there
    // are files, and a log loses its oldest lines when it is full. So
    // the first eight are written and the rest are counted. Two are
    // written by now; of ten more, six are.
    lines.lock().unwrap().clear();
    for _ in 0..10 {
        way.package_of(&File::open(&own).unwrap());
    }
    assert_eq!(*lines.lock().unwrap(), vec![of_the_held_one.clone(); 6]);
    // Whoever runs the scan asks how many there were when it is over,
    // and the count begins anew with that: the next one is written
    // again.
    assert_eq!(way.take_ended(), (12, 4));
    assert_eq!(way.take_ended(), (0, 0));
    lines.lock().unwrap().clear();
    way.package_of(&File::open(&own).unwrap());
    assert_eq!(*lines.lock().unwrap(), [of_the_held_one]);
    assert_eq!(way.take_ended(), (1, 0));

    // A way without a log counts all the same.
    let quiet: Arc<dyn System> = asked.clone();
    let quiet = ByWhereItIs::new(quiet);
    quiet.package_of(&File::open(&own).unwrap());
    assert_eq!(quiet.take_ended(), (1, 0));
}

/// What a file is called is not this program's to choose, and a log is
/// read by people: a name that would turn the direction of the text
/// that follows it, or break the line, does neither there. And a long
/// path loses its middle, so that the reason before it is never what
/// is cut.
#[cfg(unix)]
#[test]
fn a_line_of_the_log_is_safe_to_print_whatever_the_file_is_called() {
    let (_keep, dir) = folder();
    // A name with a character that turns the direction of text, and
    // one that begins a new line.
    let odd = dir.join("app").join("a\u{202e}b\nc").join("app.bin");
    a_file(&odd);
    // And a path that is longer than a line shows of one.
    let mut long = dir.join("app");
    long.extend(std::iter::repeat_n("n".repeat(100), 9));
    let long = long.join("app.bin");
    a_file(&long);
    make_a_package_of(&dir.join("app"), "the app");
    let asked = Asked::new();
    asked.is_held_as_a_file(BLOCK_MAP_FILE);
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let system: Arc<dyn System> = asked.clone();
    let way = {
        let lines = lines.clone();
        ByWhereItIs::new(system).telling(Arc::new(move |line: &str| {
            lines.lock().unwrap().push(line.to_owned());
        }))
    };
    for file in [&odd, &long] {
        assert!(matches!(
            way.package_of(&File::open(file).unwrap()),
            Sought::Ended(_)
        ));
    }
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 2);
    for line in lines.iter() {
        assert!(
            line.starts_with(&format!(
                "the search for a file's package ended before it came to one: {BLOCK_MAP_FILE}, \
                 in the file's own folder, is held back by another program, and the service \
                 does not wait for that; the file is at /"
            )),
            "{line}"
        );
        assert!(
            !line.contains(['\u{202e}', '\n']),
            "a character of a file's name that is not to be printed is in the line: {line:?}"
        );
    }
    assert!(lines[0].ends_with("/app.bin"), "{}", lines[0]);
    // The long one has lost its middle and kept both ends.
    assert!(lines[1].len() < 900, "{}", lines[1].len());
    assert!(lines[1].ends_with("/app.bin"), "{}", lines[1]);
    drop(lines);

    // What the system says when it refuses is not the program's to
    // choose either, and is in the line before the place.
    let asked = Asked::new();
    asked.is_refused_as_a_file_with(BLOCK_MAP_FILE, "no\u{202e}t \u{7}now");
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let system: Arc<dyn System> = asked.clone();
    let way = {
        let lines = lines.clone();
        ByWhereItIs::new(system).telling(Arc::new(move |line: &str| {
            lines.lock().unwrap().push(line.to_owned());
        }))
    };
    way.package_of(&File::open(&long).unwrap());
    let lines = lines.lock().unwrap();
    assert!(lines[0].contains("was not opened: no"), "{}", lines[0]);
    assert!(
        !lines[0].contains(['\u{202e}', '\u{7}']),
        "a character of the system's words that is not to be printed is in the line: {:?}",
        lines[0]
    );
}

/// The folder at `root`, open to be walked from, as a scan of the
/// service starts at one.
fn start_at(root: &Path, system: &dyn System) -> Start {
    let place = system.place_of(&open_to_ask(root).unwrap()).unwrap();
    Start::Folder {
        open: system.open_to_list(&place).unwrap(),
        shown: root.to_path_buf(),
    }
}

/// The whole of it, in a scan as the service will make one on a
/// schedule: with the program's own rights, on what is open, and by no
/// name. Every file here has a finding that gives way to a trusted
/// signature. What Windows would say of the package's signature is a
/// stand-in's to say: that it holds, and is Microsoft's.
///
/// The file of the package is cleared, by where it is. A file with the
/// same bytes outside the package is reported, and so is a file that
/// was put into the package's folder and is not in its list. Without
/// the way, such a scan clears nothing and says that it looked for no
/// package.
#[test]
fn a_scan_with_the_programs_own_rights_clears_a_file_of_a_signed_package_by_where_it_is() {
    use warden_trust::TrustList;
    use warden_trust::stand_in::{Answers, package_in, signer, valid, verifier};

    let (_keep, dir) = folder();
    let app = dir.join("Contoso.App_1.0.0.0_x64__0123456789abc");
    package_in(&app, &[("bin\\app.bin", PUBLISHED)]).unwrap();
    let of_the_package = app.join("bin").join("app.bin");
    let added = app.join("bin").join("added.bin");
    fs::write(&added, [PUBLISHED, b" and more"].concat()).unwrap();
    let loose = dir.join("loose.bin");
    fs::write(&loose, PUBLISHED).unwrap();

    let system = of_this_computer();
    let signed_by_microsoft = || Answers {
        package: valid(signer(
            "Microsoft Corporation",
            "Microsoft Corporation",
            true,
        )),
        ..Answers::default()
    };
    let scan = |by_where_it_is: bool| {
        let (check, answers) = verifier(TrustList::builtin().unwrap(), signed_by_microsoft());
        let check = if by_where_it_is {
            check.with_packages_by_place(Arc::new(ByWhereItIs::new(system.clone())))
        } else {
            check
        };
        let scanner = Scanner::builder()
            .detector(GivesWay)
            .trust(check)
            .options(ScanOptions {
                threads: 1,
                ..ScanOptions::default()
            })
            .build();
        let report = scanner
            .scan_open_folders_as(
                vec![start_at(&dir, &*system)],
                &*system,
                &mut NoObserver,
                &CancelToken::new(),
                Whose::Own,
                None,
                DEEPEST,
            )
            .unwrap();
        let reported: Vec<(PathBuf, Option<TrustAnswer>)> = report
            .detections
            .iter()
            .map(|found| (found.path.clone(), found.trust.clone()))
            .collect();
        let cleared: Vec<(PathBuf, Option<TrustAnswer>)> = report
            .recorded
            .iter()
            .map(|found| (found.path.clone(), found.trust.clone()))
            .collect();
        (
            reported,
            cleared,
            report.stats.trust_checks,
            answers
                .package_asked
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    };
    let said_of = |found: &[(PathBuf, Option<TrustAnswer>)], path: &Path| {
        found
            .iter()
            .find(|(named, _)| named == path)
            .and_then(|(_, trust)| trust.clone())
            .unwrap_or_else(|| panic!("nothing is said of {}: {found:?}", path.display()))
    };
    let not_trusted = |answer: TrustAnswer| match answer {
        TrustAnswer::NotTrusted { reason, detail } => (reason.to_string(), detail),
        TrustAnswer::Trusted { .. } => panic!("trusted: {answer:?}"),
    };

    // With the way: three files with a finding, three checks, and the
    // package's signature asked about for the two files that are in
    // its folder.
    let (reported, cleared, checks, asked_about_the_package) = scan(true);
    assert_eq!((checks, asked_about_the_package), (3, 2));
    assert_eq!(cleared.len(), 1, "{cleared:?}");
    assert_eq!(
        said_of(&cleared, &of_the_package),
        TrustAnswer::Trusted {
            publisher: "Microsoft Corporation".to_owned(),
            route: "package".into(),
            detail: "signed for Microsoft Corporation, found in the signature of the file's \
                     package"
                .to_owned(),
        }
    );
    assert_eq!(reported.len(), 2, "{reported:?}");
    // Outside the package: a package was looked for, and there is none.
    assert_eq!(
        not_trusted(said_of(&reported, &loose)),
        (
            "no_signature".to_owned(),
            "the file is no Windows executable and no package vouches for it; signatures of \
             other files are not looked for"
                .to_owned()
        )
    );
    // In the package's folder and not in its list.
    assert_eq!(
        not_trusted(said_of(&reported, &added)),
        (
            "invalid".to_owned(),
            "the block map of the file's package does not list the file".to_owned()
        )
    );

    // Without it: nothing is cleared, the package is not asked about,
    // and each answer says that no package was looked for.
    let (reported, cleared, checks, asked_about_the_package) = scan(false);
    assert_eq!((checks, asked_about_the_package), (3, 0));
    assert_eq!(cleared, []);
    for path in [&of_the_package, &added, &loose] {
        let (reason, detail) = not_trusted(said_of(&reported, path));
        assert_eq!(reason, "no_signature");
        assert!(
            detail.contains("a package was not looked for"),
            "{}: {detail}",
            path.display()
        );
    }
}

/// With more than the right to be told about a folder, a program that
/// holds a folder above a file without sharing it would take the
/// package away from every file below: the folder could not be opened
/// to be listed or passed through. The way opens each folder to be
/// told about it and for no more, and that is not kept out.
#[cfg(windows)]
#[test]
fn a_program_that_holds_a_folder_above_without_sharing_it_does_not_take_the_package_away() {
    use std::os::windows::fs::OpenOptionsExt;
    use warden_service::places::NotOpened;

    /// Windows opens a folder only for a caller that says it knows
    /// that it is one.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    /// What Windows says of something that another program has open
    /// and does not share.
    const IN_USE: i32 = 32;

    let (_keep, dir) = folder();
    let computer = of_this_computer();
    let app = dir.join("app");
    let own = app.join("bin").join("deeper").join("app.bin");
    a_file(&own);
    make_a_package_of(&app, "the app");
    let places = [place_at(&app), place_at(&app.join("bin"))];

    // Held as a program holds a folder that it shares with nobody. A
    // new folder can be looked at by an antivirus for a moment, which
    // keeps it from being held so: tried until it is not.
    let hold = |path: &Path| {
        let mut tries = 0;
        loop {
            let held = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path);
            match held {
                Ok(held) => return held,
                Err(error) if error.raw_os_error() == Some(IN_USE) && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(error) => panic!("{}: {error}", path.display()),
            }
        }
    };
    let _held = [hold(&app), hold(&app.join("bin"))];

    // The control: neither is opened to be listed while it is held.
    for place in &places {
        let listed = computer.open_to_list(place);
        assert!(
            matches!(&listed, Err(NotOpened::Failed(error)) if error.raw_os_error() == Some(IN_USE)),
            "{listed:?}"
        );
    }
    // And the search passes both: one on its way down, and the other
    // is the package's own folder, in which it asks for the two names.
    assert_eq!(
        sought(&computer, &own),
        the_package(&app, "the app", "bin\\deeper\\app.bin")
    );
}

/// The folder with the signed test files that CI makes, or nothing,
/// with a note, where there is none and none is required: as the tests
/// of the check itself have it, see `warden-trust`.
#[cfg(windows)]
fn signed_test_files() -> Option<PathBuf> {
    match std::env::var_os("WARDEN_SIGNED_FIXTURES") {
        Some(folder) if Path::new(&folder).join("package").exists() => Some(PathBuf::from(folder)),
        _ if std::env::var("WARDEN_REQUIRE_SIGNED_FIXTURES").is_ok_and(|value| value == "1") => {
            panic!("WARDEN_SIGNED_FIXTURES does not point at the signed test files with a package")
        }
        _ => {
            println!(
                "not run: WARDEN_SIGNED_FIXTURES does not point at signed test files with a \
                 package, see docs/TESTING.md"
            );
            None
        }
    }
}

/// What the package route of an examination found.
#[cfg(windows)]
fn of_the_package(examination: &warden_trust::Examination) -> warden_trust::Found {
    examination
        .routes
        .iter()
        .find(|report| report.route == warden_trust::Route::Package)
        .expect("the package route, reported")
        .found
        .clone()
}

/// The whole of it with Windows itself, and with a package that has a
/// real signature: the one that CI makes for the tests of the check,
/// signed by a publisher of its own that is on no trust list. The way
/// comes to the package by where the open file is, the two files are
/// read through what the way hands over, and Windows is asked about
/// the signature in them. What comes of it is what the search by names
/// comes to for the same file.
#[cfg(windows)]
#[test]
fn with_windows_itself_a_signed_package_vouches_for_a_file_by_where_the_file_is() {
    use warden_engine::ByName;
    use warden_trust::{Found, Options, Reason, Trust, TrustList, Verifier};

    let Some(files) = signed_test_files() else {
        return;
    };
    let package = files.join("package");
    let system = of_this_computer();
    let by_no_name = Verifier::new(TrustList::builtin().unwrap(), Options::default())
        .with_packages_by_place(Arc::new(ByWhereItIs::new(system.clone())));
    let by_names = Verifier::new(TrustList::builtin().unwrap(), Options::default());
    let examined = |path: &Path| {
        let open = File::open(path).unwrap();
        let examination = by_no_name.examine_open(&open, None, true, ByName::Never);
        println!(
            "WAY {}, by where it is and by no name: {}",
            path.display(),
            serde_json::to_string(&examination).unwrap()
        );
        examination
    };
    let where_it_is = system.written(&place_at(&package));

    // A text file, a program that is not signed itself, and one of the
    // files that describe the package.
    for inside in [
        package.join("notes.txt"),
        package.join("tools").join("tool.exe"),
        package.join(BLOCK_MAP_FILE),
    ] {
        let here = examined(&inside);
        let Found::Valid { signer, place } = of_the_package(&here) else {
            panic!("{}: {:?}", inside.display(), of_the_package(&here));
        };
        assert_eq!(signer.common_name, "Warden Test Publisher");
        // Where the package is, is written from its real place.
        assert_eq!(place.as_deref(), Some(where_it_is.as_str()));
        // The search by names comes to the same signer.
        let Found::Valid {
            signer: by_its_name,
            ..
        } = of_the_package(&by_names.examine(&inside, None, true))
        else {
            panic!("{}: by its name, no signature", inside.display());
        };
        assert_eq!(by_its_name, signer);
        // The test's publisher is on no list, so the file is still not
        // trusted: what is shown is that the signature is come to.
        assert!(
            matches!(
                &here.trust,
                Trust::NotTrusted {
                    reason: Reason::NotListed,
                    ..
                }
            ),
            "{}: {:?}",
            inside.display(),
            here.trust
        );
    }

    // The signature file is the one file of a package that nothing
    // vouches for.
    let Found::Invalid { why } = of_the_package(&examined(&package.join(SIGNATURE_FILE))) else {
        panic!("the signature file was vouched for");
    };
    assert!(why.ends_with("a signature does not cover itself"), "{why}");

    // A file that was changed after the package was signed, and one
    // that was added to its folder.
    let Found::Invalid { why } =
        of_the_package(&examined(&files.join("package-changed").join("notes.txt")))
    else {
        panic!("a changed file was vouched for");
    };
    assert!(why.contains("not the one that the block map"), "{why}");
    let Found::Invalid { why } =
        of_the_package(&examined(&files.join("package-added").join("added.txt")))
    else {
        panic!("an added file was vouched for");
    };
    assert!(why.contains("does not list the file"), "{why}");
}

/// Whether this is a machine that the tests may change: a hosted
/// runner, or the virtual machine for tests. What is printed about the
/// packages of such a machine names nobody's computer.
#[cfg(windows)]
fn on_a_machine_for_tests() -> bool {
    std::env::var("WARDEN_SERVICE_INSTALL_TESTS").as_deref() == Ok("this-machine-may-be-changed")
}

/// The folders of the packages of the Store that this Windows has, as
/// Windows' own command tells them, and what the command said besides.
/// Asked only on a machine for tests: on a person's computer the list
/// says what is installed there.
#[cfg(windows)]
fn folders_of_packages() -> (Vec<PathBuf>, String) {
    let asked = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$all = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue; \
             if (-not $all) { $all = Get-AppxPackage -ErrorAction SilentlyContinue }; \
             $all | ForEach-Object { $_.InstallLocation }",
        ])
        .output();
    match asked {
        Ok(said) => {
            let folders = String::from_utf8_lossy(&said.stdout)
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(PathBuf::from)
                .collect();
            (
                folders,
                format!(
                    "exit code {:?}; {}",
                    said.status.code(),
                    String::from_utf8_lossy(&said.stderr).trim()
                ),
            )
        }
        Err(error) => (Vec::new(), format!("the command did not run: {error}")),
    }
}

/// A file in `folder` or below it that is not in `folder` itself: the
/// first that a look three folders down comes to.
#[cfg(windows)]
fn a_file_below(folder: &Path, deeper: usize) -> Option<PathBuf> {
    let entries: Vec<_> = fs::read_dir(folder).ok()?.flatten().collect();
    if deeper > 0
        && let Some(file) = entries
            .iter()
            .find(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
    {
        return Some(file.path());
    }
    if deeper == 3 {
        return None;
    }
    entries
        .iter()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .find_map(|entry| a_file_below(&entry.path(), deeper + 1))
}

/// The way on the packages of the Store that this Windows has, as
/// whoever runs the tests: on a machine for tests only. Before the way
/// was built, a trial went it with a copy of its own; this is the way
/// itself.
///
/// For at most three packages in the folder of the Store's apps and
/// one elsewhere, a file beside the two files and one below them is
/// opened by its path, and the way is asked for its package. What it
/// says is held against what the path says: the same folder, and the
/// names that lead from it to the file. Then the whole check is asked,
/// by no name, and what Windows says of the package's signature is
/// printed, with whether the search by names says the same of the
/// file: the same finding of the package route, but for how the place
/// of the package is written.
///
/// What a Windows has installed is not this project's to say, so the
/// test asserts two things and no more. If a file of a package could
/// be opened at all, the way came to the package that the path says
/// for at least one of them. And wherever it came to the package that
/// the path says, the check says of the file what the search by names
/// says of it. The rest is printed, and the documents quote from it.
#[cfg(windows)]
#[test]
fn the_way_on_the_packages_of_the_store_that_this_windows_has() {
    use warden_engine::ByName;
    use warden_trust::{Options, TrustList, Verifier};

    if !on_a_machine_for_tests() {
        println!(
            "not run: the packages of this computer are asked for only on a machine for tests"
        );
        return;
    }
    let system = of_this_computer();
    let way = Arc::new(ByWhereItIs::new(system.clone()));
    let check = Verifier::new(TrustList::builtin().unwrap(), Options::default())
        .with_packages_by_place(way.clone());
    let by_names = Verifier::new(TrustList::builtin().unwrap(), Options::default());
    // What the package route found, without how the package's place is
    // written: one way writes it from where the folder really is, and
    // the other from the path.
    let without_its_place = |found: warden_trust::Found| match found {
        warden_trust::Found::Valid { signer, .. } => warden_trust::Found::Valid {
            signer,
            place: None,
        },
        other => other,
    };

    let (named, said) = folders_of_packages();
    let with_both: Vec<&PathBuf> = named
        .iter()
        .filter(|folder| {
            [BLOCK_MAP_FILE, SIGNATURE_FILE]
                .iter()
                .all(|name| folder.join(name).is_file())
        })
        .collect();
    println!(
        "WAY to a package, as whoever runs the tests: Windows names {} folders of packages \
         ({said}); {} of them have both files as the test sees them by their paths",
        named.len(),
        with_both.len()
    );
    if with_both.is_empty() {
        println!(
            "WAY RESULT: NO PACKAGE OF THE STORE with both files on this Windows. Nothing was \
             tried on a real package"
        );
        return;
    }
    // The folder in which Windows keeps the apps of the Store is the
    // one that is closed in a way of its own, so its packages come
    // first.
    let (apps, others): (Vec<&PathBuf>, Vec<&PathBuf>) =
        with_both.iter().copied().partition(|folder| {
            folder
                .components()
                .any(|part| part.as_os_str().eq_ignore_ascii_case("WindowsApps"))
        });
    println!(
        "WAY    {} of them are in the folder of the Store's apps, {} elsewhere",
        apps.len(),
        others.len()
    );
    let chosen: Vec<&PathBuf> = apps
        .iter()
        .take(3)
        .chain(others.iter().take(1))
        .copied()
        .collect();
    let (mut tried, mut found, mut as_the_path_says, mut vouched_for) = (0, 0, 0, 0);
    let mut as_by_names = 0;
    for (number, package) in chosen.iter().enumerate() {
        println!("WAY package {}: {}", number + 1, package.display());
        let beside = fs::read_dir(package).ok().and_then(|entries| {
            entries
                .flatten()
                .find(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                .map(|entry| entry.path())
        });
        for file in beside.into_iter().chain(a_file_below(package, 0)) {
            let inside: Vec<String> = file
                .strip_prefix(package)
                .unwrap_or(&file)
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            let inside = inside.join("\\");
            let open = match File::open(&file) {
                Ok(open) => open,
                Err(error) => {
                    println!("WAY    {inside}: not opened by its path: {error}");
                    continue;
                }
            };
            tried += 1;
            let mut came_to_what_the_path_says = false;
            match way.package_of(&open) {
                Sought::Package(reached) => {
                    found += 1;
                    let the_same = reached.name.eq_ignore_ascii_case(&inside)
                        && reached
                            .place
                            .eq_ignore_ascii_case(&package.display().to_string());
                    if the_same {
                        as_the_path_says += 1;
                        came_to_what_the_path_says = true;
                    }
                    println!(
                        "WAY    {inside}: a package at {}, in which the file is {}; as the \
                         path says: {the_same}",
                        reached.place, reached.name
                    );
                }
                Sought::NoPackage => println!("WAY    {inside}: no package"),
                Sought::Ended(why) => println!("WAY    {inside}: the search ended: {why}"),
            }
            let examination = check.examine_open(&open, None, true, ByName::Never);
            if matches!(
                of_the_package(&examination),
                warden_trust::Found::Valid { .. }
            ) {
                vouched_for += 1;
            }
            let by_no_name = without_its_place(of_the_package(&examination));
            let by_its_name =
                without_its_place(of_the_package(&by_names.examine(&file, None, true)));
            let the_same = by_no_name == by_its_name;
            if the_same {
                as_by_names += 1;
            }
            // Where both ways came to the same folder for the file,
            // they have to say the same of it: from the package's two
            // files on, they are one way.
            if came_to_what_the_path_says {
                assert_eq!(
                    by_no_name, by_its_name,
                    "{inside}: the two ways came to one package and say two things of the file"
                );
            }
            println!(
                "WAY       the check, by no name: the package route: {}; in all: {}; the same as \
                 the search by names finds: {the_same}",
                serde_json::to_string(&of_the_package(&examination)).unwrap(),
                serde_json::to_string(&examination.trust).unwrap()
            );
        }
    }
    println!(
        "WAY RESULT, as whoever runs the tests: of {tried} files in {} packages, {} of them in \
         the folder of the Store's apps, the way came to a package for {found}, for \
         {as_the_path_says} to the one that the path says, the package's signature vouched \
         for {vouched_for}, and for {as_by_names} the package route found what the search by \
         names finds",
        chosen.len(),
        apps.len().min(3)
    );
    assert!(
        tried == 0 || as_the_path_says >= 1,
        "of {tried} files of packages, the way came to the package that the path says for none"
    );
}
