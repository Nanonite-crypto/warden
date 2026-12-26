//! The quarantine of the service as it is installed, with two real
//! users of a Windows: the first step of the fourth piece, where
//! nothing stands in for anything.
//!
//! Everything else about a taking is tried with a service that a test
//! puts together and callers that are who the test says. Here the
//! service is the one that Windows runs, as the system; the caller's
//! rights are those that the pipe hands over; and the second user is a
//! user of the computer. That is what shows whose rights open a file:
//! with a stand-in, "the caller's rights" and "the service's rights"
//! are the same rights.
//!
//! What it is to show:
//!
//! - A user's file, in a folder where the user may delete, is taken
//!   for the user, and is the user's to see. An administrator sees it
//!   with who asked and where it really was.
//! - A file that the user may read and not delete is not taken for the
//!   user, though the service itself could remove it: the refusal is
//!   the one for the caller's own rights. The same through a junction
//!   that the user makes to the folder of that file, which is the way
//!   in which a program with more rights than its caller is made to
//!   act for the caller.
//! - An administrator's entry is not the user's to know of, by the
//!   list or by its identifier.
//! - The same through the command line, run as the second user.
//! - The guards, asked by the service itself: a copy of a file of
//!   Windows stays unless the word for that is given, and so does the
//!   file of a driver that Windows loads while it starts.
//! - The way back is an administrator's: the user is refused in the
//!   same words whatever the user names, and an administrator puts the
//!   user's file back where it really was.
//! - A folder that the user swaps for a junction between the taking
//!   and the putting back, into a folder that only administrators may
//!   write to, ends the way: the file is not put behind the junction,
//!   and the answer names the link.
//! - What becomes of the owner of a file that the user made, when an
//!   administrator puts it back.
//! - An uninstall leaves a quarantine that holds entries where it is.
//!
//! This test changes the machine that it runs on, as `installed.rs`
//! does: it installs the service, makes the second user, and takes all
//! of it off again. So it runs only where `WARDEN_SERVICE_INSTALL_TESTS`
//! says that the machine may be changed. The part with a driver
//! registers one, and runs only where `WARDEN_AUTOSTART_TESTS` says so
//! as well. Both are said by the test job of the continuous
//! integration.
//!
//! It is one test, because there is one service of this name on a
//! computer.
//!
//! Nothing here is malware: see `common`.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

mod common;
#[path = "../../warden-autostart/tests/scene/mod.rs"]
mod scene;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use warden_ipc::{Client, ClientError, Endpoint, ErrorCode, Past, Stream, Taken};
use warden_service::installed::{self, Source, State};
use warden_service::quarantine::{self, PATIENCE_WITH_A_HOLDER};
use windows_sys::Win32::Foundation::GENERIC_READ;

use common::holding::{Hold, Holder, settled};
use common::second::{self, USERS, icacls};
use common::{fixture, folder, text};

/// Whether a service may be installed on this machine for a test.
fn the_service_may_be_installed() -> bool {
    std::env::var("WARDEN_SERVICE_INSTALL_TESTS").is_ok_and(|value| value == second::MAY_BE_CHANGED)
}

/// One line of what the test saw, for the documents.
fn say(what: &str) {
    println!("INSTALLED QUARANTINE {what}");
}

/// Takes the service off the machine when it goes, with what it kept
/// and with the entries that this test put into its quarantine: also
/// when the test has failed.
struct Uninstalls {
    store: Option<PathBuf>,
}

impl Drop for Uninstalls {
    fn drop(&mut self) {
        if let Err(error) = installed::uninstall(true) {
            println!("the service could not be uninstalled at the end: {error}");
        }
        // The entries are the test's own files. With them gone, the
        // folder of the state goes too.
        if let Some(store) = &self.store
            && store.exists()
        {
            let _ = fs::remove_dir_all(store);
            let _ = installed::uninstall(true);
        }
    }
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

/// The code and the words of a refusal.
fn refused<T: std::fmt::Debug>(answer: Result<T, ClientError>) -> (ErrorCode, String) {
    match answer {
        Err(ClientError::Service { code, message }) => (code, message),
        other => panic!("not refused by the service: {other:?}"),
    }
}

/// Asks for a file to be taken, and again for a while if another
/// program holds the file at that moment.
fn asked(caller: &mut Client<Stream>, path: &Path, past: Past) -> Result<Taken, ClientError> {
    let started = Instant::now();
    loop {
        match caller.quarantine_add(text(path), past, None) {
            Err(ClientError::Service { code, message })
                if code == ErrorCode::InUse
                    && message.contains("holds it so that it cannot be opened")
                    && started.elapsed() < Duration::from_secs(40) =>
            {
                std::thread::sleep(Duration::from_millis(250));
            }
            answer => return answer,
        }
    }
}

#[test]
fn the_installed_service_takes_a_file_with_its_callers_rights_and_tells_each_of_their_own() {
    if !the_service_may_be_installed() {
        println!(
            "not run: this test installs a service on the computer, and does so only where \
             WARDEN_SERVICE_INSTALL_TESTS says {}",
            second::MAY_BE_CHANGED
        );
        return;
    }
    assert_eq!(
        installed::registered().unwrap(),
        None,
        "Warden's service is installed on this machine already. This test installs it and \
         removes it again, and is not for such a machine"
    );
    let mut uninstalls = Uninstalls { store: None };

    // The service, installed as `installed.rs` installs it.
    let (_keep, from) = folder();
    let database = from.join("throwaway.wdb");
    fs::write(&database, common::database_bytes()).unwrap();
    let service = match std::env::var_os("WARDEN_KIT_PROGRAMS").filter(|folder| !folder.is_empty())
    {
        Some(folder) => PathBuf::from(folder).join(installed::SERVICE_PROGRAM),
        None => PathBuf::from(env!("CARGO_BIN_EXE_warden-service")),
    };
    let command_line = service.with_file_name(installed::COMMAND_LINE_PROGRAM);
    for program in [&service, &command_line] {
        assert!(
            program.is_file(),
            "{} is not there: this test installs both programs. It is run with the tests of \
             the whole workspace (cargo test --workspace), or from a kit that says in \
             WARDEN_KIT_PROGRAMS where it has them",
            program.display()
        );
    }
    let made = installed::install(&Source {
        service,
        command_line: Some(command_line),
        rules: None,
        sigdb: Some(database),
    })
    .unwrap();
    assert_eq!(made.service.state, State::Running);
    let layout = made.layout.clone();
    let store = layout.state.join(quarantine::FOLDER);
    uninstalls.store = Some(store.clone());
    let endpoint = Endpoint::installed();
    let mut administrator = Client::connect(endpoint.connect().unwrap(), "test").unwrap();
    let who = administrator.status().unwrap().caller.unwrap();
    assert!(
        who.administrator,
        "this test runs with an administrator's rights"
    );
    assert!(store.join("through-handles").is_file());

    let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());

    // The folders of the test's own. In one the users of the computer
    // may change what is there, and so delete it. In the other they
    // may read, and nothing else.
    let (_keep_places, places) = folder();
    let places = fs::canonicalize(&places).unwrap();
    let places = PathBuf::from(
        places
            .to_str()
            .unwrap()
            .strip_prefix(r"\\?\")
            .unwrap()
            .to_owned(),
    );
    let open = places.join("open");
    let closed = places.join("closed");
    fs::create_dir(&open).unwrap();
    fs::create_dir(&closed).unwrap();
    icacls(&places, &["/grant", &format!("{USERS}:(OI)(CI)RX")]);
    icacls(&open, &["/grant", &format!("{USERS}:(OI)(CI)M")]);
    let theirs = open.join("theirs.bin");
    let theirs_too = open.join("theirs-too.bin");
    let not_theirs = closed.join("not-theirs.bin");
    fs::write(&theirs, fixture(1, 30_000)).unwrap();
    fs::write(&theirs_too, fixture(2, 30_000)).unwrap();
    fs::write(&not_theirs, fixture(3, 30_000)).unwrap();

    // An administrator's file first: it is in no user's list.
    let of_the_administrator = {
        let path = open.join("administrators.bin");
        fs::write(&path, fixture(4, 10_000)).unwrap();
        let taken = asked(&mut administrator, &path, Past::default()).unwrap();
        assert!(!path.exists());
        assert_eq!(taken.entry.place.as_deref(), Some(text(&path).as_str()));
        assert_eq!(taken.entry.asked_by.as_ref(), Some(&who));
        taken.entry
    };

    // A file that a program holds so that Windows asks it before the
    // file goes, and the program does not answer. The holder is a
    // thread of this test, which here is another program than the
    // service. The service does not wait for it for longer than it
    // says, names it, and takes the file when it has let go. And the
    // same on the way back, with such a hold on the file that is to be
    // replaced.
    {
        let this_program = std::process::id();
        let content = fixture(5, 10_000);
        let held = open.join("held.bin");
        fs::write(&held, &content).unwrap();
        settled(&held);
        let hold = Holder::of(&held, GENERIC_READ, Hold::ForTheHandle).unwrap();
        let asked_at = Instant::now();
        let (code, why) = refused(asked(&mut administrator, &held, Past::default()));
        let took = asked_at.elapsed();
        say(&format!(
            "a file that this test's program, number {this_program}, holds for reading and for \
             the handle, and does not let go of when Windows asks: answered after {} ms: \
             {code:?}: {}",
            took.as_millis(),
            why.replace(&text(&places), "<places>")
        ));
        assert_eq!(code, ErrorCode::InUse, "{why}");
        assert!(why.contains(&quarantine::not_let_go()), "{why}");
        // Named by the service's Windows, to which this test is
        // another program.
        let named = why
            .split("names as having the file: ")
            .nth(1)
            .unwrap_or_default();
        assert!(
            named
                .split(", ")
                .any(|number| number == this_program.to_string()),
            "{why}"
        );
        assert!(
            took >= PATIENCE_WITH_A_HOLDER
                && took < PATIENCE_WITH_A_HOLDER + Duration::from_secs(5),
            "{took:?}"
        );
        assert!(hold.let_go(), "Windows asked the holder");
        assert_eq!(fs::read(&held).unwrap(), content);
        let taken = asked(&mut administrator, &held, Past::default()).unwrap();
        assert!(!held.exists());

        fs::write(&held, b"another file").unwrap();
        settled(&held);
        let hold = Holder::of(&held, GENERIC_READ, Hold::ForTheHandle).unwrap();
        let asked_at = Instant::now();
        let (code, why) =
            refused(administrator.quarantine_restore(taken.entry.entry.clone(), None, true));
        let took = asked_at.elapsed();
        say(&format!(
            "the same file put back in the place of one that is held so: answered after {} ms: \
             {code:?}: {}",
            took.as_millis(),
            why.replace(&text(&places), "<places>")
                .replace(&taken.entry.entry, "<entry>")
        ));
        assert_eq!(code, ErrorCode::InUse, "{why}");
        assert!(
            took >= PATIENCE_WITH_A_HOLDER
                && took < PATIENCE_WITH_A_HOLDER + Duration::from_secs(5),
            "{took:?}"
        );
        assert!(hold.let_go(), "Windows asked the holder");
        assert_eq!(fs::read(&held).unwrap(), b"another file");
        assert_eq!(
            names_in(&open)
                .iter()
                .filter(|name| name.starts_with(".warden-restore-"))
                .count(),
            0
        );
        let back = administrator
            .quarantine_restore(taken.entry.entry.clone(), None, true)
            .unwrap();
        assert!(back.replaced);
        assert_eq!(fs::read(&held).unwrap(), content);
    }

    if second::may_be_made() {
        let user = second::User::make();
        let logged_on = user.log_on();
        let stream = logged_on.act(|| endpoint.connect()).unwrap();
        let mut second_user = Client::connect(stream, "test").unwrap();
        let as_told = second_user.status().unwrap().caller.unwrap();
        assert_eq!(as_told.user, user.sid);
        assert!(!as_told.administrator);

        // A file that the user may delete: taken, for the user.
        let taken = asked(&mut second_user, &theirs, Past::default()).unwrap();
        say(&format!(
            "the second user's file, in a folder where users may change what is there: taken as {} bytes; told who asked: {}, told where it really was: {}",
            taken.entry.size,
            taken.entry.asked_by.is_some(),
            taken.entry.place.is_some()
        ));
        assert!(!theirs.exists());
        assert_eq!(taken.entry.path, text(&theirs));
        assert_eq!(taken.entry.asked_by, None);
        assert_eq!(taken.entry.place, None);
        let of_the_user = taken.entry;

        // A file that the user may read and not delete: the service
        // could remove it, and does not. It opens with the user's
        // rights, and those do not reach.
        let (code, why) = refused(asked(&mut second_user, &not_theirs, Past::default()));
        say(&format!(
            "a file that the second user may read and not delete: {code:?}: {}",
            why.replace(&text(&places), "<places>")
        ));
        assert_eq!(code, ErrorCode::NotWithTheseRights);
        assert_eq!(fs::read(&not_theirs).unwrap(), fixture(3, 30_000));

        // The same file through a junction that the user makes, in the
        // folder that is the user's to change: where the path leads is
        // opened with the user's rights too.
        let way = open.join("way");
        // With the one command that every user has for it, which is a
        // word of the command prompt and no program: from a file of
        // commands, as the test of the schedules has it.
        let link = open.join("link.cmd");
        fs::write(&link, "@mklink /J %1 %2\r\n").unwrap();
        let linked = user
            .run(&link, &[&text(&way), &text(&closed)], &open)
            .unwrap();
        let through = way.join("not-theirs.bin");
        let (code, why) = refused(asked(&mut second_user, &through, Past::default()));
        say(&format!(
            "the same file through a junction that the second user made (mklink ended with {}): {code:?}: {}",
            linked.code,
            why.replace(&text(&places), "<places>")
        ));
        assert_eq!(linked.code, 0, "{linked:?}");
        assert!(way.join("not-theirs.bin").exists());
        assert_eq!(code, ErrorCode::NotWithTheseRights);
        assert_eq!(fs::read(&not_theirs).unwrap(), fixture(3, 30_000));
        // An administrator is taken the same way to the same file, and
        // it goes: the path was no obstacle, the rights were.
        let by_an_administrator = asked(&mut administrator, &through, Past::default()).unwrap();
        assert!(!not_theirs.exists());
        assert_eq!(by_an_administrator.entry.path, text(&through));
        assert_eq!(
            by_an_administrator.entry.place.as_deref(),
            Some(text(&not_theirs).as_str())
        );

        // Who is told of what.
        let (entries, notes) = second_user.quarantine_list().unwrap();
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(entries, std::slice::from_ref(&of_the_user));
        let (entries, _) = administrator.quarantine_list().unwrap();
        let ids: Vec<&str> = entries.iter().map(|entry| entry.entry.as_str()).collect();
        assert_eq!(
            ids,
            [
                of_the_administrator.entry.as_str(),
                of_the_user.entry.as_str(),
                by_an_administrator.entry.entry.as_str()
            ]
        );
        let users = &entries[1];
        assert_eq!(users.asked_by.as_ref().unwrap().user, user.sid);
        assert!(!users.asked_by.as_ref().unwrap().administrator);
        assert_eq!(users.place.as_deref(), Some(text(&theirs).as_str()));
        // An entry that is not the user's is, for the user, not there:
        // in the same words as an identifier that no entry has.
        let nobodys = "0123456789abcdef";
        assert_ne!(of_the_administrator.entry, nobodys);
        let for_nobodys = refused(second_user.quarantine_info(nobodys.to_owned()));
        let for_another = refused(second_user.quarantine_info(of_the_administrator.entry.clone()));
        say(&format!(
            "the second user asks for an administrator's entry: {:?}: {}",
            for_another.0,
            for_another
                .1
                .replace(&of_the_administrator.entry, "<its identifier>")
        ));
        assert_eq!(for_nobodys.0, ErrorCode::NotFound);
        assert_eq!(for_another.0, ErrorCode::NotFound);
        assert_eq!(
            for_another.1.replace(&of_the_administrator.entry, nobodys),
            for_nobodys.1
        );

        // And the same through the command line, as a program of the
        // second user's.
        let warden = layout.command_line();
        let added = user
            .run(
                &warden,
                &["service", "quarantine", "add", &text(&theirs_too)],
                &open,
            )
            .unwrap();
        say(&format!(
            "`warden service quarantine add` as the second user ended with {}:\n{}{}",
            added.code,
            added.stdout.replace(&text(&places), "<places>"),
            added.stderr
        ));
        assert_eq!(added.code, 0, "{added:?}");
        assert!(added.stdout.contains("Quarantined"), "{added:?}");
        assert!(!theirs_too.exists());
        let listed = user
            .run(&warden, &["service", "quarantine", "list"], &open)
            .unwrap();
        assert_eq!(listed.code, 0, "{listed:?}");
        assert!(listed.stdout.contains(&of_the_user.entry), "{listed:?}");
        assert!(
            !listed.stdout.contains(&of_the_administrator.entry),
            "{listed:?}"
        );
        assert!(!listed.stdout.contains("asked by"), "{listed:?}");
        let not_shown = user
            .run(
                &warden,
                &["service", "quarantine", "info", &of_the_administrator.entry],
                &open,
            )
            .unwrap();
        assert_eq!(not_shown.code, 2, "{not_shown:?}");
        assert!(
            not_shown.stderr.contains("there is no quarantine entry"),
            "{not_shown:?}"
        );

        // The way back, with the same two users.
        //
        // The user asks for it, and for a removal: both are an
        // administrator's, in the same words whatever the user names,
        // so the answer says nothing about what is in the store.
        let answers: Vec<_> = [
            of_the_user.entry.as_str(),
            of_the_administrator.entry.as_str(),
            nobodys,
        ]
        .iter()
        .map(|entry| refused(second_user.quarantine_restore((*entry).to_owned(), None, false)))
        .collect();
        say(&format!(
            "the second user asks to have a file put back, three times: {:?}: {}",
            answers[0].0, answers[0].1
        ));
        assert_eq!(answers[0].0, ErrorCode::NeedsAdministrator);
        assert!(
            answers.iter().all(|answer| *answer == answers[0]),
            "{answers:?}"
        );
        let (code, _) = refused(second_user.quarantine_delete(of_the_user.entry.clone()));
        assert_eq!(code, ErrorCode::NeedsAdministrator);
        let by_the_command = user
            .run(
                &warden,
                &["service", "quarantine", "restore", &of_the_user.entry],
                &open,
            )
            .unwrap();
        say(&format!(
            "`warden service quarantine restore` as the second user ended with {}:\n{}",
            by_the_command.code, by_the_command.stderr
        ));
        assert_ne!(by_the_command.code, 0, "{by_the_command:?}");
        assert!(
            by_the_command.stderr.contains(
                "takes administrator rights at the service that is installed on this computer"
            ),
            "{by_the_command:?}"
        );
        assert!(!theirs.exists());

        // A folder that the user swaps for a junction between the
        // taking and the putting back, into the folder where users may
        // read and nothing else: what a program with more rights than
        // its caller is made to write through. The administrator's
        // putting back goes through no link, and says where one is.
        let swapped = open.join("swapped");
        fs::create_dir(&swapped).unwrap();
        let in_it = swapped.join("in-it.bin");
        fs::write(&in_it, fixture(5, 20_000)).unwrap();
        let of_the_swap = asked(&mut second_user, &in_it, Past::default())
            .unwrap()
            .entry;
        let swap = open.join("swap.cmd");
        fs::write(&swap, "@rmdir %1\r\n@mklink /J %1 %2\r\n").unwrap();
        let swapping = user
            .run(&swap, &[&text(&swapped), &text(&closed)], &open)
            .unwrap();
        assert_eq!(swapping.code, 0, "{swapping:?}");
        let in_closed = names_in(&closed);
        for overwrite in [false, true] {
            let (code, why) = refused(administrator.quarantine_restore(
                of_the_swap.entry.clone(),
                None,
                overwrite,
            ));
            if !overwrite {
                say(&format!(
                    "the second user swapped the folder of a taken file for a junction into \
                     a folder that users may only read (rmdir and mklink ended with {}); an \
                     administrator asks to have the file put back: {code:?}: {}",
                    swapping.code,
                    why.replace(&text(&places), "<places>")
                        .replace(&of_the_swap.entry, "<entry>")
                ));
            }
            assert_eq!(code, ErrorCode::ALinkOnTheWay, "{why}");
            assert!(
                why.contains("a link has the name \"swapped\" on the way to"),
                "{why}"
            );
        }
        assert_eq!(
            names_in(&closed),
            in_closed,
            "nothing is behind the junction"
        );
        // The administrator names another place, and the file goes
        // there.
        let elsewhere = open.join("put-elsewhere.bin");
        let back = administrator
            .quarantine_restore(of_the_swap.entry.clone(), Some(text(&elsewhere)), false)
            .unwrap();
        assert_eq!(back.path, text(&elsewhere));
        assert_eq!(fs::read(&elsewhere).unwrap(), fixture(5, 20_000));

        // The user's first file, put back by the administrator where
        // it really was.
        let back = administrator
            .quarantine_restore(of_the_user.entry.clone(), None, false)
            .unwrap();
        say(&format!(
            "an administrator puts the second user's file back where it really was: at {}; \
             notes: {:?}",
            back.path.replace(&text(&places), "<places>"),
            back.notes
        ));
        assert_eq!(back.path, text(&theirs));
        assert_eq!(fs::read(&theirs).unwrap(), fixture(1, 30_000));
        let (entries, _) = second_user.quarantine_list().unwrap();
        assert!(
            !entries.iter().any(|entry| entry.entry == of_the_user.entry),
            "{entries:?}"
        );

        // A file that the user made, and so owns. Whom Windows lets an
        // administrator make the owner of a file is Windows' to say:
        // the line says what it did.
        let copy = open.join("copy.cmd");
        fs::write(&copy, "@copy /b %1 %2 >nul\r\n").unwrap();
        let owned = open.join("owned.bin");
        let copied = user
            .run(&copy, &[&text(&theirs), &text(&owned)], &open)
            .unwrap();
        assert_eq!(copied.code, 0, "{copied:?}");
        let of_the_owned = asked(&mut second_user, &owned, Past::default())
            .unwrap()
            .entry;
        let back = administrator
            .quarantine_restore(of_the_owned.entry.clone(), None, false)
            .unwrap();
        say(&format!(
            "an administrator puts back a file that the second user made and owned; notes: {:?}",
            back.notes
        ));
        assert_eq!(fs::read(&owned).unwrap(), fixture(1, 30_000));
        assert!(
            back.notes
                .iter()
                .all(|note| note.contains("its owner was not")),
            "{:?}",
            back.notes
        );

        // And an entry is removed for good.
        let (removed, notes) = administrator
            .quarantine_delete(by_an_administrator.entry.entry.clone())
            .unwrap();
        assert_eq!(removed, by_an_administrator.entry.entry);
        assert_eq!(notes, Vec::<String>::new());
        drop(second_user);
        drop(logged_on);
        drop(user);
    } else {
        say("no second user may be made on this machine: that part did not run");
    }

    // The guards, asked by the installed service, which is the system.
    // Copies of files of Windows, outside of Windows' folder. Some
    // files of Windows carry their signature, and most are named in a
    // catalogue, which lists a file by its content and so vouches for
    // a copy of it too. Which of these three is signed how is this
    // Windows' to say.
    let mut by_a_catalogue = 0;
    let mut copies = Vec::new();
    for name in ["kernel32.dll", "cmd.exe", "notepad.exe"] {
        let of_windows = windows.join("System32").join(name);
        if !of_windows.is_file() {
            say(&format!("this Windows has no {name} in its folder"));
            continue;
        }
        let copy = open.join(format!("copy-of-{name}"));
        fs::copy(&of_windows, &copy).unwrap();
        let (code, why) = refused(asked(&mut administrator, &copy, Past::default()));
        say(&format!(
            "a copy of {name}: {code:?}: {}",
            why.replace(&text(&places), "<places>")
        ));
        assert_eq!(code, ErrorCode::LeftByAGuard, "{name}");
        assert!(
            why.ends_with("--even-if-signed-by-windows takes it all the same"),
            "{why}"
        );
        assert!(copy.exists());
        if why.contains("found in a catalogue of Windows") {
            by_a_catalogue += 1;
        }
        copies.push(copy);
    }
    assert!(!copies.is_empty());
    say(&if by_a_catalogue > 0 {
        format!(
            "{by_a_catalogue} of the {} copies were known by a catalogue, which the guard asks by the content of what it holds, and by no name",
            copies.len()
        )
    } else {
        "a file that only a catalogue vouches for: NOT SHOWN, every copy carries its signature on this Windows"
            .to_owned()
    });
    // With the word, a file goes.
    let waved = Past {
        system_files: true,
        boot_drivers: false,
    };
    asked(&mut administrator, &copies[0], waved).unwrap();
    assert!(!copies[0].exists());

    // The file of a driver that Windows would load while it starts,
    // registered for this test and removed again.
    let mut drivers_taken = 0;
    if scene::may_change_the_machine() {
        let driver = scene::BootDriver::register();
        let file = driver.file();
        let (code, why) = refused(asked(&mut administrator, file, Past::default()));
        say(&format!(
            "the file of a driver that is loaded at boot: {code:?}: {why}"
        ));
        assert_eq!(code, ErrorCode::LeftByAGuard);
        assert!(
            why.contains(&format!(
                "Windows loads it as the driver {} while it starts",
                scene::BOOT_DRIVER
            )) && why.ends_with("--even-if-loaded-at-boot takes it all the same"),
            "{why}"
        );
        assert!(file.exists());
        let waved = Past {
            system_files: false,
            boot_drivers: true,
        };
        let taken = asked(&mut administrator, file, waved).unwrap();
        say(&format!(
            "the same with the word for it: taken, {} bytes, really at {}",
            taken.entry.size,
            taken.entry.place.as_deref().unwrap_or("?")
        ));
        assert!(!file.exists());
        drivers_taken = 1;
    } else {
        say("no driver may be registered on this machine: that part did not run");
    }

    // The service's log has each taking, with who asked, each file
    // that was put back and each entry that was removed: what is in
    // the store is what is left of them.
    let log = fs::read_to_string(layout.log()).unwrap();
    let count = |what: &str| {
        log.lines()
            .filter(|line| line.contains("quarantine: ") && line.contains(what))
            .count()
    };
    let takings = count(" took ");
    let put_back = count(" put the file of entry ");
    let removed_for_good = count(" removed entry ");
    // And the link that the second user put where a folder was, if
    // there was a second user: once for each time that the
    // administrator asked.
    let links = count(" and it was not: a link has the name \"swapped\" on the way to ");
    say(&format!(
        "the service's log has {links} lines about a link where a folder was"
    ));
    assert_eq!(links, if second::may_be_made() { 2 } else { 0 }, "{log}");
    say(&format!(
        "the service's log has {takings} takings, {put_back} files put back and \
         {removed_for_good} entries removed for good"
    ));
    let in_the_store = fs::read_dir(store.join("items")).unwrap().count();
    assert_eq!(takings - put_back - removed_for_good, in_the_store, "{log}");
    assert!(in_the_store >= 2 + drivers_taken);

    // Uninstalled, with what the service kept: the quarantine holds
    // entries, so it stays where it is, and the answer says so.
    drop(administrator);
    let removed = installed::uninstall(true).unwrap();
    say(&format!(
        "uninstalled with what it kept; left: {:?}",
        removed.left
    ));
    assert!(removed.was_registered);
    assert!(
        removed
            .left
            .iter()
            .any(|(path, why)| path == &store && why.contains("the quarantine holds entries")),
        "{:?}",
        removed.left
    );
    assert_eq!(
        fs::read_dir(store.join("items")).unwrap().count(),
        in_the_store
    );
    // The entries are this test's own files. Removed by hand, the rest
    // goes: an empty folder is all that was left around them.
    fs::remove_dir_all(&store).unwrap();
    let removed = installed::uninstall(true).unwrap();
    assert!(removed.left.is_empty(), "{:?}", removed.left);
    assert!(!layout.state.exists());
}
