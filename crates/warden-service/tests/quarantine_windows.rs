//! Taking a file into the service's quarantine, where only a Windows
//! can say what happens: a program that runs from the file, a second
//! name with a program on it, a program that only reads the file, the
//! marks that Windows keeps with a file, and media with the file
//! systems of a stick and of a disc.
//!
//! The service is the real one, in memory, with a caller that is who
//! the test says. The files are real, and so are the programs: a copy
//! of this test's own program, started with a word that makes it sleep,
//! hold nothing, or read one file. What a trial asked Windows before
//! anything was built, these tests ask of what was built.
//!
//! What they print is quoted in the documents, from a run of the
//! continuous integration.
//!
//! The first tests change nothing on the machine: they write files into
//! a folder of their own and start a copy of this program from it. The
//! last has Windows make disks, and runs only where `WARDEN_DISK_TESTS`
//! says that the machine may be changed.
//!
//! Nothing here is malware: see `common`.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs::{self, File};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use warden_ipc::{Client, ClientError, ErrorCode, Past, Taken, memory};
use warden_quarantine::{EntryInfo, Quarantine};
use warden_service::Server;
use warden_service::quarantine::{PATIENCE_WITH_A_HOLDER, not_let_go};
use windows_sys::Win32::Foundation::GENERIC_READ;

use common::holding::{Hold, Holder, settled, under};
use common::media::{Disc, Disk, may_be_changed, tool};
use common::taking::{PATIENCE, Scene, asked, config, hex, refused, service};
use common::{Counted, Lends, administrator, caller_from, caller_lending, fixture, text, user};

/// What the copy of this program is told so that it sleeps and does
/// nothing else.
const SLEEPS: &str = "taking-sleeper-sleeps";

/// The same, and it opens the file whose path follows the word, to
/// read, and shares it with everybody.
const READS: &str = "taking-sleeper-reads=";

/// How long the sleeper sleeps. The tests end it long before.
const SLEEP: Duration = Duration::from_secs(180);

/// One line of what a test saw, for the documents.
fn say(what: &str) {
    println!("TAKING {what}");
}

/// Where a copy of this program writes its number when it is ready.
fn number_file(copy: &Path) -> PathBuf {
    copy.with_extension("pid")
}

/// A copy of this program that sleeps, ended when this goes.
struct Sleeper {
    child: Child,
}

impl Sleeper {
    /// Starts the copy of this program at `copy` with `word`, and waits
    /// until it says that it is ready.
    fn start(copy: &Path, word: &str) -> Self {
        let _ = fs::remove_file(number_file(copy));
        let child = Command::new(copy)
            .args(["the_program_that_sleeps", "--exact", "--nocapture", word])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();
        while !number_file(copy).is_file() {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "the copy of this program at {} did not say that it is ready",
                copy.display()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        Self { child }
    }

    fn number(&self) -> u32 {
        self.child.id()
    }

    /// Ends the program, and waits until it has ended.
    fn end(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Not a test of anything: what a copy of this program does when a test
/// starts it. It opens another file to read if it was told which,
/// writes its number beside itself, and sleeps. Run with the other
/// tests it returns at once.
#[test]
fn the_program_that_sleeps() {
    let arguments: Vec<String> = std::env::args().collect();
    let reads = arguments
        .iter()
        .find_map(|argument| argument.strip_prefix(READS));
    if reads.is_none() && !arguments.iter().any(|argument| argument == SLEEPS) {
        return;
    }
    // Shared with everybody: it only reads, and keeps nobody out.
    let _read = reads.map(|other| {
        File::options()
            .read(true)
            .share_mode(7)
            .open(other)
            .unwrap()
    });
    let own = std::env::current_exe().unwrap();
    fs::write(number_file(&own), std::process::id().to_string()).unwrap();
    std::thread::sleep(SLEEP);
}

/// A copy of this test's program at `at`.
fn a_program_at(at: &Path) {
    fs::copy(std::env::current_exe().unwrap(), at).unwrap();
}

/// Asks until the file is taken, for as long as a file is given to be
/// let go: Windows can keep a program's file for a moment after the
/// program has ended.
fn taken_at_last(caller: &mut Client<memory::Stream>, path: &Path) -> (Taken, u32) {
    let started = Instant::now();
    let mut tries = 0;
    loop {
        tries += 1;
        match asked(caller, path, Past::default(), None) {
            Ok(taken) => return (taken, tries),
            Err(ClientError::Service {
                code: ErrorCode::InUse,
                ..
            }) if started.elapsed() < PATIENCE => {
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(other) => panic!("{}: {other:?}", path.display()),
        }
    }
}

/// Takes the file at `path`, and says with how many openings as the
/// caller the request that took it was made. A request that found the
/// file held by another program for a moment is asked again, and its
/// openings are not counted.
fn taken_and_counted(
    caller: &mut Client<memory::Stream>,
    rights: &Counted,
    path: &Path,
) -> (Taken, usize) {
    let started = Instant::now();
    loop {
        let before = rights.taken();
        match caller.quarantine_add(text(path), Past::default(), None) {
            Ok(taken) => return (taken, rights.taken() - before),
            Err(ClientError::Service {
                code: ErrorCode::InUse,
                message,
            }) if message.contains("holds it so that it cannot be opened")
                && started.elapsed() < PATIENCE =>
            {
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(other) => panic!("{}: {other:?}", path.display()),
        }
    }
}

/// The entries of the store, read from the disk after the service has
/// let go of it.
fn entries_on_the_disk(scene: &Scene, server: &Server) -> Vec<EntryInfo> {
    server.stop();
    let started = Instant::now();
    loop {
        match Quarantine::open_keeping_to_itself(scene.store()) {
            Ok((store, _)) => {
                return store
                    .list()
                    .unwrap()
                    .entries
                    .into_iter()
                    .map(|entry| entry.info)
                    .collect();
            }
            Err(error) => {
                assert!(started.elapsed() < Duration::from_secs(20), "{error}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[test]
fn a_program_that_runs_from_the_file_keeps_it_and_after_its_end_the_file_goes() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut alice, _a) = caller_from(&server, user("alice"));

    let program = scene.root.join("files").join("runs.exe");
    a_program_at(&program);
    let size = fs::metadata(&program).unwrap().len();
    let sleeper = Sleeper::start(&program, SLEEPS);

    // While it runs: refused, with the one code for that, and the
    // program's number among those that Windows names.
    let (code, why) = refused(asked(&mut alice, &program, Past::default(), None));
    say(&format!(
        "a file that a program runs from, program {}: {code:?}: {}",
        sleeper.number(),
        why.replace(&text(&program), "<the file>")
    ));
    assert_eq!(code, ErrorCode::InUse);
    assert!(
        why.contains("it could not be removed from its place: a program uses it"),
        "{why}"
    );
    assert!(
        why.contains(&sleeper.number().to_string()),
        "the program that runs from it is not named: {why}"
    );
    // Neither an entry nor a changed file, and the program runs on.
    assert_eq!(fs::metadata(&program).unwrap().len(), size);
    scene.the_store_holds_nothing();
    assert_eq!(alice.quarantine_list().unwrap().0, []);

    // After its end the file goes.
    sleeper.end();
    let (taken, tries) = taken_at_last(&mut alice, &program);
    say(&format!(
        "the same file after the program's end: taken at try {tries}, {} bytes",
        taken.entry.size
    ));
    assert_eq!(taken.entry.size, size);
    assert!(!program.exists());
    scene.the_store_holds_nothing_but(1);
}

#[test]
fn a_second_name_with_a_program_on_it_keeps_the_file_whichever_name_is_given() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut root, _r) = caller_from(&server, administrator("root"));

    let given = scene.root.join("files").join("given.exe");
    let other = scene.root.join("files").join("other.exe");
    a_program_at(&given);
    fs::hard_link(&given, &other).unwrap();
    // The program runs from the other name.
    let sleeper = Sleeper::start(&other, SLEEPS);

    let (code, why) = refused(asked(&mut root, &given, Past::default(), None));
    say(&format!(
        "a file with two names, a program running from the one that was not given: {code:?}: {}",
        why.replace(&text(&given), "<the file>")
    ));
    assert_eq!(code, ErrorCode::InUse);
    assert!(given.exists() && other.exists());
    scene.the_store_holds_nothing();

    sleeper.end();
    let (taken, tries) = taken_at_last(&mut root, &given);
    say(&format!(
        "the same after the program's end: taken at try {tries}; other names: {}; named to an administrator: {}",
        taken.entry.other_names,
        taken.names.len()
    ));
    // The name that was given is gone, the other still leads to the
    // content, and an administrator is told which it is.
    assert!(!given.exists());
    assert!(other.exists());
    assert_eq!(taken.entry.other_names, 1);
    assert_eq!(taken.names, [text(&other)]);
}

#[test]
fn a_program_that_only_reads_the_file_does_not_keep_it_and_the_name_is_gone_at_once() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut alice, _a) = caller_from(&server, user("alice"));

    let content = fixture(1, 50_000);
    let read = scene.file("read.bin", &content);
    let reader = scene.root.join("reader.exe");
    a_program_at(&reader);
    let sleeper = Sleeper::start(&reader, &format!("{READS}{}", text(&read)));

    let taken = asked(&mut alice, &read, Past::default(), None).unwrap();
    assert_eq!(taken.entry.sha256, hex(&warden_engine::sha256(&content)));
    // The name is gone while the reader still has the file: nothing is
    // listed under it, and a new file can take it.
    let listed = fs::read_dir(scene.root.join("files"))
        .unwrap()
        .any(|entry| entry.unwrap().file_name() == "read.bin");
    let made = fs::write(&read, b"a new file under the name");
    say(&format!(
        "a file that program {} only reads: taken; its name is listed afterwards: {listed}; a new file under the name: {}",
        sleeper.number(),
        made.as_ref()
            .map_or_else(ToString::to_string, |()| "made".to_owned())
    ));
    assert!(!listed);
    made.unwrap();
    assert_eq!(fs::read(&read).unwrap(), b"a new file under the name");
    sleeper.end();
}

#[test]
fn what_windows_keeps_with_a_file_is_in_the_entry_and_a_read_only_file_goes_with_its_mark() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let rights = Counted::new();
    let (mut alice, _a) = caller_lending(&server, user("alice"), Lends::These(rights.clone()));

    // A plain file: three openings as the caller, which are the folder,
    // the file, and the stream beside its content, which is not there.
    let plain = scene.file("plain.bin", &fixture(1, 1_000));
    let (of_plain, for_a_plain_file) = taken_and_counted(&mut alice, &rights, &plain);
    let of_plain = of_plain.entry;
    assert_eq!(of_plain.notes, Vec::<String>::new());

    // A file with the mark of the internet, which is a stream beside
    // its content.
    let marked = scene.file("marked.bin", &fixture(2, 2_000));
    let mark = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/x\r\n";
    fs::write(format!("{}:Zone.Identifier", text(&marked)), mark).unwrap();
    let of_marked = asked(&mut alice, &marked, Past::default(), None)
        .unwrap()
        .entry;

    // A read-only file: the newer way to remove passes over the mark,
    // so nothing more is opened for it.
    let read_only = scene.file("read-only.bin", &fixture(3, 3_000));
    let mut permissions = fs::metadata(&read_only).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&read_only, permissions).unwrap();
    let (of_read_only, for_a_read_only_file) = taken_and_counted(&mut alice, &rights, &read_only);
    let of_read_only = of_read_only.entry;
    assert!(!plain.exists() && !marked.exists() && !read_only.exists());
    say(&format!(
        "openings with the caller's rights on: {for_a_plain_file} for a plain file, {for_a_read_only_file} for a read-only one"
    ));
    assert_eq!(for_a_plain_file, 3);
    assert_eq!(for_a_read_only_file, 3);

    // What is in the entries, as the disk has them.
    let entries = entries_on_the_disk(&scene, &server);
    let of = |id: &str| {
        entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap()
            .windows
            .clone()
            .unwrap()
    };
    let (plain, marked, read_only) = (
        of(&of_plain.entry),
        of(&of_marked.entry),
        of(&of_read_only.entry),
    );
    say(&format!(
        "kept with a plain file: attributes {:#x}, access rights: {}, mark of the internet: {}",
        plain.attributes,
        plain.security_descriptor.is_some(),
        plain.zone_identifier.is_some()
    ));
    say(&format!(
        "kept with a file from the internet: the mark, {} bytes; with a read-only file: attributes {:#x}",
        marked
            .zone_identifier
            .as_ref()
            .map_or(0, |mark| mark.len() / 2),
        read_only.attributes
    ));
    assert!(plain.security_descriptor.is_some());
    assert_eq!(plain.zone_identifier, None);
    assert_eq!(plain.attributes & 1, 0);
    assert_eq!(marked.zone_identifier, Some(hex(mark)));
    assert_eq!(read_only.attributes & 1, 1, "the read-only mark is kept");
}

#[test]
fn a_file_that_a_program_holds_or_writes_to_is_not_waited_for() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let path = scene.file("held.bin", &fixture(1, 4_000));

    for (what, share, write) in [
        ("holds and shares with nobody", 0, false),
        ("has open to write, and shares with everybody", 7, true),
    ] {
        let held = File::options()
            .read(true)
            .write(write)
            .share_mode(share)
            .open(&path)
            .unwrap();
        // Asked once: this is the answer that the helper would wait
        // out.
        let (code, why) = refused(alice.quarantine_add(text(&path), Past::default(), None));
        say(&format!(
            "a file that another program {what}: {code:?}: {}",
            why.replace(&text(&path), "<the file>")
        ));
        assert_eq!(code, ErrorCode::InUse, "{what}");
        assert!(
            why.contains("another program holds it so that it cannot be opened to be taken"),
            "{why}"
        );
        drop(held);
    }
    assert_eq!(fs::read(&path).unwrap(), fixture(1, 4_000));
    scene.the_store_holds_nothing();
    // Let go, it is taken.
    asked(&mut alice, &path, Past::default(), None).unwrap();
    assert!(!path.exists());
}

/// What a program holds that wants Windows to ask it before anybody
/// else opens a file: a batch oplock, here on one stream of a file.
/// It is held until this goes.
#[allow(unsafe_code)]
mod oplock {
    use std::fs::File;
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
    use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
    use windows_sys::Win32::System::Ioctl::FSCTL_REQUEST_BATCH_OPLOCK;
    use windows_sys::Win32::System::Threading::CreateEventW;

    pub struct Held {
        // Closing the stream gives the oplock back, and the request
        // that is still waiting ends with it.
        stream: Option<File>,
        event: HANDLE,
    }

    impl Held {
        /// Asks for a batch oplock on what `path` names, which can be a
        /// stream of a file.
        pub fn on(path: &str) -> io::Result<Self> {
            let stream = File::options()
                .read(true)
                .custom_flags(FILE_FLAG_OVERLAPPED)
                .open(path)?;
            // SAFETY: no attributes and no name; a handle comes back,
            // or null.
            let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            // Windows writes into this when the request ends, whenever
            // that is: it is never given back, which costs a test a few
            // bytes and spares it the question of when it is safe to.
            // SAFETY: a structure of numbers and one handle, for which
            // all zeroes is a value.
            let waiting: &'static mut OVERLAPPED =
                Box::leak(Box::new(unsafe { std::mem::zeroed() }));
            waiting.hEvent = event;
            // SAFETY: the stream is open for requests that end later,
            // the request takes and gives no buffer, and `waiting`
            // lives for as long as the program.
            let answered = unsafe {
                DeviceIoControl(
                    stream.as_raw_handle(),
                    FSCTL_REQUEST_BATCH_OPLOCK,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    ptr::from_mut(waiting),
                )
            };
            let error = io::Error::last_os_error();
            // The request ends when the oplock is broken. That it is
            // still waiting is the oplock, held.
            if answered == 0 && error.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
                Ok(Self {
                    stream: Some(stream),
                    event,
                })
            } else {
                // SAFETY: the event is ours and is not used again.
                unsafe { CloseHandle(event) };
                Err(if answered == 0 {
                    error
                } else {
                    io::Error::other("Windows answered the request at once, so no oplock is held")
                })
            }
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            drop(self.stream.take());
            // SAFETY: the event is ours, and the request that named it
            // has ended with the stream's handle.
            unsafe { CloseHandle(self.event) };
        }
    }
}

#[test]
fn a_program_that_holds_the_stream_beside_the_content_does_not_hold_up_the_service() {
    // The mark of a file from the internet lies in a stream beside the
    // content, and the service opens that stream from the file. A
    // program can hold the stream alone, in the way that has Windows
    // ask the holder before anybody else gets it, and the file's own
    // opening does not touch that. A review found that the service
    // waited there for as long as the program liked, with the file
    // held against everybody. It does not wait: the file is in use.
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut alice, _a) = caller_from(&server, user("alice"));
    let path = scene.file("marked.bin", &fixture(1, 4_000));
    let stream = format!("{}:Zone.Identifier", text(&path));
    fs::write(&stream, b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();

    // What looks at every new file has to have let go of the stream
    // before an oplock is given for it.
    let started = Instant::now();
    let held = loop {
        match oplock::Held::on(&stream) {
            Ok(held) => break held,
            Err(error) if started.elapsed() < PATIENCE => {
                let _ = error;
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(error) => panic!("no oplock on the stream: {error}"),
        }
    };
    let asked_at = Instant::now();
    let (code, why) = refused(alice.quarantine_add(text(&path), Past::default(), None));
    let took = asked_at.elapsed();
    say(&format!(
        "a file whose stream beside the content another program holds with a batch oplock: answered after {} ms: {code:?}: {}",
        took.as_millis(),
        why.replace(&text(&path), "<the file>")
    ));
    assert_eq!(code, ErrorCode::InUse);
    assert!(
        why.contains("another program holds a part of it so that it cannot be read to be taken"),
        "{why}"
    );
    assert!(
        took < Duration::from_secs(3),
        "the service waited {took:?} for whoever holds the stream"
    );
    assert_eq!(fs::read(&path).unwrap(), fixture(1, 4_000));
    scene.the_store_holds_nothing();

    // Let go, the file is taken, with its mark.
    drop(held);
    let taken = asked(&mut alice, &path, Past::default(), None).unwrap();
    assert!(!path.exists());
    let entries = entries_on_the_disk(&scene, &server);
    let kept = entries
        .iter()
        .find(|entry| entry.id == taken.entry.entry)
        .unwrap()
        .windows
        .clone()
        .unwrap();
    assert_eq!(
        kept.zone_identifier,
        Some(hex(b"[ZoneTransfer]\r\nZoneId=3\r\n"))
    );
}

#[test]
fn a_program_that_is_asked_before_the_file_goes_does_not_hold_up_the_service() {
    // A program can hold a file so that others go on reading it, and
    // so that Windows asks the holder before the file is removed under
    // it. Windows waits for the holder's answer with no limit of its
    // own. The service's opening of the file does not end such a hold,
    // so the first call that waits is the removal, when the copy is in
    // the store already. An opening can be told not to wait; a removal
    // cannot.
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut alice, _a) = caller_from(&server, user("alice"));

    // What a removal does that nobody keeps from waiting: a file under
    // such a hold, removed the way that every program removes one.
    let control = scene.file("control.bin", &fixture(2, 2_000));
    settled(&control);
    let hold = Holder::of(&control, GENERIC_READ, Hold::ForTheHandle).unwrap();
    let plain = {
        let control = control.clone();
        under(hold, Duration::from_secs(2), move || {
            fs::remove_file(control).map_err(|error| error.to_string())
        })
    };
    say(&format!(
        "a file that a program holds for reading and for the handle, and the program does not \
         answer: a removal as any program makes it: {}; it said: {:?}",
        plain.in_words(),
        plain.said
    ));

    // The service, asked to take a file that is held so.
    let content = fixture(3, 4_000);
    let path = scene.file("held.bin", &content);
    settled(&path);
    let hold = Holder::of(&path, GENERIC_READ, Hold::ForTheHandle).unwrap();
    let asked_at = Instant::now();
    let answer = asked(&mut alice, &path, Past::default(), None);
    let took = asked_at.elapsed();
    say(&format!(
        "the service, asked to take a file that is held so: answered after {} ms: {}; Windows \
         {} the holder, which is a thread of this test's own program, number {}",
        took.as_millis(),
        match &answer {
            Ok(_) => "taken".to_owned(),
            Err(ClientError::Service { code, message }) =>
                format!("{code:?}: {}", message.replace(&text(&path), "<the file>")),
            Err(other) => format!("{other:?}"),
        },
        if hold.was_told() {
            "told"
        } else {
            "did not tell"
        },
        std::process::id()
    ));
    // Whatever Windows does with such a hold, the service does not
    // wait for as long as the holder likes.
    assert!(
        took < PATIENCE_WITH_A_HOLDER + Duration::from_secs(5),
        "the service waited {took:?} for whoever holds the file"
    );
    if !plain.waited_for_the_holder {
        // This Windows did not wait for the holder, so nothing kept
        // the service either: said above, and nothing more to hold it
        // to.
        drop(hold);
        return;
    }
    // Windows waits for such a holder. The service gave the removal
    // up, the file is where it was, and nothing of it is in the store.
    let (code, why) = refused(answer);
    assert_eq!(code, ErrorCode::InUse, "{why}");
    assert!(
        why.contains(&format!(
            "it could not be removed from its place: {}",
            not_let_go()
        )),
        "{why}"
    );
    assert!(took >= PATIENCE_WITH_A_HOLDER, "{took:?}");
    assert!(hold.was_told(), "Windows asked the holder");
    assert_eq!(fs::read(&path).unwrap(), content);
    scene.the_store_holds_nothing();

    // Let go, the file is taken.
    hold.let_go();
    asked(&mut alice, &path, Past::default(), None).unwrap();
    assert!(!path.exists());
    scene.the_store_holds_nothing_but(1);

    // And a holder that lets go when Windows tells it, as a program
    // does that holds files so to be quicker with them: the removal
    // waits for that moment, nothing is given up, and the file is
    // taken.
    let polite = scene.file("polite.bin", &fixture(4, 3_000));
    settled(&polite);
    let hold = Holder::letting_go_when_told(&polite, GENERIC_READ, Hold::ForTheHandle).unwrap();
    let asked_at = Instant::now();
    let answer = asked(&mut alice, &polite, Past::default(), None);
    let took = asked_at.elapsed();
    let told = hold.let_go();
    say(&format!(
        "a file that is held so by a program that lets go when Windows tells it: {} after {} \
         ms; Windows {} the holder",
        match &answer {
            Ok(_) => "taken".to_owned(),
            Err(error) => format!("{error:?}"),
        },
        took.as_millis(),
        if told { "told" } else { "did not tell" }
    ));
    answer.unwrap();
    assert!(told, "Windows asked the holder");
    assert!(!polite.exists());
    assert!(took < PATIENCE_WITH_A_HOLDER, "{took:?}");
    scene.the_store_holds_nothing_but(2);

    // And the other kind of hold, the whole file, which Windows gives
    // to a program that has the file to itself and asks about before
    // anybody else opens it. That is ended by an opening, and the
    // service's opening is told not to wait: answered at once.
    let content = fixture(5, 3_000);
    let whole = scene.file("whole.bin", &content);
    settled(&whole);
    let hold = Holder::of(&whole, GENERIC_READ, Hold::Whole).unwrap();
    let asked_at = Instant::now();
    let answer = alice.quarantine_add(text(&whole), Past::default(), None);
    let took = asked_at.elapsed();
    let told = hold.let_go();
    say(&format!(
        "a file that a program holds whole and does not let go of: answered after {} ms: {}; \
         Windows {} the holder",
        took.as_millis(),
        match &answer {
            Ok(_) => "taken".to_owned(),
            Err(ClientError::Service { code, message }) =>
                format!("{code:?}: {}", message.replace(&text(&whole), "<the file>")),
            Err(other) => format!("{other:?}"),
        },
        if told { "told" } else { "did not tell" }
    ));
    let (code, why) = refused(answer);
    assert_eq!(code, ErrorCode::InUse, "{why}");
    assert!(
        took < Duration::from_secs(3),
        "the service waited {took:?} for whoever holds the file"
    );
    assert_eq!(fs::read(&whole).unwrap(), content);
    scene.the_store_holds_nothing_but(2);
}

#[test]
fn a_link_under_the_name_is_refused_and_a_junction_on_the_way_is_gone_through() {
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut root, _r) = caller_from(&server, administrator("root"));
    let files = scene.root.join("files");
    let target = scene.file("target.bin", b"what the link leads to");

    // A symbolic link takes a right that not every user has: where
    // this one has not, that part is said and left.
    match std::os::windows::fs::symlink_file(&target, files.join("link.bin")) {
        Ok(()) => {
            let (code, why) = refused(asked(
                &mut root,
                &files.join("link.bin"),
                Past::default(),
                None,
            ));
            say(&format!(
                "a symbolic link under the name: {code:?}: {}",
                why.replace(&text(&files), "<the folder>")
            ));
            assert_eq!(code, ErrorCode::NotFound);
            assert!(
                why.ends_with("it is a link, and a link is not gone through: name the file itself"),
                "{why}"
            );
            assert_eq!(fs::read(&target).unwrap(), b"what the link leads to");
            assert!(files.join("link.bin").is_symlink());
        }
        Err(error) => say(&format!(
            "a symbolic link under the name: not tried, this user may not make one ({error})"
        )),
    }

    // A junction on the way is the caller's own path, and is gone
    // through. The entry says what the file was called, and where it
    // really was.
    let way = scene.root.join("way");
    let (made, said) = tool("cmd", &["/c", "mklink", "/J", &text(&way), &text(&files)]);
    assert!(made, "{said}");
    let through = way.join("target.bin");
    let taken = asked(&mut root, &through, Past::default(), None).unwrap();
    say(&format!(
        "a file behind a junction on the way: taken; called {}, really at {}",
        taken.entry.path.replace(&text(&scene.root), "<scene>"),
        taken
            .entry
            .place
            .as_deref()
            .unwrap_or("?")
            .replace(&text(&scene.root), "<scene>")
    ));
    assert_eq!(taken.entry.path, text(&through));
    assert_eq!(taken.entry.place.as_deref(), Some(text(&target).as_str()));
    assert!(!target.exists());
    // The junction itself is no file.
    let (code, _) = refused(asked(&mut root, &way, Past::default(), None));
    assert_eq!(code, ErrorCode::NotFound);
    assert!(way.exists());
}

#[test]
fn a_file_that_windows_keeps_in_another_form_is_taken_as_its_content() {
    // The reason for the way the file is opened: what the quarantine
    // holds has to be the file's content, also where Windows keeps the
    // file compressed and puts its content together for whoever reads.
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let (mut alice, _a) = caller_from(&server, user("alice"));
    // Content that can be made smaller, so that Windows does.
    let content: Vec<u8> = (0..400_000_u32).map(|at| (at / 4_000) as u8).collect();
    for (name, arguments) in [
        ("compressed.bin", &["/c"][..]),
        ("compressed-as-a-program.bin", &["/c", "/exe:xpress4k"][..]),
    ] {
        let path = scene.file(name, &content);
        let mut all: Vec<&str> = arguments.to_vec();
        let written = text(&path);
        all.push(&written);
        let (ok, said) = tool("compact", &all);
        let attributes = {
            use std::os::windows::fs::MetadataExt;
            fs::metadata(&path).unwrap().file_attributes()
        };
        let taken = asked(&mut alice, &path, Past::default(), None).unwrap();
        say(&format!(
            "`compact {}` on a file ended {}, attributes {attributes:#x}; taken: {} bytes, the content's hash: {}",
            arguments.join(" "),
            if ok { "well" } else { "badly" },
            taken.entry.size,
            taken.entry.sha256 == hex(&warden_engine::sha256(&content))
        ));
        assert!(ok, "{said}");
        assert_eq!(taken.entry.size, 400_000, "{name}");
        assert_eq!(
            taken.entry.sha256,
            hex(&warden_engine::sha256(&content)),
            "{name}"
        );
        assert!(!path.exists());
    }
}

#[test]
fn on_the_file_systems_of_a_stick_the_usual_removal_and_on_a_disc_none() {
    if !may_be_changed() {
        println!(
            "not run: this test has Windows make disks, and does so only where \
             WARDEN_DISK_TESTS says that the machine may be changed"
        );
        return;
    }
    let scene = Scene::new();
    let (server, _log) = service(&scene, config(), |server| server);
    let rights = Counted::new();
    let (mut root, _r) =
        caller_lending(&server, administrator("root"), Lends::These(rights.clone()));
    let reader = scene.root.join("reader.exe");
    a_program_at(&reader);

    for file_system in ["fat32", "exfat"] {
        let mut disk = Disk::make(&scene.root, file_system);
        let top = disk.top();
        let on_it = |name: &str, content: &[u8]| {
            let path = top.join(name);
            fs::write(&path, content).unwrap();
            path
        };

        // A plain file: taken the usual way, and the entry says what
        // was not there to keep.
        let plain = on_it("plain.bin", &fixture(1, 10_000));
        let (taken, openings) = taken_and_counted(&mut root, &rights, &plain);
        say(&format!(
            "[{file_system}] a plain file: taken with {openings} openings as the caller; notes: {:?}",
            taken.entry.notes
        ));
        assert_eq!(openings, 2, "the folder and the file");
        assert!(!plain.exists());
        assert_eq!(taken.entry.notes.len(), 2, "{:?}", taken.entry.notes);
        assert!(
            taken.entry.notes[0].contains("keeps no mark of where a file came from"),
            "{:?}",
            taken.entry.notes
        );
        assert!(
            taken.entry.notes[1].contains("keeps no owner and no access rights for a file"),
            "{:?}",
            taken.entry.notes
        );

        // A read-only file: the mark is taken off first, through a
        // second opening, and the file goes.
        let read_only = on_it("read-only.bin", &fixture(2, 10_000));
        let mut permissions = fs::metadata(&read_only).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&read_only, permissions).unwrap();
        let (_, openings) = taken_and_counted(&mut root, &rights, &read_only);
        say(&format!(
            "[{file_system}] a read-only file: taken with {openings} openings as the caller"
        ));
        assert_eq!(
            openings, 3,
            "and the second opening that takes the mark off"
        );
        assert!(!read_only.exists());

        // A read-only file that a program reads: the removal is taken
        // back and the mark put back, because the name would stay for
        // as long as the reader has the file.
        let read = on_it("read.bin", &fixture(3, 10_000));
        let mut permissions = fs::metadata(&read).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&read, permissions).unwrap();
        let sleeper = Sleeper::start(&reader, &format!("{READS}{}", text(&read)));
        let (code, why) = refused(asked(&mut root, &read, Past::default(), None));
        say(&format!(
            "[{file_system}] a read-only file that program {} reads: {code:?}: {}",
            sleeper.number(),
            why.replace(&text(&read), "<the file>")
        ));
        assert_eq!(code, ErrorCode::InUse, "{file_system}");
        assert!(why.contains(&sleeper.number().to_string()), "{why}");
        assert_eq!(fs::read(&read).unwrap(), fixture(3, 10_000));
        assert!(
            fs::metadata(&read).unwrap().permissions().readonly(),
            "the mark is back"
        );
        sleeper.end();
        let (_, tries) = taken_at_last(&mut root, &read);
        say(&format!(
            "[{file_system}] the same after the reader's end: taken at try {tries}"
        ));
        assert!(!read.exists());

        if let Err(why) = disk.take_away() {
            panic!("the disk with {file_system} stays: {why}");
        }
    }

    // A disc can only be read: the refusal is one of its own, by what
    // the volume says, before the file is asked for.
    let from = scene.root.join("for-the-disc");
    fs::create_dir(&from).unwrap();
    fs::write(from.join("on-a-disc.bin"), fixture(4, 10_000)).unwrap();
    let mut disc = Disc::make(&scene.root, &from, "disc", 4);
    let on_the_disc = disc.top().join("on-a-disc.bin");
    let before = rights.taken();
    let (code, why) = refused(asked(&mut root, &on_the_disc, Past::default(), None));
    say(&format!(
        "[a disc with {}] a file: {code:?} after {} opening as the caller: {}",
        disc.called,
        rights.taken() - before,
        why.replace(&text(&on_the_disc), "<the file>")
    ));
    assert_eq!(code, ErrorCode::ReadOnlyMedium);
    assert_eq!(
        rights.taken() - before,
        1,
        "the file itself is not asked for"
    );
    assert!(on_the_disc.exists());
    if let Err(why) = disc.take_away() {
        panic!("the image of the disc stays: {why}");
    }

    scene.the_store_holds_nothing_but(6);
    rights.taken();
}
