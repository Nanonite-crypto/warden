//! The service as it will run for every user of a computer: behind a
//! pipe that all of them may call at, scanning with each caller's own
//! rights.
//!
//! Nothing is installed here. The service runs in the test's own process,
//! with the rights of whoever runs the tests, and that is the one thing
//! that is not as it will be: the installed service is the system. A
//! caller looks at who owns the pipe before it lets the other end act
//! for it, and trusts the system alone. These tests tell their callers
//! to trust the owner that the test's pipe has, which is a thing only
//! code can say: no option, file or variable does it for a program of
//! Warden's.
//!
//! Most of this runs wherever the tests run. One test needs a second
//! user of the computer, who has fewer rights than the service: without
//! one, "the caller's rights" and "the service's rights" are the same
//! rights, and nothing shows which were used. That test makes the user
//! and removes it again, and runs only where the variable
//! `WARDEN_SECOND_USER_TESTS` says `this-machine-may-be-changed`: on the
//! machines of the continuous integration, which are thrown away after
//! each run, and in a virtual machine.
//!
//! Nothing here is malware. A "threat" is a few harmless bytes whose hash
//! a throwaway signature database names.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use warden_engine::{ScanReport, SkipReason};
use warden_ipc::{
    Client, ClientMessage, Connection, Endpoint, ErrorCode, Identity, PROTOCOL, ServerMessage,
    Stream,
};
use warden_service::{Callers, Config, Known, Listener, ScansAs, Server, Stopper, serve};

use common::{TestEndpoint, endpoint, folder, scanner, text, threat, tree};

/// Windows' number for "nothing was read from this pipe yet, so there
/// is nobody to act as".
const ERROR_CANNOT_IMPERSONATE: i32 = 1368;

/// What a caller asks of the pipe when it opens it: to read, to write,
/// and to read who owns it. The same bits as in `warden-ipc`.
const READ_WRITE_AND_SEE_THE_OWNER: u32 = 0x0001 | 0x0002 | 0x0002_0000;

/// "The other end may see who the caller is, and no more":
/// `SECURITY_IDENTIFICATION` of the Windows API.
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// "The other end may act as the caller": `SECURITY_IMPERSONATION` of
/// the Windows API.
const SECURITY_IMPERSONATION: u32 = 0x0002_0000;

/// "Take who the caller is along with each message, and not at the
/// opening": `SECURITY_CONTEXT_TRACKING` of the Windows API.
const SECURITY_CONTEXT_TRACKING: u32 = 0x0004_0000;

/// "The other end may not even see who the caller is":
/// `SECURITY_ANONYMOUS` of the Windows API.
const SECURITY_ANONYMOUS: u32 = 0;

/// A service for the users of the computer, in this process, until it
/// is stopped.
struct Running {
    server: Arc<Server>,
    at: TestEndpoint,
    /// Who owns the pipe, as a caller reads it.
    owner: String,
    log: Arc<Mutex<Vec<String>>>,
    stopper: Stopper,
    serving: Option<JoinHandle<std::io::Result<()>>>,
}

fn run() -> Running {
    run_at(endpoint())
}

fn run_at(at: TestEndpoint) -> Running {
    let config = Config {
        scans_as: ScansAs::Caller,
        ..Config::default()
    };
    let (server, log) = common::server_with_log(scanner(), config);
    let listener = Listener::bind_for(&at.endpoint, Callers::Users).unwrap();
    let stopper = Stopper::new(&server, &at.endpoint);
    let serving = {
        let server = Arc::clone(&server);
        thread::spawn(move || serve(&server, &listener))
    };
    // The look that every caller takes first, by hand: the command
    // line's own connecting refuses a pipe in the protected part that
    // is not the system's, and one of these services listens there.
    let owner = opened_by_hand(&at.endpoint, SECURITY_IDENTIFICATION)
        .owner()
        .unwrap();
    Running {
        server,
        at,
        owner,
        log,
        stopper,
        serving: Some(serving),
    }
}

impl Running {
    /// A caller that lets the service act for it, as the command line
    /// lets the installed service.
    fn caller(&self) -> Client<Stream> {
        let stream = self.at.endpoint.connect_trusting(&self.owner).unwrap();
        Client::connect(stream, "test").unwrap()
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn stop(&mut self) {
        self.stopper.stop();
        if let Some(serving) = self.serving.take() {
            serving.join().unwrap().unwrap();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.serving.is_some() {
            self.stopper.stop();
        }
    }
}

fn report_of(client: &mut Client<Stream>, root: &Path) -> ScanReport {
    let result = client.scan(vec![text(root)], &mut |_| {}).unwrap();
    serde_json::from_value(result.report).unwrap()
}

#[test]
fn a_caller_that_lets_the_service_act_for_it_gets_a_scan_with_its_own_rights() {
    let (_keep, dir) = folder();
    tree(&dir, 30, 4);
    let mut service = run();
    let mut client = service.caller();

    let status = client.status().unwrap();
    println!(
        "the pipe for users belongs to {}; the service takes its caller for {:?}",
        service.owner, status.caller
    );
    let report = report_of(&mut client, &dir);
    // Every thread of this scan took the caller's identity on to list
    // and to open, and what Windows handed each was looked at once. A
    // scan that had less than the caller's rights would not have opened
    // a file.
    assert_eq!(report.stats.files_scanned, 34);
    assert_eq!(report.stats.detections, 4);
    assert_eq!(report.stats.files_skipped + report.stats.folders_skipped, 0);
    assert!(
        service
            .log()
            .iter()
            .any(|line| line == "scan 1: started, 1 path, with the caller's rights"),
        "{:?}",
        service.log()
    );

    drop(client);
    service.stop();
}

#[test]
fn a_caller_that_only_lets_itself_be_looked_at_gets_no_scan_and_is_told_so() {
    let (_keep, dir) = folder();
    tree(&dir, 5, 1);
    let mut service = run();
    // As the command line connects to a pipe that is not the system's:
    // the other end may see who is calling, and no more.
    let stream = service.at.endpoint.connect().unwrap();
    let mut client = Client::connect(stream, "test").unwrap();

    // The service knows the caller all the same.
    let status = client.status().unwrap();
    assert!(status.caller.is_some());
    // And scans nothing for it: not with the caller's rights, which it
    // was not given, and not with its own.
    let refused = client.scan(vec![text(&dir)], &mut |_| {}).unwrap_err();
    println!("{refused}");
    assert_eq!(refused.code(), Some(ErrorCode::NotAllowed));
    assert!(refused.to_string().contains("nothing was scanned"));
    assert_eq!(service.server.jobs().finished(), 0);

    drop(client);
    service.stop();
}

/// Opens the pipe at `endpoint` by hand, once, with what the other end
/// may do with the caller given as Windows' flags.
///
/// The command line takes two looks at a pipe that it lets act for it,
/// so a listener sees two callers. The tests below are about one.
fn opened_by_hand(endpoint: &Endpoint, how: u32) -> Stream {
    // Between two callers there is a moment in which a pipe has no end
    // free, and Windows says "busy" then. The command line waits that
    // out, and so does this.
    const ERROR_PIPE_BUSY: i32 = 231;
    let started = std::time::Instant::now();
    loop {
        let opened = std::fs::OpenOptions::new()
            .access_mode(READ_WRITE_AND_SEE_THE_OWNER)
            .security_qos_flags(how)
            .open(endpoint.pipe());
        match opened {
            Ok(opened) => return Stream::from(opened),
            Err(error)
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    && started.elapsed() < std::time::Duration::from_secs(5) =>
            {
                thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => panic!("opening {}: {error}", endpoint.pipe()),
        }
    }
}

/// What the service's listener makes of a caller that has opened the
/// pipe with `how`, before it has read anything from the caller, and
/// then what it makes of the same caller once its first message was
/// read. With `written_first`, the caller has written that message
/// before the listener takes it; without, it writes when the listener
/// has asked.
fn asked_before_and_after_reading(
    how: u32,
    written_first: bool,
) -> (std::io::Result<Identity>, std::io::Result<Identity>, bool) {
    let at = endpoint();
    let listener = Listener::bind_for(&at.endpoint, Callers::Users).unwrap();

    let (speak, may_speak) = std::sync::mpsc::channel::<()>();
    let (said, has_spoken) = std::sync::mpsc::channel::<()>();
    let caller = {
        let endpoint = at.endpoint.clone();
        thread::spawn(move || {
            let stream = opened_by_hand(&endpoint, how);
            if !written_first {
                may_speak.recv().unwrap();
            }
            let mut connection = Connection::new(stream);
            connection
                .send(&ClientMessage::Hello {
                    protocol: PROTOCOL,
                    client: "test".to_owned(),
                })
                .unwrap();
            said.send(()).unwrap();
            connection
        })
    };

    if written_first {
        // The message is in the pipe before the listener so much as
        // takes the caller.
        has_spoken.recv().unwrap();
    }
    let mut silent = listener.accept().unwrap();
    let before = silent.who();
    // What goes for knowing the caller goes for acting as it: both are
    // read off the same thing.
    let lent_before = silent.rights().is_ok();

    if !written_first {
        speak.send(()).unwrap();
    }
    let mut heard = Connection::new(silent);
    assert!(matches!(
        heard.receive::<ClientMessage>().unwrap(),
        ClientMessage::Hello { .. }
    ));
    let after = heard.stream_mut().who();
    heard
        .send(&ServerMessage::Hello {
            protocol: PROTOCOL,
            service: "test".to_owned(),
            engine: "test".to_owned(),
        })
        .unwrap();
    drop(caller.join().unwrap());
    (before, after, lent_before)
}

#[test]
fn a_caller_is_whoever_opened_the_pipe_from_the_opening_on() {
    // A pipe that is opened the plain way hands the other end its
    // caller at the opening, written to or not. That is why the command
    // line settles who serves a pipe before it opens it in this way,
    // and it is what lets the service know a caller, and give the
    // caller's user one of its places, before the caller has said a
    // word. The first version of the command line's second look assumed
    // the opposite, and this test, then written to confirm that, is
    // what showed it.
    let (before, after, lent_before) =
        asked_before_and_after_reading(SECURITY_IMPERSONATION, false);
    let at_once = before.unwrap();
    println!(
        "a caller that opened the pipe the plain way and has not written is known: {at_once:?}"
    );
    assert!(lent_before);
    assert_eq!(after.unwrap(), at_once);
}

#[test]
fn a_caller_whose_identity_comes_with_its_messages_is_nobody_until_one_was_read() {
    // Windows' other way to open a pipe: who the caller is travels with
    // each message. Such a caller is nobody before its first message
    // was read, which Windows says with its error 1368, and after that
    // it is whoever wrote what was read last. The command line does not
    // open a pipe this way, and the service does not take a caller that
    // did: the next test.
    let how = SECURITY_IMPERSONATION | SECURITY_CONTEXT_TRACKING;
    let (before, after, lent_before) = asked_before_and_after_reading(how, false);
    let early = before.unwrap_err();
    println!("asked who a caller of that kind is that has not written: {early}");
    assert_eq!(early.raw_os_error(), Some(ERROR_CANNOT_IMPERSONATE));
    assert!(!lent_before);
    println!("asked again after its first message: {:?}", after.unwrap());

    // What counts is that the service has not read, not that the caller
    // has not written. A caller can have its first message in the pipe
    // before the service takes it, and the service turns this kind away
    // by asking first: if Windows named the caller as soon as it had
    // written, that would be a race, and now and then one would get in.
    let (before, after, lent_before) = asked_before_and_after_reading(how, true);
    let early = before.unwrap_err();
    println!("the same for one that has written and was not read yet: {early}");
    assert_eq!(early.raw_os_error(), Some(ERROR_CANNOT_IMPERSONATE));
    assert!(!lent_before);
    assert!(after.is_ok());
}

#[test]
fn a_caller_that_lets_nobody_see_who_it_is_is_not_taken_for_anybody() {
    // The least that a caller can allow: not even to be looked at. The
    // service has no name for it, and lets it go like the kind above.
    let (before, after, lent_before) = asked_before_and_after_reading(SECURITY_ANONYMOUS, false);
    let nameless = before.unwrap_err();
    println!("asked who a caller is that lets nobody see: {nameless}");
    assert!(!lent_before);
    assert!(after.is_err());
}

#[test]
fn the_service_turns_away_a_caller_that_is_nobody_when_it_connects() {
    // Who is calling is settled when the caller connects, and stays
    // settled. A caller that would only become somebody by writing
    // could become somebody else by letting another program write.
    let mut service = run();
    let stream = opened_by_hand(
        &service.at.endpoint,
        SECURITY_IMPERSONATION | SECURITY_CONTEXT_TRACKING,
    );
    let refused = match Client::connect(stream, "test") {
        Ok(_) => panic!("a caller was taken that the service could not name"),
        Err(error) => error,
    };
    println!("{refused}");
    assert_eq!(refused.code(), Some(ErrorCode::NotAllowed));
    let log = service.log();
    println!("{log:?}");
    assert!(
        log.iter().any(|line| line
            .starts_with("a caller was let go: who it is could not be found out: ")
            && line.contains("1368")),
        "{log:?}"
    );
    service.stop();
}

/// Whether this machine may be given a second user for a test.
fn a_second_user_may_be_made() -> bool {
    std::env::var("WARDEN_SECOND_USER_TESTS").is_ok_and(|value| value == second::MAY_BE_CHANGED)
}

/// Runs `icacls` on `path`. The tests of the scan engine close folders
/// the same way.
fn icacls(path: &Path, arguments: &[&str]) {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "icacls {arguments:?}: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// The users of this computer, and its administrators and the system,
/// as `icacls` takes them.
const USERS: &str = "*S-1-5-32-545";
const ADMINISTRATORS: &str = "*S-1-5-32-544";
const THE_SYSTEM: &str = "*S-1-5-18";

#[test]
fn a_second_user_gets_a_scan_of_what_is_open_to_it_and_of_nothing_else() {
    if !a_second_user_may_be_made() {
        println!(
            "not run: this test makes a user of the computer, and does so only where \
             WARDEN_SECOND_USER_TESTS says {}",
            second::MAY_BE_CHANGED
        );
        return;
    }
    // Removed again when this value goes, also if the test fails.
    let user = second::User::make();
    let logged_on = user.log_on();
    println!("the second user is {}", user.sid);

    // A folder that the users of the computer may read, with one folder
    // in it that only administrators and the system may. A threat in
    // each.
    let (_keep, dir) = folder();
    icacls(&dir, &["/grant", &format!("{USERS}:(OI)(CI)RX")]);
    tree(&dir.join("open"), 6, 1);
    let closed = dir.join("closed");
    fs::create_dir(&closed).unwrap();
    icacls(
        &closed,
        &[
            "/inheritance:r",
            "/grant",
            &format!("{ADMINISTRATORS}:(OI)(CI)F"),
            "/grant",
            &format!("{THE_SYSTEM}:(OI)(CI)F"),
        ],
    );
    // Written after the folder was closed, so that the file has the
    // folder's access rights from its first moment.
    fs::write(closed.join("kept-from-users.bin"), threat(7)).unwrap();

    let mut service = run();
    println!("the service's pipe belongs to {}", service.owner);

    // The second user calls. Only the connecting is done as that user:
    // a caller is whoever opened the pipe. Everything that is said on
    // the connection, the first message included, is written by this
    // thread as itself, which is the user of the service and an
    // administrator. If the service went by who writes, it would take
    // this caller for an administrator. It has to go by who connected.
    let stream = logged_on
        .act(|| service.at.endpoint.connect_trusting(&service.owner))
        .unwrap();
    let mut second_user = Client::connect(stream, "test").unwrap();
    let caller = second_user.status().unwrap().caller.unwrap();
    println!(
        "the service takes this caller for {}, with administrator rights: {}",
        caller.user, caller.administrator
    );
    assert_eq!(caller.user, user.sid);
    assert!(!caller.administrator);

    // Its scan: what is open to it is scanned, and the closed folder is
    // in the report as closed. Nothing in it is read, counted or named.
    let report = report_of(&mut second_user, &dir);
    println!(
        "its scan: {} files, {} detected, {} folders skipped: {:?}",
        report.stats.files_scanned,
        report.stats.detections,
        report.stats.folders_skipped,
        report.skipped
    );
    assert_eq!(report.stats.files_scanned, 7);
    assert_eq!(report.stats.detections, 1);
    assert!(
        report.detections[0].path.starts_with(dir.join("open")),
        "{:?}",
        report.detections[0].path
    );
    assert_eq!(report.stats.folders_skipped, 1);
    assert_eq!(report.stats.files_skipped, 0);
    assert_eq!(report.skipped.len(), 1);
    assert!(report.skipped[0].folder);
    assert_eq!(report.skipped[0].reason, SkipReason::AccessDenied);
    assert_eq!(report.skipped[0].path, closed);
    let told = serde_json::to_string(&report).unwrap();
    assert!(!told.contains("kept-from-users"), "{told}");

    // Asked for the closed folder itself, it is told what it would be
    // told by Windows: that it may not.
    let refused = second_user
        .scan(vec![text(&closed.join("kept-from-users.bin"))], &mut |_| {})
        .unwrap_err();
    println!("asked for the file in the closed folder: {refused}");
    assert_eq!(refused.code(), Some(ErrorCode::NotFound));

    // The same scan for the user that the service runs as, who may read
    // the closed folder, finds both. So it is the caller's rights that
    // decide, and the folder is closed to the second user only.
    let mut first_user = service.caller();
    let report = report_of(&mut first_user, &dir);
    assert_eq!(report.stats.files_scanned, 8);
    assert_eq!(report.stats.detections, 2);
    assert_eq!(report.stats.folders_skipped, 0);

    // A scan belongs to its user here as everywhere. The second user
    // has two that ended: the one that ran, and the one that was not
    // run, which had its number all the same. The other user's scan is
    // not among them.
    assert_eq!(second_user.status().unwrap().scans_finished, 2);

    // The second user may call at the pipe and may not serve it. The
    // user that the service runs as may, asked in the very same way: so
    // it is the access rights that turn the second user away, and not
    // something about how the question was put.
    let pipe = service.at.endpoint.pipe().to_owned();
    let served = logged_on.act(|| second::try_to_serve(&pipe));
    println!("the second user tried to add an instance of the pipe: {served:?}");
    let refused = served.unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    let served = second::try_to_serve(&pipe);
    println!("the user of the service tried the same: {served:?}");
    served.unwrap();

    // Where the installed service's pipe will be: in the part of the
    // pipe names that Windows keeps for administrators and the system.
    // A user cannot take a name there, with or without asking to be the
    // first of that name, and can take one anywhere else. The user of
    // the service, an administrator, can take one there.
    let protected = common::protected_endpoint();
    assert!(protected.endpoint.is_protected());
    for first in [false, true] {
        let taken = logged_on.act(|| second::try_to_take(protected.endpoint.pipe(), first));
        println!(
            "the second user tried to take the name {} (as the first of it: {first}): {taken:?}",
            protected.endpoint.pipe()
        );
        assert_eq!(
            taken.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
    let ordinary = endpoint();
    let taken = logged_on.act(|| second::try_to_take(ordinary.endpoint.pipe(), true));
    println!("the second user tried to take an ordinary name: {taken:?}");
    taken.unwrap();
    // A service that is started there without an administrator's rights
    // says that this is what it lacks. Windows' own answer is the one it
    // gives for a name that is taken, and the listener does not pass
    // that on as "a service runs already".
    //
    // The listener finds out whose rights were judged by looking at the
    // token that its thread has on. The first version left that to
    // Windows, by asking without a token, and told this second user
    // that the name was taken. What Windows says to that question while
    // the thread acts as the second user is printed here, for the
    // record; the listener no longer rests on it.
    let left_to_windows = logged_on.act(second::an_administrator_says_windows_without_a_token);
    println!(
        "asked Windows without a token whether an administrator asks, as the second user: \
         {left_to_windows:?}; and as the program itself: {:?}",
        second::an_administrator_says_windows_without_a_token()
    );
    let refused = logged_on
        .act(|| Listener::bind_for(&protected.endpoint, Callers::Owner).map(drop))
        .unwrap_err();
    println!("the second user tried to run a service there: {refused}");
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(refused.to_string().contains("administrator's rights"));
    // A service there, for the users of the computer: the second user
    // can call at it, and reads who owns it.
    let place = protected.endpoint.clone();
    let mut kept = run_at(protected);
    let looked = logged_on.act(|| opened_by_hand(&place, SECURITY_IDENTIFICATION).owner());
    println!("the second user called at a service there and read its owner: {looked:?}");
    assert_eq!(looked.unwrap(), service.owner);
    // That owner is not the system: the tests are an administrator's
    // program. To the command line a pipe in this part of the names is
    // the installed service's or it is nothing, so connecting as the
    // command line does is an error here, for the second user and for
    // an administrator alike, and not a quiet connection to whoever it
    // is.
    let as_the_command_line = logged_on.act(|| place.connect().map(drop));
    println!("and connected as the command line does: {as_the_command_line:?}");
    let refused = as_the_command_line.unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(refused.to_string().contains("nothing was said to it"));
    let refused = place.connect().map(drop).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    // Told in code to trust the owner that it has, the same service is
    // a service like the other one, for the second user as well.
    let stream = logged_on
        .act(|| place.connect_trusting(&kept.owner))
        .unwrap();
    let mut there = Client::connect(stream, "test").unwrap();
    assert_eq!(there.status().unwrap().caller.unwrap().user, user.sid);
    drop(there);
    kept.stop();

    // A drive letter means what each user made it mean. The second user
    // gives a letter to the folder that it may read, the user of the
    // service gives the same letter to another folder. A scan of that
    // letter for the second user is a scan of the second user's folder.
    let (_keep_other, other) = folder();
    fs::write(other.join("clean.bin"), common::fixture(1, 64)).unwrap();
    let letter = second::free_letter();
    let _theirs = logged_on.act(|| second::Drive::define(letter, &dir.join("open")));
    let _ours = second::Drive::define(letter, &other);
    let drive = format!("{letter}:\\");
    let result = second_user.scan(vec![drive.clone()], &mut |_| {}).unwrap();
    let theirs: ScanReport = serde_json::from_value(result.report).unwrap();
    let result = first_user.scan(vec![drive.clone()], &mut |_| {}).unwrap();
    let ours: ScanReport = serde_json::from_value(result.report).unwrap();
    println!(
        "{drive} for the second user: {} files, {} detected; for the user of the service: {} \
         files, {} detected",
        theirs.stats.files_scanned,
        theirs.stats.detections,
        ours.stats.files_scanned,
        ours.stats.detections
    );
    assert_eq!(
        (theirs.stats.files_scanned, theirs.stats.detections),
        (7, 1)
    );
    assert_eq!((ours.stats.files_scanned, ours.stats.detections), (1, 0));

    drop((second_user, first_user));
    service.stop();
}

/// A second user of the computer, for as long as a test needs one.
///
/// This is the one place in the tests of the service that calls Windows
/// directly. Each `unsafe` block is one call, with what makes it sound
/// written next to it.
#[allow(unsafe_code)]
mod second {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        LOCALGROUP_MEMBERS_INFO_3, NERR_Success, NERR_UserNotFound, NetApiBufferFree,
        NetLocalGroupAddMembers, NetUserAdd, NetUserDel, NetUserGetInfo, UF_DONT_EXPIRE_PASSWD,
        UF_SCRIPT, USER_INFO_1, USER_PRIV_USER,
    };
    use windows_sys::Win32::Security::Cryptography::ProcessPrng;
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, ImpersonateLoggedOnUser,
        LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW, LookupAccountSidW,
        RevertToSelf, WinBuiltinAdministratorsSid, WinBuiltinUsersSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DDD_EXACT_MATCH_ON_REMOVE, DDD_REMOVE_DEFINITION, DefineDosDeviceW,
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, GetLogicalDrives, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    /// What the variable has to say for this module to be used at all.
    pub const MAY_BE_CHANGED: &str = "this-machine-may-be-changed";

    /// The account's name. One name, so that an account which a run left
    /// behind is found and removed by the next.
    const NAME: &str = "warden-test-user";

    /// What the account says about itself. An account of that name which
    /// says anything else was not made here, and is left alone.
    const COMMENT: &str = "Made by a test of Warden, for the length of the test. Safe to delete.";

    /// Letters for a password. No vowels, so that it cannot spell the
    /// account's name, which Windows may refuse in a password.
    const LETTERS: &[u8] = b"bcdfghjkmnpqrstvwxzBCDFGHJKLMNPQRSTVWXZ23456789";

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    /// A password that nobody knows: made here from the system's random
    /// numbers, handed to Windows twice, and never shown, stored or
    /// logged. It ends in four characters that make it pass for complex
    /// whatever the random part came out as.
    fn password() -> Vec<u16> {
        let mut random = [0_u8; 40];
        // SAFETY: the buffer is writable for the length that is given.
        let filled = unsafe { ProcessPrng(random.as_mut_ptr(), random.len()) };
        assert_ne!(filled, 0, "the system gave no random numbers");
        let mut text: Vec<u16> = random
            .iter()
            .map(|byte| u16::from(LETTERS[usize::from(*byte) % LETTERS.len()]))
            .collect();
        text.extend("xQ7!".encode_utf16());
        text.push(0);
        text
    }

    /// What an account of the tests' name says about itself, if there is
    /// one.
    fn comment_of_existing() -> Option<String> {
        let mut info: *mut u8 = ptr::null_mut();
        // SAFETY: both texts end in a zero. `info` is a place for one
        // pointer, which the function fills in on success with memory
        // that is given back below.
        let status = unsafe { NetUserGetInfo(ptr::null(), wide(NAME).as_ptr(), 1, &raw mut info) };
        if status == NERR_UserNotFound {
            return None;
        }
        assert_eq!(status, NERR_Success, "asking about the account {NAME}");
        // SAFETY: the call succeeded for level 1, so `info` points to a
        // structure of that level, whose comment is a text that ends in
        // a zero, or null.
        let comment = unsafe {
            let comment = (*info.cast::<USER_INFO_1>()).usri1_comment;
            if comment.is_null() {
                String::new()
            } else {
                let mut length = 0;
                while *comment.add(length) != 0 {
                    length += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(comment, length))
            }
        };
        // SAFETY: the memory came from the function above, which says
        // that it is given back this way, and it is given back once.
        unsafe {
            NetApiBufferFree(info.cast::<c_void>());
        }
        Some(comment)
    }

    fn remove() -> u32 {
        // SAFETY: both arguments are null or a text that ends in a zero.
        unsafe { NetUserDel(ptr::null(), wide(NAME).as_ptr()) }
    }

    /// What this Windows calls the group of its ordinary users. The name
    /// is in the language of the installation.
    fn users_group() -> Vec<u16> {
        let mut sid = [0_u32; 17];
        let mut size = size_of_val(&sid) as u32;
        // SAFETY: `sid` is writable for `size` bytes, which is as many
        // as any user or group takes, and `size` is a place for one
        // number. The second argument may be null for a group that every
        // computer has.
        let made = unsafe {
            CreateWellKnownSid(
                WinBuiltinUsersSid,
                ptr::null_mut(),
                sid.as_mut_ptr().cast::<c_void>(),
                &raw mut size,
            )
        };
        assert_ne!(made, 0, "{}", io::Error::last_os_error());
        let mut name = [0_u16; 257];
        let mut name_length = name.len() as u32;
        let mut domain = [0_u16; 257];
        let mut domain_length = domain.len() as u32;
        let mut kind = 0;
        // SAFETY: `sid` holds the group that was just written into it.
        // The two buffers are writable for the lengths that are given
        // with them, and the last argument is a place for one number.
        let found = unsafe {
            LookupAccountSidW(
                ptr::null(),
                sid.as_mut_ptr().cast::<c_void>(),
                name.as_mut_ptr(),
                &raw mut name_length,
                domain.as_mut_ptr(),
                &raw mut domain_length,
                &raw mut kind,
            )
        };
        assert_ne!(found, 0, "{}", io::Error::last_os_error());
        let mut group = name[..name_length as usize].to_vec();
        group.push(0);
        group
    }

    /// The second user, as long as this value lives.
    pub struct User {
        /// As Windows writes a user: `S-1-5-21-...`.
        pub sid: String,
        password: Vec<u16>,
    }

    impl User {
        /// Makes the account, as an ordinary user of the computer.
        pub fn make() -> Self {
            // What an earlier run left behind, if it is ours.
            if let Some(comment) = comment_of_existing() {
                assert_eq!(
                    comment, COMMENT,
                    "there is an account named {NAME} that these tests did not make"
                );
                assert_eq!(
                    remove(),
                    NERR_Success,
                    "removing the account of an earlier run"
                );
            }
            let mut name = wide(NAME);
            let mut password = password();
            let mut comment = wide(COMMENT);
            let info = USER_INFO_1 {
                usri1_name: name.as_mut_ptr(),
                usri1_password: password.as_mut_ptr(),
                usri1_password_age: 0,
                usri1_priv: USER_PRIV_USER,
                usri1_home_dir: ptr::null_mut(),
                usri1_comment: comment.as_mut_ptr(),
                usri1_flags: UF_SCRIPT | UF_DONT_EXPIRE_PASSWD,
                usri1_script_path: ptr::null_mut(),
            };
            let mut wrong_field = 0_u32;
            // SAFETY: `info` is a structure of the level that is named,
            // and every text in it ends in a zero and lives through the
            // call. The last argument is a place for one number.
            let status = unsafe {
                NetUserAdd(
                    ptr::null(),
                    1,
                    (&raw const info).cast::<u8>(),
                    &raw mut wrong_field,
                )
            };
            assert_eq!(
                status, NERR_Success,
                "making the account {NAME} (field {wrong_field})"
            );
            // From here on the account is removed when this value goes.
            let mut user = Self {
                sid: String::new(),
                password,
            };

            // Windows lets the members of this group log on at the
            // computer. An account that was just made is in no group.
            // The member is named with the computer in front, which is
            // how Windows writes an account of this computer in full.
            let computer = std::env::var("COMPUTERNAME").expect("the computer's name");
            let mut full_name = wide(&format!("{computer}\\{NAME}"));
            let member = LOCALGROUP_MEMBERS_INFO_3 {
                lgrmi3_domainandname: full_name.as_mut_ptr(),
            };
            // SAFETY: the group's name ends in a zero, and `member` is
            // one structure of the level that is named, whose text ends
            // in a zero and lives through the call.
            let status = unsafe {
                NetLocalGroupAddMembers(
                    ptr::null(),
                    users_group().as_ptr(),
                    3,
                    (&raw const member).cast::<u8>(),
                    1,
                )
            };
            assert_eq!(
                status, NERR_Success,
                "adding {NAME} to the users of the computer"
            );

            user.sid = sid_of_account();
            user
        }

        /// Logs the user on, as somebody who sat down at the computer
        /// would be.
        pub fn log_on(&self) -> LoggedOn {
            let mut token: HANDLE = ptr::null_mut();
            // SAFETY: the three texts end in a zero and live through the
            // call. `token` is a place for one handle, which the
            // function fills in on success.
            let logged_on = unsafe {
                LogonUserW(
                    wide(NAME).as_ptr(),
                    wide(".").as_ptr(),
                    self.password.as_ptr(),
                    LOGON32_LOGON_INTERACTIVE,
                    LOGON32_PROVIDER_DEFAULT,
                    &raw mut token,
                )
            };
            assert_ne!(
                logged_on,
                0,
                "logging {NAME} on: {}",
                io::Error::last_os_error()
            );
            // SAFETY: the function succeeded, so `token` is an open
            // handle that nothing else owns.
            LoggedOn(unsafe { OwnedHandle::from_raw_handle(token) })
        }
    }

    impl Drop for User {
        fn drop(&mut self) {
            let status = remove();
            // Said, not asserted: this may run while a failed test
            // unwinds. The next run removes what this one left.
            if status != NERR_Success {
                println!("the account {NAME} was not removed: error {status}");
            }
        }
    }

    /// The account as Windows writes a user. Asked of PowerShell, which
    /// every Windows has: it is one line there.
    fn sid_of_account() -> String {
        let script = format!(
            "(New-Object System.Security.Principal.NTAccount($env:COMPUTERNAME, '{NAME}'))\
             .Translate([System.Security.Principal.SecurityIdentifier]).Value"
        );
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .expect("PowerShell");
        let sid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        assert!(
            sid.starts_with("S-1-5-21-"),
            "asking for the account's name as Windows writes it: {sid:?} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        sid
    }

    /// The second user, logged on.
    pub struct LoggedOn(OwnedHandle);

    /// Gives the thread its own identity back when it goes.
    struct Itself;

    impl Drop for Itself {
        fn drop(&mut self) {
            // SAFETY: takes nothing, and gives this thread its own
            // identity back.
            let laid_down = unsafe { RevertToSelf() };
            if laid_down == 0 {
                // A test thread that is somebody else must not go on.
                std::process::abort();
            }
        }
    }

    impl LoggedOn {
        /// Does `what` as the second user, on this thread.
        pub fn act<T>(&self, what: impl FnOnce() -> T) -> T {
            // SAFETY: the handle is open, and is of a user who was
            // logged on by this program.
            let taken_on = unsafe { ImpersonateLoggedOnUser(self.0.as_raw_handle()) };
            assert_ne!(taken_on, 0, "{}", io::Error::last_os_error());
            let _itself = Itself;
            what()
        }
    }

    /// What Windows answers when it is asked, without being handed a
    /// token, whether the calling thread counts as an administrator.
    pub fn an_administrator_says_windows_without_a_token() -> io::Result<bool> {
        let mut administrators = [0_u32; 17];
        let mut size = size_of_val(&administrators) as u32;
        // SAFETY: `administrators` is writable for `size` bytes, which
        // is as many as any user or group takes, and `size` is a place
        // for one number.
        let made = unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                ptr::null_mut(),
                administrators.as_mut_ptr().cast::<c_void>(),
                &raw mut size,
            )
        };
        if made == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut member = 0;
        // SAFETY: no token, which the function takes to mean the calling
        // thread. `administrators` holds the group that was just written
        // into it, and `member` is a place for one number.
        let asked = unsafe {
            CheckTokenMembership(
                ptr::null_mut(),
                administrators.as_mut_ptr().cast::<c_void>(),
                &raw mut member,
            )
        };
        if asked == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(member != 0)
    }

    /// Tries to add an instance to a pipe that is there: to serve it.
    /// The instance is asked for in the way the service asks for its
    /// own, because Windows also refuses one that does not fit the
    /// pipe. What comes back is that it was made, and it is closed at
    /// once, or why there is none.
    pub fn try_to_serve(pipe: &str) -> io::Result<()> {
        try_to_take(pipe, false)
    }

    /// Tries to make an instance of a pipe of this name, which makes
    /// the pipe if there is none. With `first`, Windows is asked to
    /// refuse if a pipe of the name is there already.
    pub fn try_to_take(pipe: &str, first: bool) -> io::Result<()> {
        let first = if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
        // SAFETY: the name ends in a zero and lives through the call,
        // and the last argument may be null: no access rights of its
        // own.
        let handle = unsafe {
            CreateNamedPipeW(
                wide(pipe).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                ptr::null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the function succeeded, so `handle` is an open handle
        // that nothing else owns. It is closed here.
        drop(unsafe { OwnedHandle::from_raw_handle(handle) });
        Ok(())
    }

    /// A drive letter that this user has nothing behind.
    pub fn free_letter() -> char {
        // SAFETY: takes nothing and returns one bit for each letter.
        let taken = unsafe { GetLogicalDrives() };
        ('G'..='Z')
            .rev()
            .find(|letter| taken & (1 << (*letter as u32 - 'A' as u32)) == 0)
            .expect("a drive letter that is free")
    }

    /// A drive letter that stands for a folder, for whoever the thread
    /// was when it was defined, until this value goes.
    pub struct Drive {
        letter: Vec<u16>,
        folder: Vec<u16>,
    }

    impl Drive {
        /// Gives `letter` to `folder`, for the user that this thread
        /// acts as.
        pub fn define(letter: char, folder: &Path) -> Self {
            let drive = Self {
                letter: wide(&format!("{letter}:")),
                folder: wide_path(folder),
            };
            // SAFETY: both texts end in a zero and live through the
            // call.
            let defined =
                unsafe { DefineDosDeviceW(0, drive.letter.as_ptr(), drive.folder.as_ptr()) };
            assert_ne!(defined, 0, "{}", io::Error::last_os_error());
            drive
        }
    }

    impl Drop for Drive {
        fn drop(&mut self) {
            // As whoever the thread is now. For the second user's
            // letter that is not the user who defined it, and the call
            // fails: that letter goes with the user's logon.
            // SAFETY: both texts end in a zero and live through the
            // call.
            unsafe {
                DefineDosDeviceW(
                    DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE,
                    self.letter.as_ptr(),
                    self.folder.as_ptr(),
                );
            }
        }
    }
}
