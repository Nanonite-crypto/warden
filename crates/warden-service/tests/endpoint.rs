//! The service behind a real endpoint: a named pipe on Windows, a Unix
//! socket elsewhere.
//!
//! The service runs in the test's own process and listens where the test
//! tells it to. Callers connect the way the command line does. Nothing is
//! installed, and the endpoint is gone when the test ends.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use warden_engine::{ScanReport, Scanner};
use warden_ipc::transport::nobody_listens;
use warden_ipc::{
    Client, ClientError, ClientMessage, Connection, Endpoint, ErrorCode, PROTOCOL, ScanEvent,
    ServerMessage, Stream,
};
use warden_service::{Config, Listener, Patience, Server, Stopper, serve};

use common::{TestEndpoint, endpoint, folder, scanner, slow_scanner, text, tree};

const SOON: Duration = Duration::from_secs(20);

/// A service that listens at an endpoint of its own until it is stopped.
struct Running {
    server: Arc<Server>,
    at: TestEndpoint,
    stopper: Stopper,
    serving: Option<JoinHandle<std::io::Result<()>>>,
}

fn run(scanner: Scanner, config: Config) -> Running {
    let at = endpoint();
    let server = common::server(scanner, config);
    let listener = Listener::bind(&at.endpoint).unwrap();
    let stopper = Stopper::new(&server, &at.endpoint);
    let serving = {
        let server = Arc::clone(&server);
        thread::spawn(move || serve(&server, &listener))
    };
    Running {
        server,
        at,
        stopper,
        serving: Some(serving),
    }
}

impl Running {
    fn caller(&self) -> Client<Stream> {
        Client::connect(self.at.endpoint.connect().unwrap(), "test").unwrap()
    }

    /// Stops the service and waits until it has stopped.
    fn stop(&mut self) {
        self.stopper.stop();
        if let Some(serving) = self.serving.take() {
            serving.join().unwrap().unwrap();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // A test that failed half-way still lets go of its endpoint.
        if self.serving.is_some() {
            self.stopper.stop();
        }
    }
}

/// A caller of the service at `endpoint`, as soon as the service has room
/// for one. A caller that has left is counted out a moment later, when
/// its thread in the service has ended, so right after many have left the
/// service can still be full of them.
fn caller_when_there_is_room(endpoint: &Endpoint) -> Client<Stream> {
    let started = Instant::now();
    loop {
        let stream = connect_when_possible(endpoint).unwrap();
        match Client::connect(stream, "test") {
            Ok(client) => return client,
            Err(ClientError::Service {
                code: ErrorCode::Busy,
                ..
            }) if started.elapsed() < SOON => thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("{error}"),
        }
    }
}

/// Tries to connect until somebody answers or nobody listens any more.
fn connect_when_possible(endpoint: &Endpoint) -> std::io::Result<Stream> {
    let started = Instant::now();
    loop {
        match endpoint.connect() {
            Err(error) if !nobody_listens(&error) && started.elapsed() < SOON => {
                thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

#[test]
fn a_caller_reaches_the_service_and_gets_its_scan() {
    let (_keep, dir) = folder();
    tree(&dir, 50, 4);
    let mut service = run(scanner(), Config::default());

    let mut client = service.caller();
    let mut progress = 0;
    let result = client
        .scan(vec![text(&dir)], &mut |event| {
            if matches!(event, ScanEvent::Progress(_)) {
                progress += 1;
            }
        })
        .unwrap();
    assert!(progress >= 1);
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert_eq!(report.stats.files_scanned, 54);
    assert_eq!(report.detections.len(), 4);

    // A second request over the same connection, and a second caller.
    assert_eq!(client.status().unwrap().scans_finished, 1);
    let mut other = service.caller();
    assert_eq!(other.status().unwrap().scans_finished, 1);

    drop(client);
    drop(other);
    service.stop();
}

#[test]
fn nobody_listens_before_the_service_starts_and_after_it_has_stopped() {
    let at = endpoint();
    let error = at.endpoint.connect().unwrap_err();
    assert!(nobody_listens(&error), "{error}");

    let mut service = run(scanner(), Config::default());
    drop(service.caller());
    service.stop();
    // The loop has ended. The connection of the caller above is closed on
    // a thread of its own, and until then the pipe may still be there.
    let error = connect_when_possible(&service.at.endpoint).unwrap_err();
    assert!(nobody_listens(&error), "{error}");
}

#[test]
fn a_service_that_was_told_to_stop_before_it_waits_for_a_caller_stops() {
    // A service is told to stop by a flag, and is made to look at the
    // flag by a caller that connects and leaves at once. Here that
    // caller has come and gone before the service waits for its first
    // one: Windows' service manager can ask a service to stop the moment
    // it has said that it runs. A wait that passed over a caller which
    // has left would go on to wait for the next, with the flag set and
    // nobody looking. A review found that, by reading; on Windows the
    // service hung in "stopping" until somebody called.
    let at = endpoint();
    let server = common::server(scanner(), Config::default());
    let listener = Listener::bind(&at.endpoint).unwrap();
    Stopper::new(&server, &at.endpoint).stop();

    let (ended, has_ended) = std::sync::mpsc::channel();
    let serving = {
        let server = Arc::clone(&server);
        thread::spawn(move || {
            let outcome = serve(&server, &listener);
            let _ = ended.send(());
            outcome
        })
    };
    has_ended
        .recv_timeout(SOON)
        .expect("the service went on waiting for a caller after it was told to stop");
    serving.join().unwrap().unwrap();
}

#[test]
fn a_second_service_does_not_start_where_one_listens() {
    let mut service = run(scanner(), Config::default());
    let error = Listener::bind(&service.at.endpoint).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse, "{error}");
    assert!(error.to_string().contains("already"), "{error}");

    // The one that was there first is none the worse for it.
    assert!(service.caller().status().unwrap().jobs.is_empty());
    service.stop();
}

#[test]
fn callers_that_come_and_go_without_a_word_do_no_harm() {
    let mut service = run(scanner(), Config::default());
    // More of them than the service takes failures in a row before it
    // gives up listening: a caller that has left again, before the
    // service got to it or after, is no failure of the service's.
    for _ in 0..60 {
        drop(connect_when_possible(&service.at.endpoint).unwrap());
    }
    let mut client = caller_when_there_is_room(&service.at.endpoint);
    assert!(client.status().unwrap().jobs.is_empty());
    drop(client);
    service.stop();
}

#[test]
fn many_callers_at_once_are_each_answered() {
    let mut service = run(scanner(), Config::default());
    let callers: Vec<_> = (0..8)
        .map(|_| {
            let endpoint = service.at.endpoint.clone();
            thread::spawn(move || {
                for _ in 0..20 {
                    let mut client = caller_when_there_is_room(&endpoint);
                    assert!(client.status().unwrap().jobs.is_empty());
                }
            })
        })
        .collect();
    for caller in callers {
        caller.join().unwrap();
    }
    service.stop();
}

#[test]
fn more_callers_than_the_service_takes_are_told_that_it_is_busy() {
    let config = Config {
        max_connections: 2,
        ..Config::default()
    };
    let mut service = run(scanner(), config);
    let first = service.caller();
    let mut second = service.caller();

    let third = Client::connect(service.at.endpoint.connect().unwrap(), "test").unwrap_err();
    assert!(
        matches!(
            &third,
            ClientError::Service {
                code: ErrorCode::Busy,
                ..
            }
        ),
        "{third}"
    );
    assert!(third.to_string().contains("2 callers"), "{third}");
    // Those who are in are served as before.
    assert!(second.status().unwrap().jobs.is_empty());

    // When one leaves, there is room for another.
    drop(first);
    let mut admitted = caller_when_there_is_room(&service.at.endpoint);
    assert!(admitted.status().unwrap().jobs.is_empty());

    drop(second);
    drop(admitted);
    service.stop();
}

/// Who the system says the tests run as, in the form the service writes
/// a user in.
fn this_user_as_the_service_writes_it() -> String {
    #[cfg(windows)]
    {
        this_user()
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        // A file that this process makes is this process's user's.
        let file = tempfile::NamedTempFile::new().unwrap();
        format!("uid {}", file.as_file().metadata().unwrap().uid())
    }
}

#[test]
fn the_service_knows_a_caller_by_what_the_system_says() {
    // The caller says nothing about who it is. The service asks the
    // connection, and here the caller is the user that the tests run as.
    let mut service = run(scanner(), Config::default());
    let mut client = service.caller();
    let caller = client.status().unwrap().caller.unwrap();
    let me = this_user_as_the_service_writes_it();
    println!(
        "the service takes the caller for {}, with administrator rights: {}; the tests run as {me}",
        caller.user, caller.administrator
    );
    assert_eq!(caller.user, me);
    drop(client);
    service.stop();
}

/// What `whoami` prints for these arguments.
#[cfg(windows)]
fn whoami(arguments: &[&str]) -> String {
    let output = std::process::Command::new("whoami")
        .args(arguments)
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The user that the tests run as, the way Windows writes one.
#[cfg(windows)]
fn this_user() -> String {
    // "computer\\name","S-1-5-21-..."
    let user = whoami(&["/user", "/fo", "csv", "/nh"]);
    let sid = user
        .trim()
        .rsplit(',')
        .next()
        .unwrap()
        .trim_matches('"')
        .to_owned();
    assert!(sid.starts_with("S-1-5-"), "{user}");
    sid
}

#[cfg(windows)]
#[test]
fn the_pipe_belongs_to_whoever_runs_the_service() {
    // What a caller can find out about the program at the other end
    // before it says a word: who owns the pipe.
    const ADMINISTRATORS: &str = "S-1-5-32-544";
    let mut service = run(scanner(), Config::default());
    let stream = service.at.endpoint.connect().unwrap();
    let owner = stream.owner().unwrap();
    let me = this_user();
    // What the user's own list of groups says about the administrators:
    // whether the group is there, and whether it is switched on. In the
    // words of this Windows, so only printed.
    let groups = whoami(&["/groups", "/fo", "csv", "/nh"]);
    let administrators = groups
        .lines()
        .find(|line| line.contains(ADMINISTRATORS))
        .unwrap_or("not in the list of groups");
    println!(
        "the pipe's owner is {owner}; the tests run as {me}; administrators: {administrators}"
    );
    // The user, or the administrators as a group: what a program of an
    // administrator makes, with those rights switched on, can belong to
    // the group.
    assert!(owner == me || owner == ADMINISTRATORS, "{owner}");
    drop(stream);
    service.stop();
}

#[test]
fn a_caller_that_says_nothing_does_not_keep_its_place() {
    // One place for a caller, and half a second to say hello in.
    let config = Config {
        max_connections: 1,
        patience: Patience {
            hello: Duration::from_millis(500),
            ..Patience::default()
        },
        ..Config::default()
    };
    let mut service = run(scanner(), config);
    let started = Instant::now();
    let silent = service.at.endpoint.connect().unwrap();

    // It is told that its time ran out, and then its connection ends.
    let mut connection = Connection::new(silent);
    let said = connection.receive::<ServerMessage>().unwrap();
    let took = started.elapsed();
    println!("a caller that said nothing was let go after {took:?}: {said:?}");
    assert!(
        matches!(
            said,
            ServerMessage::Error {
                id: 0,
                code: ErrorCode::Timeout,
                ..
            }
        ),
        "{said:?}"
    );
    assert!(
        connection
            .receive::<ServerMessage>()
            .unwrap_err()
            .is_closed()
    );
    // Not at once, that is. Windows waits by the ticks of its clock, a
    // sixty-fourth of a second each, and such a wait has come back four
    // tenths of a thousandth of a second early.
    assert!(took >= Duration::from_millis(450), "{took:?}");
    assert!(took < SOON, "{took:?}");

    // And the one place is there for the next caller.
    let mut next = caller_when_there_is_room(&service.at.endpoint);
    assert!(next.status().unwrap().jobs.is_empty());
    drop(next);
    service.stop();
}

#[test]
fn a_caller_that_was_given_up_before_it_listened_still_hears_why() {
    // The service lets go of a silent caller and closes its end. The
    // caller reads only long after that. What it was told has to be
    // there still, and after it the end of the connection.
    let config = Config {
        patience: Patience {
            hello: Duration::from_millis(300),
            ..Patience::default()
        },
        ..Config::default()
    };
    let mut service = run(scanner(), config);
    let silent = service.at.endpoint.connect().unwrap();
    thread::sleep(Duration::from_millis(1_200));

    let mut connection = Connection::new(silent);
    let said = connection.receive::<ServerMessage>().unwrap();
    assert!(
        matches!(
            said,
            ServerMessage::Error {
                id: 0,
                code: ErrorCode::Timeout,
                ..
            }
        ),
        "{said:?}"
    );
    let after = connection.receive::<ServerMessage>().unwrap_err();
    assert!(after.is_closed(), "{after}");
    service.stop();
}

#[test]
fn a_caller_that_stops_reading_does_not_keep_its_place() {
    // A report of some hundred thousand bytes, which is more than a pipe
    // or a socket holds for a caller that does not read.
    let (_keep, dir) = folder();
    tree(&dir, 0, 1_500);
    let config = Config {
        max_connections: 1,
        patience: Patience {
            answer: Duration::from_millis(500),
            ..Patience::default()
        },
        ..Config::default()
    };
    let mut service = run(scanner(), config);
    let mut connection = Connection::new(service.at.endpoint.connect().unwrap());
    connection
        .send(&ClientMessage::Hello {
            protocol: PROTOCOL,
            client: "test".to_owned(),
        })
        .unwrap();
    assert!(matches!(
        connection.receive::<ServerMessage>().unwrap(),
        ServerMessage::Hello { .. }
    ));
    connection
        .send(&ClientMessage::Scan {
            id: 1,
            roots: vec![text(&dir)],
        })
        .unwrap();
    assert!(matches!(
        connection.receive::<ServerMessage>().unwrap(),
        ServerMessage::Accepted { id: 1, .. }
    ));
    // From here on it reads nothing, and it does not hang up either.
    let started = Instant::now();

    // The service gives it half a second for each message, and then lets
    // go: the one place is there for the next caller.
    let mut next = caller_when_there_is_room(&service.at.endpoint);
    let took = started.elapsed();
    println!("a caller that stopped reading was let go after {took:?}");
    // Not at once: see the test above for why not half a second sharp.
    assert!(took >= Duration::from_millis(450), "{took:?}");
    let status = next.status().unwrap();
    assert!(status.jobs.is_empty(), "{status:?}");
    assert_eq!(status.scans_finished, 1);

    drop(next);
    drop(connection);
    service.stop();
}

#[test]
fn stopping_the_service_ends_the_scan_that_runs_and_the_caller_gets_its_report() {
    let (_keep, dir) = folder();
    // Twenty seconds, if nobody stops it.
    tree(&dir, 400, 0);
    let mut service = run(slow_scanner(Duration::from_millis(50)), Config::default());
    let mut client = service.caller();

    let (job_known, job) = std::sync::mpsc::channel();
    let root = text(&dir);
    let scan = thread::spawn(move || {
        client.scan(vec![root], &mut |event| {
            if let ScanEvent::Accepted { job } = event {
                job_known.send(job).unwrap();
            }
        })
    });
    job.recv_timeout(SOON).unwrap();

    let asked = Instant::now();
    service.stop();
    let took = asked.elapsed();
    println!("a service with a scan under way stopped in {took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    let report: ScanReport = serde_json::from_value(scan.join().unwrap().unwrap().report).unwrap();
    assert!(report.cancelled);
    assert_eq!(service.server.jobs().finished(), 1);
}

#[cfg(unix)]
mod sockets {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    use super::*;

    #[test]
    fn a_socket_that_a_service_left_behind_is_replaced() {
        let at = endpoint();
        // A listener of the standard library leaves its socket when it
        // goes, the way a service does that was killed.
        drop(UnixListener::bind(at.endpoint.socket()).unwrap());
        assert!(at.endpoint.socket().exists());
        assert!(at.endpoint.connect().is_err());

        let listener = Listener::bind(&at.endpoint).unwrap();
        assert_eq!(listener.endpoint(), &at.endpoint);
        drop(listener);
        // And a service that ends in good order takes its socket along.
        assert!(!at.endpoint.socket().exists());
    }

    #[test]
    fn a_file_that_is_no_socket_is_left_alone() {
        let at = endpoint();
        std::fs::write(at.endpoint.socket(), b"somebody's notes").unwrap();
        let error = Listener::bind(&at.endpoint).unwrap_err();
        assert!(error.to_string().contains("not a socket"), "{error}");
        assert_eq!(
            std::fs::read(at.endpoint.socket()).unwrap(),
            b"somebody's notes"
        );
    }

    #[test]
    fn the_socket_is_for_the_user_who_runs_the_service() {
        let at = endpoint();
        let _listener = Listener::bind(&at.endpoint).unwrap();
        let mode = std::fs::metadata(at.endpoint.socket())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
    }
}
