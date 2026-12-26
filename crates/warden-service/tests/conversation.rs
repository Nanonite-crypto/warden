//! Conversations with the service, in memory.
//!
//! The service's side is the real one. The connection is two ends in the
//! same process, so these tests run the same way on every system. The
//! tests over a real pipe or socket are in `endpoint.rs`.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::Write;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use warden_engine::{CancelToken, ENGINE_VERSION, NoObserver, ScanReport, Verdict};
use warden_ipc::frame::{read_frame, write_frame};
use warden_ipc::{
    ClientError, ClientMessage, Connection, ErrorCode, MAX_FRAME, PROTOCOL, ReportList, ScanEvent,
    ServerMessage, memory,
};
use warden_service::{Config, Patience, SERVICE_VERSION, ScansAs};

use common::{
    Counted, Lends, administrator, caller, caller_from, caller_lending, connection,
    connection_from, folder, scanner, server, server_with_log, slow_scanner, text, tree, user,
};

/// Long enough for anything that should happen at once, on a machine that
/// is busy with other tests.
const SOON: Duration = Duration::from_secs(20);

/// A scan that lasts, for the tests that stop one: so many files, and so
/// long over each of them with one worker. Twenty seconds in all, and a
/// file at hand is done a twentieth of a second after the scan was told
/// to stop.
const LASTING_FILES: u32 = 400;
const NAP: Duration = Duration::from_millis(50);

#[test]
fn hello_is_answered_with_who_the_service_is() {
    let server = server(scanner(), Config::default());
    let (mut client, service) = caller(&server);
    assert_eq!(client.service().service, SERVICE_VERSION);
    assert_eq!(client.service().engine, ENGINE_VERSION);

    let status = client.status().unwrap();
    assert_eq!(status.service, SERVICE_VERSION);
    assert_eq!(status.engine, ENGINE_VERSION);
    assert!(status.jobs.is_empty());
    assert_eq!(status.scans_finished, 0);

    drop(client);
    service.join().unwrap();
}

#[test]
fn a_scan_through_the_service_is_the_scan_the_engine_makes() {
    let (_keep, dir) = folder();
    tree(&dir, 40, 3);
    let server = server(scanner(), Config::default());
    let (mut client, service) = caller(&server);

    let mut jobs = Vec::new();
    let mut progress = Vec::new();
    let mut live = Vec::new();
    let result = client
        .scan(vec![text(&dir)], &mut |event| match event {
            ScanEvent::Accepted { job } => jobs.push(job),
            ScanEvent::Progress(numbers) => progress.push(numbers),
            ScanEvent::Detection(detection) => live.push(detection.clone()),
        })
        .unwrap();

    // What was said on the way: the job's number once, the numbers at
    // least once (the last time when the scan ended), each detection.
    assert_eq!(jobs, [1]);
    let last = progress.last().unwrap();
    assert_eq!(last.files_scanned, 43);
    assert_eq!(last.detections, 3);
    assert_eq!(live.len(), 3);

    // The report, read with the engine's own types.
    assert_eq!(result.omitted, 0);
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    assert!(!report.cancelled);
    assert_eq!(report.stats.files_scanned, 43);
    assert_eq!(report.detections.len(), 3);
    assert!(
        report
            .detections
            .iter()
            .all(|d| d.verdict == Verdict::Malicious)
    );
    assert_eq!(report.roots, std::slice::from_ref(&dir));

    // The same scan without the service between: the same files found, by
    // the same findings, and the same counts.
    let direct = scanner()
        .scan(&[dir], &mut NoObserver, &CancelToken::new())
        .unwrap();
    assert_eq!(report.detections, direct.detections);
    assert_eq!(report.detectors, direct.detectors);
    assert_eq!(report.stats.bytes_scanned, direct.stats.bytes_scanned);
    assert_eq!(report.stats.files_scanned, direct.stats.files_scanned);
    // And the live detections are the report's, in the order they came.
    let mut live: Vec<warden_engine::Detection> = live
        .into_iter()
        .map(|detection| serde_json::from_value(detection).unwrap())
        .collect();
    live.sort_by(|one, other| one.path.cmp(&other.path));
    assert_eq!(live, direct.detections);

    // The service keeps count.
    let status = client.status().unwrap();
    assert!(status.jobs.is_empty());
    assert_eq!(status.scans_finished, 1);

    drop(client);
    service.join().unwrap();
}

#[test]
fn a_long_report_comes_in_parts_that_each_fit_a_frame() {
    // Four thousand detections are more than a megabyte of report.
    let (_keep, dir) = folder();
    tree(&dir, 5, 4_000);
    let server = server(scanner(), Config::default());
    let (mut near, service) = connection(&server);

    // By hand, frame by frame, to see what is on the wire.
    let send = |stream: &mut memory::Stream, message: &ClientMessage| {
        write_frame(stream, &serde_json::to_vec(message).unwrap()).unwrap();
    };
    send(
        &mut near,
        &ClientMessage::Hello {
            protocol: PROTOCOL,
            client: "test".to_owned(),
        },
    );
    send(
        &mut near,
        &ClientMessage::Scan {
            id: 7,
            roots: vec![text(&dir)],
        },
    );

    let mut frame = Vec::new();
    let mut largest = 0;
    let mut parts = 0;
    let mut detections = Vec::new();
    let mut bytes_of_parts = 0;
    let report = loop {
        // `read_frame` turns down a frame above the limit, so every frame
        // that gets through here is within it.
        read_frame(&mut near, &mut frame).unwrap();
        largest = largest.max(frame.len());
        match serde_json::from_slice::<ServerMessage>(&frame).unwrap() {
            ServerMessage::ReportPart { id, list, items } => {
                assert_eq!(id, 7);
                assert_eq!(list, ReportList::Detections);
                parts += 1;
                bytes_of_parts += frame.len();
                detections.extend(items);
            }
            ServerMessage::Finished {
                id,
                report,
                omitted,
                list_resting,
                list_taken_out,
            } => {
                assert_eq!((id, omitted, list_resting, list_taken_out), (7, 0, 0, 0));
                break report;
            }
            _ => {}
        }
    };
    assert!(largest <= MAX_FRAME);
    assert!(
        bytes_of_parts > MAX_FRAME,
        "{bytes_of_parts} bytes of parts"
    );
    assert!(parts >= 4, "{parts} parts");
    // No part is far beyond the size that parts are cut at.
    assert!(largest < 2 * warden_ipc::PART_BYTES, "{largest} bytes");

    // Nothing is lost and nothing is twice: the parts are the list.
    assert_eq!(detections.len(), 4_000);
    assert_eq!(report["detections"], json!([]));
    assert_eq!(report["stats"]["detections"], 4_000);
    let direct = scanner()
        .scan(&[dir], &mut NoObserver, &CancelToken::new())
        .unwrap();
    let sent: Vec<warden_engine::Detection> = detections
        .into_iter()
        .map(|detection| serde_json::from_value(detection).unwrap())
        .collect();
    assert_eq!(sent, direct.detections);

    drop(near);
    service.join().unwrap();
}

#[test]
fn a_caller_of_another_protocol_is_told_which_one_the_service_speaks() {
    let server = server(scanner(), Config::default());
    let (near, service) = connection(&server);
    let mut connection = Connection::new(near);
    connection
        .send(&ClientMessage::Hello {
            protocol: PROTOCOL + 1,
            client: "from the future".to_owned(),
        })
        .unwrap();
    match connection.receive::<ServerMessage>().unwrap() {
        ServerMessage::Refused { protocols, message } => {
            assert_eq!(protocols, [PROTOCOL]);
            assert!(
                message.contains(&format!("protocol {PROTOCOL}")),
                "{message}"
            );
        }
        other => panic!("not refused: {other:?}"),
    }
    // And that was the conversation.
    assert!(
        connection
            .receive::<ServerMessage>()
            .unwrap_err()
            .is_closed()
    );
    service.join().unwrap();
}

#[test]
fn a_request_before_hello_ends_the_conversation() {
    let server = server(scanner(), Config::default());
    for first in [
        serde_json::to_vec(&ClientMessage::Status { id: 1 }).unwrap(),
        b"{\"type\":\"nonsense\"}".to_vec(),
        b"not json at all".to_vec(),
    ] {
        let (mut near, service) = connection(&server);
        write_frame(&mut near, &first).unwrap();
        let mut connection = Connection::new(near);
        match connection.receive::<ServerMessage>().unwrap() {
            ServerMessage::Error { id, code, .. } => {
                assert_eq!((id, code), (0, ErrorCode::Protocol));
            }
            other => panic!("not an error: {other:?}"),
        }
        assert!(
            connection
                .receive::<ServerMessage>()
                .unwrap_err()
                .is_closed()
        );
        service.join().unwrap();
    }
}

#[test]
fn what_is_no_request_is_answered_and_the_conversation_goes_on() {
    let server = server(scanner(), Config::default());
    let (mut near, service) = greeted(&server);
    let hello = serde_json::to_vec(&ClientMessage::Hello {
        protocol: PROTOCOL,
        client: "test".to_owned(),
    })
    .unwrap();
    for nonsense in [
        b"{\"type\":\"format_disk\",\"id\":3}".as_slice(),
        b"[1,2,3]",
        b"\xff\xfe\x00",
        hello.as_slice(),
    ] {
        write_frame(&mut near, nonsense).unwrap();
    }
    write_frame(
        &mut near,
        &serde_json::to_vec(&ClientMessage::Status { id: 9 }).unwrap(),
    )
    .unwrap();

    let mut connection = Connection::new(near);
    for _ in 0..4 {
        match connection.receive::<ServerMessage>().unwrap() {
            ServerMessage::Error { id, code, .. } => {
                assert_eq!((id, code), (0, ErrorCode::Protocol));
            }
            other => panic!("not an error: {other:?}"),
        }
    }
    assert!(matches!(
        connection.receive::<ServerMessage>().unwrap(),
        ServerMessage::Status { id: 9, .. }
    ));
    drop(connection);
    service.join().unwrap();
}

#[test]
fn a_frame_that_lies_about_its_length_ends_the_conversation_with_a_word() {
    let server = server(scanner(), Config::default());
    for length in [0_u32, (MAX_FRAME + 1) as u32, u32::MAX] {
        let (mut near, service) = greeted(&server);
        // The next bytes are a length, and no message can have it.
        near.write_all(&length.to_le_bytes()).unwrap();
        let mut connection = Connection::new(near);
        match connection.receive::<ServerMessage>().unwrap() {
            ServerMessage::Error { id, code, message } => {
                assert_eq!((id, code), (0, ErrorCode::Protocol));
                assert!(message.contains("message"), "{message}");
            }
            other => panic!("not an error: {other:?}"),
        }
        assert!(
            connection
                .receive::<ServerMessage>()
                .unwrap_err()
                .is_closed()
        );
        service.join().unwrap();
    }
}

/// A caller's end after `hello`, as bare bytes, for tests that then write
/// bytes of their own.
fn greeted(server: &Arc<warden_service::Server>) -> (memory::Stream, thread::JoinHandle<()>) {
    let (mut near, service) = connection(server);
    let hello = serde_json::to_vec(&ClientMessage::Hello {
        protocol: PROTOCOL,
        client: "test".to_owned(),
    })
    .unwrap();
    write_frame(&mut near, &hello).unwrap();
    let mut frame = Vec::new();
    read_frame(&mut near, &mut frame).unwrap();
    assert!(matches!(
        serde_json::from_slice::<ServerMessage>(&frame).unwrap(),
        ServerMessage::Hello { .. }
    ));
    (near, service)
}

#[test]
fn a_scan_request_that_makes_no_sense_is_turned_down_and_says_why() {
    let (_keep, dir) = folder();
    tree(&dir, 1, 0);
    let server = server(scanner(), Config::default());
    let (mut client, service) = caller(&server);

    let mut ask = |roots: Vec<String>| client.scan(roots, &mut |_| {}).unwrap_err();

    let none = ask(Vec::new());
    assert_eq!(none.code(), Some(ErrorCode::BadRequest));

    let relative = ask(vec!["some/folder".to_owned()]);
    assert_eq!(relative.code(), Some(ErrorCode::BadRequest));
    assert!(relative.to_string().contains("full path"), "{relative}");

    let up = ask(vec![text(&dir.join("..").join("elsewhere"))]);
    assert_eq!(up.code(), Some(ErrorCode::BadRequest));

    let many = ask(vec![text(&dir); 65]);
    assert_eq!(many.code(), Some(ErrorCode::BadRequest));

    let missing = ask(vec![text(&dir.join("not-there"))]);
    assert_eq!(missing.code(), Some(ErrorCode::NotFound));
    assert!(missing.to_string().contains("not-there"), "{missing}");

    // None of them was a scan, and the next request is answered.
    let status = client.status().unwrap();
    assert!(status.jobs.is_empty());
    // The one with a path that is not there got a number before the
    // engine found that out.
    assert_eq!(status.scans_finished, 1);

    drop(client);
    service.join().unwrap();
}

#[test]
fn a_scan_is_cancelled_from_a_second_connection_within_a_second() {
    // Twenty seconds, if nobody stops it.
    let (_keep, dir) = folder();
    tree(&dir, LASTING_FILES, 0);
    let (server, log) = server_with_log(slow_scanner(NAP), Config::default());
    let (mut scanning, first) = caller(&server);
    let (mut other, second) = caller(&server);

    let (job_known, job) = std::sync::mpsc::channel();
    let root = text(&dir);
    let scan = thread::spawn(move || {
        let result = scanning.scan(vec![root], &mut |event| {
            if let ScanEvent::Accepted { job } = event {
                job_known.send(job).unwrap();
            }
        });
        (result, Instant::now())
    });
    let job = job.recv_timeout(SOON).unwrap();
    assert_eq!(other.status().unwrap().jobs, [job]);
    // Let it get somewhere.
    thread::sleep(Duration::from_millis(200));

    let asked = Instant::now();
    assert!(other.cancel(job).unwrap());
    let (result, ended) = scan.join().unwrap();
    let took = ended.duration_since(asked);
    println!("a cancelled scan ended {took:?} after it was asked to");
    assert!(took < Duration::from_secs(1), "{took:?}");

    let report: ScanReport = serde_json::from_value(result.unwrap().report).unwrap();
    assert!(report.cancelled);
    assert!(report.stats.files_scanned > 0);
    assert!(report.stats.files_scanned < u64::from(LASTING_FILES));

    // It is over in the service too, and cancelling it again finds
    // nothing to cancel, which is no fault.
    let status = other.status().unwrap();
    assert!(status.jobs.is_empty());
    assert_eq!(status.scans_finished, 1);
    assert!(!other.cancel(job).unwrap());
    assert!(!other.cancel(job + 100).unwrap());

    let lines = log.lock().unwrap().clone();
    assert!(
        lines.iter().any(|line| line == "scan 1: started, 1 path"),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line == "scan 1: asked to stop"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("scan 1: stopped, ")),
        "{lines:?}"
    );

    drop(other);
    first.join().unwrap();
    second.join().unwrap();
}

#[test]
fn no_more_scans_run_than_the_service_takes() {
    let (_keep, dir) = folder();
    tree(&dir, LASTING_FILES, 0);
    let config = Config {
        max_scans: 1,
        ..Config::default()
    };
    let server = server(slow_scanner(NAP), config);
    let (mut scanning, first) = caller(&server);
    let (mut other, second) = caller(&server);

    let (job_known, job) = std::sync::mpsc::channel();
    let root = text(&dir);
    let scan = {
        let root = root.clone();
        thread::spawn(move || {
            scanning.scan(vec![root], &mut |event| {
                if let ScanEvent::Accepted { job } = event {
                    job_known.send(job).unwrap();
                }
            })
        })
    };
    let job = job.recv_timeout(SOON).unwrap();

    let busy = other.scan(vec![root.clone()], &mut |_| {}).unwrap_err();
    assert_eq!(busy.code(), Some(ErrorCode::Busy));
    assert!(busy.to_string().contains("1 scan already"), "{busy}");

    // When the first has ended there is room again.
    assert!(other.cancel(job).unwrap());
    let report: ScanReport = serde_json::from_value(scan.join().unwrap().unwrap().report).unwrap();
    assert!(report.cancelled);
    let (job_known, second_job) = std::sync::mpsc::channel();
    let cancel_from = thread::spawn({
        let server = Arc::clone(&server);
        move || {
            let job = second_job.recv_timeout(SOON).unwrap();
            assert!(server.jobs().cancel(job, &warden_service::this_process()));
        }
    });
    let again = other
        .scan(vec![root], &mut |event| {
            if let ScanEvent::Accepted { job } = event {
                job_known.send(job).unwrap();
            }
        })
        .unwrap();
    assert_eq!(again.report["cancelled"], true);
    cancel_from.join().unwrap();

    drop(other);
    first.join().unwrap();
    second.join().unwrap();
}

#[test]
fn a_scan_whose_caller_leaves_is_stopped() {
    let (_keep, dir) = folder();
    tree(&dir, LASTING_FILES, 0);
    let (server, log) = server_with_log(slow_scanner(NAP), Config::default());
    let (near, service) = connection(&server);
    let mut connection = Connection::new(near);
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
        ServerMessage::Accepted { id: 1, job: 1 }
    ));
    assert_eq!(server.jobs().running(), [1]);

    // The caller is gone, without a word.
    let left = Instant::now();
    drop(connection);
    assert!(server.jobs().wait_until_idle(SOON));
    let took = left.elapsed();
    println!("the scan of a caller that left ended {took:?} later");
    // The service notices at its next word to the caller, and it has one
    // every tenth of a second.
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_eq!(server.jobs().finished(), 1);
    service.join().unwrap();

    let lines = log.lock().unwrap().clone();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("scan 1: stopped, ")
                && line.ends_with(", and its caller is gone")),
        "{lines:?}"
    );
}

/// A caller that has said hello and asked for a scan of `dir`, over a
/// connection that holds only so many bytes on their way, and that reads
/// nothing from here on. Returns the caller's end, to be kept or dropped,
/// and the service's thread.
fn a_caller_that_stops_reading(
    server: &Arc<warden_service::Server>,
    dir: &std::path::Path,
) -> (Connection<memory::Stream>, thread::JoinHandle<()>) {
    let (near, far) = memory::pair_with_room(2_048);
    let service = {
        let server = Arc::clone(server);
        thread::spawn(move || server.handle(far))
    };
    let mut connection = Connection::new(near);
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
            roots: vec![text(dir)],
        })
        .unwrap();
    assert!(matches!(
        connection.receive::<ServerMessage>().unwrap(),
        ServerMessage::Accepted { id: 1, job: 1 }
    ));
    (connection, service)
}

#[test]
fn a_caller_that_stops_reading_does_not_hold_up_its_scan() {
    // Enough detections that what the scan has to say is far more than
    // the caller's end takes.
    let (_keep, dir) = folder();
    tree(&dir, 200, 600);
    let server = server(scanner(), Config::default());
    let (connection, service) = a_caller_that_stops_reading(&server, &dir);
    // And from here on the caller reads nothing.

    // The scan ends all the same, and gives its place back.
    assert!(server.jobs().wait_until_idle(SOON));
    assert_eq!(server.jobs().finished(), 1);
    // Its report is not through, and cannot be: the caller's end is full.
    assert!(!service.is_finished());
    // Another caller is served meanwhile.
    let (mut other, second) = caller(&server);
    let result = other.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!(result.report["stats"]["detections"], 600);
    drop(other);
    second.join().unwrap();

    // The caller hangs up, and the service lets go of it.
    drop(connection);
    service.join().unwrap();
}

/// A service that waits for its callers only as long as `patience` says.
fn impatient(patience: Patience) -> Arc<warden_service::Server> {
    server(
        scanner(),
        Config {
            patience,
            ..Config::default()
        },
    )
}

/// What the service says to a caller that it waited for too long, and
/// then nothing more: the connection is at its end.
fn told_that_time_ran_out(connection: &mut Connection<memory::Stream>) -> String {
    let said = connection.receive::<ServerMessage>().unwrap();
    let ServerMessage::Error {
        id: 0,
        code: ErrorCode::Timeout,
        message,
    } = said
    else {
        panic!("not told that the time ran out, but: {said:?}");
    };
    let after = connection.receive::<ServerMessage>().unwrap_err();
    assert!(after.is_closed(), "{after}");
    message
}

#[test]
fn a_caller_that_stops_reading_is_let_go_when_its_time_is_up() {
    // The same caller, and a service that gives a caller a third of a
    // second to take what it is sent.
    let (_keep, dir) = folder();
    tree(&dir, 200, 600);
    let server = impatient(Patience {
        answer: Duration::from_millis(300),
        ..Patience::default()
    });
    let started = Instant::now();
    let (connection, service) = a_caller_that_stops_reading(&server, &dir);

    // Nobody hangs up. The service ends the conversation by itself.
    // That is waited for with a bound: if the scan were over before
    // the caller's end is full, the service would have nothing to
    // write and would wait for the caller's next word, and a test
    // that joined it would not fail but never end.
    while !service.is_finished() {
        assert!(
            started.elapsed() < SOON,
            "the service did not let go of a caller that had stopped reading"
        );
        thread::sleep(Duration::from_millis(5));
    }
    service.join().unwrap();
    let took = started.elapsed();
    println!("a caller that stopped reading was let go {took:?} after it connected");
    assert!(took >= Duration::from_millis(300), "{took:?}");
    assert!(took < SOON, "{took:?}");
    // Its scan has given its place back, finished or stopped.
    assert!(server.jobs().running().is_empty());
    assert_eq!(server.jobs().finished(), 1);
    drop(connection);
}

#[test]
fn a_caller_that_says_nothing_is_let_go() {
    let server = impatient(Patience {
        hello: Duration::from_millis(200),
        ..Patience::default()
    });
    let (near, far) = memory::pair();
    let service = {
        let server = Arc::clone(&server);
        thread::spawn(move || server.handle(far))
    };
    let started = Instant::now();
    let mut connection = Connection::new(near);
    let message = told_that_time_ran_out(&mut connection);
    let took = started.elapsed();
    println!("a caller that said nothing was let go after {took:?}: {message}");
    assert!(message.contains("no hello within 0.2 s"), "{message}");
    assert!(took >= Duration::from_millis(200), "{took:?}");
    assert!(took < SOON, "{took:?}");
    service.join().unwrap();
}

#[test]
fn a_caller_that_begins_a_message_and_does_not_end_it_is_let_go() {
    // Two of the four bytes that say how long a message is, and then
    // nothing. The wait for hello is long; the wait for the rest of a
    // message that has begun is not.
    let server = impatient(Patience {
        hello: SOON,
        message: Duration::from_millis(200),
        ..Patience::default()
    });
    let (mut near, far) = memory::pair();
    let service = {
        let server = Arc::clone(&server);
        thread::spawn(move || server.handle(far))
    };
    let started = Instant::now();
    near.write_all(&[40, 0]).unwrap();
    let mut connection = Connection::new(near);
    let message = told_that_time_ran_out(&mut connection);
    let took = started.elapsed();
    println!("a caller that began a message and stopped was let go after {took:?}");
    assert!(message.contains("not ended within 0.2 s"), "{message}");
    assert!(took >= Duration::from_millis(200), "{took:?}");
    assert!(took < SOON / 2, "{took:?}");
    service.join().unwrap();
}

#[test]
fn a_caller_that_asks_for_nothing_is_let_go_and_one_that_asks_is_not() {
    let server = impatient(Patience {
        idle: Duration::from_millis(400),
        ..Patience::default()
    });
    let (mut asking, first) = caller(&server);
    let (near, far) = memory::pair();
    let second = {
        let server = Arc::clone(&server);
        thread::spawn(move || server.handle(far))
    };
    let mut silent = Connection::new(near);
    silent
        .send(&ClientMessage::Hello {
            protocol: PROTOCOL,
            client: "test".to_owned(),
        })
        .unwrap();
    assert!(matches!(
        silent.receive::<ServerMessage>().unwrap(),
        ServerMessage::Hello { .. }
    ));

    // One asks how things are, again and again, for three times as long
    // as the service waits. The other says nothing more.
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(1_200) {
        assert!(asking.status().unwrap().jobs.is_empty());
        thread::sleep(Duration::from_millis(100));
    }
    let message = told_that_time_ran_out(&mut silent);
    assert!(message.contains("nothing was asked for 0.4 s"), "{message}");
    assert!(message.contains("a new one can be made"), "{message}");
    second.join().unwrap();
    // The one that kept asking is still served.
    assert!(asking.status().unwrap().jobs.is_empty());
    drop(asking);
    first.join().unwrap();
}

#[test]
fn the_service_says_who_it_takes_a_caller_for() {
    let server = server(scanner(), Config::default());
    let (mut ann, first) = caller_from(&server, user("ann"));
    let (mut root, second) = caller_from(&server, administrator("root"));
    let (mut nobody, third) = caller(&server);
    assert_eq!(ann.status().unwrap().caller, Some(user("ann")));
    assert_eq!(root.status().unwrap().caller, Some(administrator("root")));
    // A connection in memory without more: the service's own process.
    assert_eq!(
        nobody.status().unwrap().caller,
        Some(warden_service::this_process())
    );
    drop((ann, root, nobody));
    for service in [first, second, third] {
        service.join().unwrap();
    }
}

#[test]
fn a_scan_is_its_callers_and_nobody_elses_but_an_administrators() {
    // Ann scans. Bob, who is another user, is not told of it and cannot
    // stop it. An administrator is, and can.
    let (_keep, dir) = folder();
    tree(&dir, LASTING_FILES, 0);
    let server = server(slow_scanner(NAP), Config::default());
    let (mut ann, first) = caller_from(&server, user("ann"));
    let (mut ann_again, second) = caller_from(&server, user("ann"));
    let (mut bob, third) = caller_from(&server, user("bob"));
    let (mut root, fourth) = caller_from(&server, administrator("root"));

    let (job_known, job) = std::sync::mpsc::channel();
    let root_of_scan = text(&dir);
    let scan = thread::spawn(move || {
        ann.scan(vec![root_of_scan], &mut |event| {
            if let ScanEvent::Accepted { job } = event {
                job_known.send(job).unwrap();
            }
        })
    });
    let job = job.recv_timeout(SOON).unwrap();

    // Who is told that it runs.
    assert_eq!(ann_again.status().unwrap().jobs, [job]);
    assert_eq!(root.status().unwrap().jobs, [job]);
    assert!(bob.status().unwrap().jobs.is_empty());

    // Bob asks to stop it, by its number, which he could have guessed:
    // numbers count up from one. He gets the answer that he would get
    // for a scan that is not there, and the scan goes on.
    assert!(!bob.cancel(job).unwrap());
    thread::sleep(NAP * 4);
    assert_eq!(server.jobs().running(), [job]);

    // Ann's second connection stops it. That is how Ctrl-C works.
    assert!(ann_again.cancel(job).unwrap());
    let report: ScanReport = serde_json::from_value(scan.join().unwrap().unwrap().report).unwrap();
    assert!(report.cancelled);
    assert!(server.jobs().wait_until_idle(SOON));

    // What has ended is counted for whom it was.
    assert_eq!(ann_again.status().unwrap().scans_finished, 1);
    assert_eq!(bob.status().unwrap().scans_finished, 0);
    assert_eq!(root.status().unwrap().scans_finished, 1);

    drop((ann_again, bob, root));
    for service in [first, second, third, fourth] {
        service.join().unwrap();
    }
}

#[test]
fn an_administrator_can_stop_anybodys_scan() {
    let (_keep, dir) = folder();
    tree(&dir, LASTING_FILES, 0);
    let server = server(slow_scanner(NAP), Config::default());
    let (mut ann, first) = caller_from(&server, user("ann"));
    let (mut root, second) = caller_from(&server, administrator("root"));

    let (job_known, job) = std::sync::mpsc::channel();
    let root_of_scan = text(&dir);
    let scan = thread::spawn(move || {
        ann.scan(vec![root_of_scan], &mut |event| {
            if let ScanEvent::Accepted { job } = event {
                job_known.send(job).unwrap();
            }
        })
    });
    let job = job.recv_timeout(SOON).unwrap();
    assert!(root.cancel(job).unwrap());
    let report: ScanReport = serde_json::from_value(scan.join().unwrap().unwrap().report).unwrap();
    assert!(report.cancelled);

    drop(root);
    first.join().unwrap();
    second.join().unwrap();
}

#[test]
fn a_scan_asked_for_with_an_administrators_rights_is_not_the_same_users_without_them() {
    // On Windows one user has programs with an administrator's rights
    // and programs without at a time. Ann asks for a scan from a
    // terminal that has them. A program of hers that has not is not
    // told of it and cannot stop it, as if it were another user's.
    let (_keep, dir) = folder();
    tree(&dir, LASTING_FILES, 0);
    let server = server(slow_scanner(NAP), Config::default());
    let (mut with_rights, first) = caller_from(&server, administrator("ann"));
    let (mut with_rights_again, second) = caller_from(&server, administrator("ann"));
    let (mut without, third) = caller_from(&server, user("ann"));

    let (job_known, job) = std::sync::mpsc::channel();
    let root_of_scan = text(&dir);
    let scan = thread::spawn(move || {
        with_rights.scan(vec![root_of_scan], &mut |event| {
            if let ScanEvent::Accepted { job } = event {
                job_known.send(job).unwrap();
            }
        })
    });
    let job = job.recv_timeout(SOON).unwrap();

    assert_eq!(with_rights_again.status().unwrap().jobs, [job]);
    assert!(without.status().unwrap().jobs.is_empty());
    assert!(!without.cancel(job).unwrap());
    thread::sleep(NAP * 4);
    assert_eq!(server.jobs().running(), [job]);

    assert!(with_rights_again.cancel(job).unwrap());
    let report: ScanReport = serde_json::from_value(scan.join().unwrap().unwrap().report).unwrap();
    assert!(report.cancelled);
    assert!(server.jobs().wait_until_idle(SOON));

    // And it is not counted among hers without them.
    assert_eq!(without.status().unwrap().scans_finished, 0);
    assert_eq!(with_rights_again.status().unwrap().scans_finished, 1);

    drop((with_rights_again, without));
    for service in [first, second, third] {
        service.join().unwrap();
    }
}

/// What a caller is told that the service has no place for: the error at
/// `hello`, as text.
fn turned_away(server: &Arc<warden_service::Server>, who: warden_ipc::Identity) -> String {
    let (near, service) = connection_from(server, who);
    let error = match warden_ipc::Client::connect(near, "test") {
        Ok(_) => panic!("a caller was taken that there is no place for"),
        Err(error) => error,
    };
    service.join().unwrap();
    assert!(
        matches!(
            &error,
            ClientError::Service {
                code: ErrorCode::Busy,
                ..
            }
        ),
        "{error}"
    );
    error.to_string()
}

#[test]
fn one_user_gets_only_so_many_of_the_places() {
    let config = Config {
        max_connections_per_user: 2,
        ..Config::default()
    };
    let server = server(scanner(), config);
    let (first, one) = caller_from(&server, user("ann"));
    let (second, two) = caller_from(&server, user("ann"));

    // A third of the same user is told why not, and another user is
    // taken all the same.
    let why = turned_away(&server, user("ann"));
    assert!(why.contains("this user has 2 connections"), "{why}");
    let (mut bob, three) = caller_from(&server, user("bob"));
    assert!(bob.status().unwrap().jobs.is_empty());

    // The share is of the callers without an administrator's rights. Ann
    // with those rights is the same user to the system, and her other
    // programs do not keep her out: as many times as she likes, up to
    // what the service takes in all.
    let (mut elevated, four) = caller_from(&server, administrator("ann"));
    let (also_elevated, five) = caller_from(&server, administrator("ann"));
    let (and_again, six) = caller_from(&server, administrator("ann"));
    assert!(elevated.status().unwrap().jobs.is_empty());
    // And those do not count in her share either.
    let why = turned_away(&server, user("ann"));
    assert!(why.contains("this user has 2 connections"), "{why}");

    // When one of them leaves, its place is the user's again.
    drop(first);
    one.join().unwrap();
    let (mut third, seven) = caller_from(&server, user("ann"));
    assert!(third.status().unwrap().jobs.is_empty());

    drop((second, third, bob, elevated, also_elevated, and_again));
    for service in [two, three, four, five, six, seven] {
        service.join().unwrap();
    }
}

#[test]
fn a_caller_has_one_of_its_users_places_from_the_moment_it_connects() {
    // Not from its first word. A user who may have one connection
    // makes one and says nothing on it; the next of that user is turned
    // away, and another user is not.
    let config = Config {
        max_connections_per_user: 1,
        ..Config::default()
    };
    let server = server(scanner(), config);
    let (silent, one) = connection_from(&server, user("ann"));
    // The service's thread for it runs beside this one. Once it has
    // looked at who connected, the place is taken, and nothing was said
    // on the connection to bring that about.
    let started = Instant::now();
    while server.places_of("ann") == 0 {
        assert!(started.elapsed() < SOON, "the caller was never counted");
        thread::sleep(Duration::from_millis(1));
    }
    let why = turned_away(&server, user("ann"));
    assert!(why.contains("this user has 1 connections"), "{why}");
    let (mut bob, two) = caller_from(&server, user("bob"));
    assert!(bob.status().unwrap().jobs.is_empty());

    // When the silent one leaves, its place is free.
    drop(silent);
    one.join().unwrap();
    assert_eq!(server.places_of("ann"), 0);
    let (mut ann, three) = caller_from(&server, user("ann"));
    assert!(ann.status().unwrap().jobs.is_empty());

    drop((ann, bob));
    two.join().unwrap();
    three.join().unwrap();
}

#[test]
fn a_caller_that_the_connection_does_not_name_is_turned_away_before_it_is_heard() {
    let (server, log) = server_with_log(scanner(), Config::default());
    let (near, service) = common::connection_of_nobody(&server);
    // The service does not wait for a word of it.
    service.join().unwrap();
    let error = match warden_ipc::Client::connect(near, "test") {
        Ok(_) => panic!("a caller was taken that the service could not name"),
        Err(error) => error,
    };
    assert_eq!(error.code(), Some(ErrorCode::NotAllowed));
    assert!(
        error
            .to_string()
            .contains("the service could not find out who is calling"),
        "{error}"
    );
    let lines = log.lock().unwrap().clone();
    assert_eq!(
        lines,
        [
            "a caller was let go: who it is could not be found out: the stand-in does not say; \
             that makes 1 since the service started"
        ]
    );

    // A program can send such callers without end, and the service
    // does not write a line for each: the next is for the tenth. The
    // count is of its own kind. A caller from below the level of an
    // ordinary program, which is let go for another reason, is the
    // first of its kind after all of these and gets its line.
    for _ in 1..40 {
        let (near, service) = common::connection_of_nobody(&server);
        service.join().unwrap();
        drop(near);
    }
    let (near, service) = common::connection_from_below(&server);
    service.join().unwrap();
    drop(near);
    let lines = log.lock().unwrap().clone();
    assert_eq!(
        lines[1..],
        [
            "a caller was let go: who it is could not be found out: the stand-in does not say; \
             that makes 10 since the service started",
            "a caller was let go: it runs below the level of an ordinary program; that makes 1 \
             since the service started",
        ]
    );
}

#[test]
fn a_caller_from_below_the_level_of_an_ordinary_program_is_let_go_before_it_has_a_place() {
    // On Windows a program below that level cannot write to the
    // service, but it can open the pipe to read, and whether a caller
    // has an administrator's rights is decided by a group and not by
    // the level. So such a caller is nobody: it is let go before it
    // has a place or a name, and without a wait for its first word.
    // Here the connection is a stand-in that says so, and the rule is
    // the service's own on every system.
    let config = Config {
        max_connections: 2,
        max_connections_per_user: 1,
        ..Config::default()
    };
    let (server, log) = server_with_log(scanner(), config);
    let (near, service) = common::connection_from_below(&server);
    // The service does not wait for a word of it.
    service.join().unwrap();
    let error = match warden_ipc::Client::connect(near, "test") {
        Ok(_) => panic!("a caller from below the level of an ordinary program was taken"),
        Err(error) => error,
    };
    assert_eq!(error.code(), Some(ErrorCode::NotAllowed));
    assert!(
        error
            .to_string()
            .contains("below the level of an ordinary program"),
        "{error}"
    );

    // Very many of them, one after the other, as a program would send
    // them that does nothing else. None takes a place, and the log has
    // a line for the first, the tenth and the hundredth, not for each.
    for _ in 1..250 {
        let (near, service) = common::connection_from_below(&server);
        service.join().unwrap();
        drop(near);
    }
    let lines = log.lock().unwrap().clone();
    assert_eq!(
        lines,
        [
            "a caller was let go: it runs below the level of an ordinary program; that makes 1 \
             since the service started",
            "a caller was let go: it runs below the level of an ordinary program; that makes 10 \
             since the service started",
            "a caller was let go: it runs below the level of an ordinary program; that makes 100 \
             since the service started",
        ]
    );

    // And the two places are still there for those who may have them.
    let (mut ann, first) = caller_from(&server, user("ann"));
    let (mut bob, second) = caller_from(&server, user("bob"));
    assert_eq!(ann.status().unwrap().caller, Some(user("ann")));
    assert_eq!(bob.status().unwrap().caller, Some(user("bob")));
    drop((ann, bob));
    first.join().unwrap();
    second.join().unwrap();
}

#[test]
fn an_administrators_own_programs_do_not_take_the_place_kept_for_him() {
    // A review found this one. Ann is an administrator. Her programs
    // without those rights fill her share, which here is everything that
    // is anybody's. The place that is kept is kept for her with those
    // rights: to the system both are the same user, and a count by user
    // that came before the question of rights turned her away.
    let config = Config {
        max_connections: 3,
        max_connections_per_user: 2,
        kept_for_administrators: 1,
        ..Config::default()
    };
    let server = server(scanner(), config);
    let (first, one) = caller_from(&server, user("ann"));
    let (second, two) = caller_from(&server, user("ann"));
    let why = turned_away(&server, user("ann"));
    assert!(why.contains("this user has 2 connections"), "{why}");

    let (mut elevated, three) = caller_from(&server, administrator("ann"));
    let status = elevated.status().unwrap();
    assert_eq!(status.caller, Some(administrator("ann")));

    drop((first, second, elevated));
    for service in [one, two, three] {
        service.join().unwrap();
    }
}

#[test]
fn one_user_gets_only_a_share_of_the_scans() {
    // Two scans may run, and one of them may be one user's. Ann's second
    // is turned away while her first runs, and Bob's is not.
    let (_keep, dir) = folder();
    tree(&dir, LASTING_FILES, 0);
    let config = Config {
        max_scans: 2,
        max_scans_per_user: 1,
        ..Config::default()
    };
    let server = server(slow_scanner(NAP), config);
    let (mut ann, first) = caller_from(&server, user("ann"));
    let (mut ann_again, second) = caller_from(&server, user("ann"));
    let (mut bob, third) = caller_from(&server, user("bob"));
    let root = text(&dir);

    let started = |caller: warden_ipc::Client<_>, root: String| {
        let (job_known, job) = std::sync::mpsc::channel();
        let mut caller = caller;
        let scan = thread::spawn(move || {
            let outcome = caller.scan(vec![root], &mut |event| {
                if let ScanEvent::Accepted { job } = event {
                    job_known.send(job).unwrap();
                }
            });
            (caller, outcome)
        });
        (job.recv_timeout(SOON).unwrap(), scan)
    };
    let (of_ann, scan_of_ann) = started(ann, root.clone());

    let busy = ann_again.scan(vec![root.clone()], &mut |_| {}).unwrap_err();
    assert_eq!(busy.code(), Some(ErrorCode::Busy));
    assert!(
        busy.to_string().contains("1 scan of this user already"),
        "{busy}"
    );
    // Being turned away is an answer, not the end: the connection goes on.
    assert_eq!(ann_again.status().unwrap().jobs, [of_ann]);

    let (of_bob, scan_of_bob) = started(bob, root.clone());
    assert_eq!(server.jobs().running(), [of_ann, of_bob]);

    // With two running the service is full, and that is what a third
    // caller is told: the share is not the reason any more.
    let full = ann_again.scan(vec![root.clone()], &mut |_| {}).unwrap_err();
    assert!(full.to_string().contains("2 scans already"), "{full}");

    assert!(ann_again.cancel(of_ann).unwrap());
    let (returned, outcome) = scan_of_ann.join().unwrap();
    ann = returned;
    let report: ScanReport = serde_json::from_value(outcome.unwrap().report).unwrap();
    assert!(report.cancelled);

    // Her one has ended, so the next is hers to start.
    let (again, scan_again) = started(ann, root);
    assert_eq!(server.jobs().running(), [of_bob, again]);

    let anybodys = administrator("root");
    assert!(server.jobs().cancel(of_bob, &anybodys));
    assert!(server.jobs().cancel(again, &anybodys));
    let (returned_bob, outcome) = scan_of_bob.join().unwrap();
    bob = returned_bob;
    assert_eq!(outcome.unwrap().report["cancelled"], true);
    let (returned_ann, outcome) = scan_again.join().unwrap();
    assert_eq!(outcome.unwrap().report["cancelled"], true);

    drop((returned_ann, ann_again, bob));
    for service in [first, second, third] {
        service.join().unwrap();
    }
}

#[test]
fn the_installed_service_holds_every_user_to_a_share_and_reads_with_the_callers_rights() {
    // The limits that the service runs with when Windows starts it. A
    // service for a whole computer in which one user can take every
    // place, or every scan, is one that any user can switch off for the
    // others.
    let config = Config::installed();
    assert_eq!(config.scans_as, warden_service::ScansAs::Caller);
    assert!(config.max_scans_per_user < config.max_scans);
    assert!(config.kept_for_administrators > 0);
    assert!(
        config.max_connections_per_user < config.max_connections - config.kept_for_administrators
    );

    // And what they do. One user takes as many places as one user gets,
    // and is turned away at the next; another user is taken.
    let server = server(scanner(), config);
    let mut of_ann = Vec::new();
    for _ in 0..config.max_connections_per_user {
        of_ann.push(caller_from(&server, user("ann")));
    }
    let why = turned_away(&server, user("ann"));
    assert!(
        why.contains(&format!(
            "this user has {} connections",
            config.max_connections_per_user
        )),
        "{why}"
    );
    let (mut bob, service_of_bob) = caller_from(&server, user("bob"));
    assert!(bob.status().unwrap().jobs.is_empty());

    // A caller that did not let the service act for it gets no scan:
    // the installed service reads with the caller's rights or not at
    // all.
    let (_keep, dir) = folder();
    tree(&dir, 3, 1);
    let (mut carol, service_of_carol) = caller_lending(&server, user("carol"), Lends::Nothing);
    let refused = carol.scan(vec![text(&dir)], &mut |_| {}).unwrap_err();
    assert_eq!(refused.code(), Some(ErrorCode::NotAllowed));
    // One that did gets its scan.
    let result = bob.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!(result.report["stats"]["detections"], 1);

    drop((bob, carol));
    service_of_bob.join().unwrap();
    service_of_carol.join().unwrap();
    for (caller, service) in of_ann {
        drop(caller);
        service.join().unwrap();
    }
}

#[test]
fn places_that_are_kept_for_administrators_are_not_taken_by_others() {
    // Three places, one of them kept: two users fill what is anybody's,
    // and an administrator still gets in.
    let config = Config {
        max_connections: 3,
        kept_for_administrators: 1,
        ..Config::default()
    };
    let server = server(scanner(), config);
    let (ann, one) = caller_from(&server, user("ann"));
    let (bob, two) = caller_from(&server, user("bob"));
    let why = turned_away(&server, user("cat"));
    assert!(
        why.contains("the 2 places for callers without administrator rights are taken"),
        "{why}"
    );
    let (mut root, three) = caller_from(&server, administrator("root"));
    assert!(root.status().unwrap().jobs.is_empty());

    // A service that keeps more than it has still has a place for
    // anybody.
    let all_kept = common::server(
        scanner(),
        Config {
            max_connections: 2,
            kept_for_administrators: 5,
            ..Config::default()
        },
    );
    let (mut somebody, four) = caller_from(&all_kept, user("ann"));
    assert!(somebody.status().unwrap().jobs.is_empty());

    drop((ann, bob, root, somebody));
    for service in [one, two, three, four] {
        service.join().unwrap();
    }
}

/// A service that has more rights than its callers, as the installed
/// one will: it scans with the caller's.
fn for_its_callers() -> Config {
    Config {
        scans_as: ScansAs::Caller,
        ..Config::default()
    }
}

#[test]
fn a_service_that_scans_as_its_callers_reads_with_their_rights() {
    let (_keep, dir) = folder();
    tree(&dir, 20, 3);
    let server = server(common::scanner_that_checks_its_rights(), for_its_callers());
    let rights = Counted::new();
    let lends = Lends::These(Arc::clone(&rights) as Arc<dyn warden_engine::Rights>);
    let (mut ann, service) = caller_lending(&server, user("ann"), lends);

    let result = ann.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    let report: ScanReport = serde_json::from_value(result.report).unwrap();
    // The scan is the scan it would have been.
    assert_eq!(report.stats.files_scanned, 23);
    assert_eq!(report.stats.detections, 3);
    assert_eq!(report.stats.files_skipped, 0);
    // And everything in it that went by a name went with what the
    // connection handed over: the question whether the path is there,
    // the listing, and the opening of each of the 23 files. Each time
    // they were laid down again, and no detector ran with them on: the
    // stand-ins check both as they go.
    assert_eq!(rights.taken(), 1 + 1 + 23);

    // A second scan of the same conversation reads with the same.
    ann.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!(rights.taken(), 2 * (1 + 1 + 23));

    drop(ann);
    service.join().unwrap();
}

#[test]
fn a_caller_that_did_not_let_the_service_act_for_it_gets_no_scan() {
    let (_keep, dir) = folder();
    tree(&dir, 5, 1);
    let server = server(scanner(), for_its_callers());
    let (mut ann, service) = caller_lending(&server, user("ann"), Lends::Nothing);

    // Not a scan with the service's own rights, and not a report that
    // says "nothing found" because nothing was looked at: a refusal
    // that says what is the matter.
    let refused = ann.scan(vec![text(&dir)], &mut |_| {}).unwrap_err();
    assert_eq!(refused.code(), Some(ErrorCode::NotAllowed));
    assert!(
        refused
            .to_string()
            .contains("lets the service see who it is and not act for it; nothing was scanned"),
        "{refused}"
    );
    // The same for a path that is not there: the service does not get
    // as far as asking whether it is, with anybody's rights.
    let missing = text(&dir.join("not-there"));
    let refused = ann.scan(vec![missing], &mut |_| {}).unwrap_err();
    assert_eq!(refused.code(), Some(ErrorCode::NotAllowed));
    assert_eq!(server.jobs().finished(), 0);

    // It is still a caller: what needs no rights of its own, it gets.
    let status = ann.status().unwrap();
    assert_eq!(status.caller, Some(user("ann")));
    assert!(!ann.cancel(7).unwrap());

    drop(ann);
    service.join().unwrap();
}

#[test]
fn rights_that_the_system_does_not_hand_over_mean_no_scan_either() {
    let (_keep, dir) = folder();
    tree(&dir, 5, 1);
    let (server, log) = server_with_log(scanner(), for_its_callers());
    let (mut ann, service) = caller_lending(&server, user("ann"), Lends::Fails);

    let refused = ann.scan(vec![text(&dir)], &mut |_| {}).unwrap_err();
    assert_eq!(refused.code(), Some(ErrorCode::Internal));
    assert!(
        refused
            .to_string()
            .contains("could not get this caller's from the system; nothing was scanned"),
        "{refused}"
    );
    assert_eq!(server.jobs().finished(), 0);
    // Why, is for whoever runs the service, and is in its log.
    let lines = log.lock().unwrap().clone();
    assert!(
        lines.iter().any(|line| line
            == "a caller gets no scans: its rights could not be had: the stand-in for the system refuses"),
        "{lines:?}"
    );

    drop(ann);
    service.join().unwrap();
}

#[test]
fn rights_that_cannot_be_taken_on_end_the_scan_before_it_looks_at_anything() {
    let (_keep, dir) = folder();
    tree(&dir, 5, 1);
    let server = server(common::scanner_that_checks_its_rights(), for_its_callers());
    let rights = Counted::that_last(0);
    let lends = Lends::These(Arc::clone(&rights) as Arc<dyn warden_engine::Rights>);
    let (mut ann, service) = caller_lending(&server, user("ann"), lends);

    let failed = ann.scan(vec![text(&dir)], &mut |_| {}).unwrap_err();
    assert_eq!(failed.code(), Some(ErrorCode::Internal));
    assert!(
        failed.to_string().contains(
            "the rights that the scan was to read with could not be taken on: the stand-in refuses"
        ),
        "{failed}"
    );
    assert_eq!(rights.taken(), 0);
    // The scan had its number and gave its place back.
    assert!(server.jobs().wait_until_idle(SOON));
    assert_eq!(server.jobs().finished(), 1);

    // The same for a path at which nothing is. Whether it is there was
    // not asked at all, so the answer is not that it is not: asked with
    // the service's own rights, that would tell a caller about places
    // that are closed to it.
    let failed = ann
        .scan(vec![text(&dir.join("not-there"))], &mut |_| {})
        .unwrap_err();
    assert_eq!(failed.code(), Some(ErrorCode::Internal));
    assert!(
        failed
            .to_string()
            .contains("the rights that the scan was to read with could not be taken on"),
        "{failed}"
    );
    assert_eq!(rights.taken(), 0);

    drop(ann);
    service.join().unwrap();
}

#[test]
fn a_service_in_a_terminal_scans_with_its_own_rights_whatever_a_connection_would_lend() {
    let (_keep, dir) = folder();
    tree(&dir, 5, 2);
    // As it is started by default.
    let server = server(scanner(), Config::default());
    let rights = Counted::new();
    let lends = Lends::These(Arc::clone(&rights) as Arc<dyn warden_engine::Rights>);
    let (mut ann, service) = caller_lending(&server, user("ann"), lends);
    let result = ann.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!(result.report["stats"]["detections"], 2);
    assert_eq!(rights.taken(), 0);

    // And a caller that lends nothing is no worse off there.
    let (mut bob, second) = caller_lending(&server, user("bob"), Lends::Nothing);
    let result = bob.scan(vec![text(&dir)], &mut |_| {}).unwrap();
    assert_eq!(result.report["stats"]["detections"], 2);

    drop((ann, bob));
    service.join().unwrap();
    second.join().unwrap();
}

#[test]
fn a_service_that_is_stopped_ends_its_scans_and_starts_no_more() {
    let (_keep, dir) = folder();
    tree(&dir, LASTING_FILES, 0);
    let server = server(slow_scanner(NAP), Config::default());
    let (mut scanning, first) = caller(&server);
    let (mut other, second) = caller(&server);

    let (job_known, job) = std::sync::mpsc::channel();
    let root = text(&dir);
    let scan = {
        let root = root.clone();
        thread::spawn(move || {
            scanning.scan(vec![root], &mut |event| {
                if let ScanEvent::Accepted { job } = event {
                    job_known.send(job).unwrap();
                }
            })
        })
    };
    job.recv_timeout(SOON).unwrap();

    server.stop();
    assert!(server.is_stopping());
    // The scan that ran still gets its report, and the report says that
    // it was cut short.
    let report: ScanReport = serde_json::from_value(scan.join().unwrap().unwrap().report).unwrap();
    assert!(report.cancelled);
    assert!(server.jobs().wait_until_idle(SOON));

    let refused = other.scan(vec![root], &mut |_| {}).unwrap_err();
    assert_eq!(refused.code(), Some(ErrorCode::Busy));
    assert!(refused.to_string().contains("stopping"), "{refused}");
    // Questions are still answered.
    assert!(other.status().unwrap().jobs.is_empty());

    drop(other);
    first.join().unwrap();
    second.join().unwrap();
}

#[test]
fn a_caller_is_told_nothing_of_another_callers_scan() {
    // Two scans at once, each over its own connection: each caller gets
    // its own detections and report, and none of the other's.
    let (_keep_one, one) = folder();
    let (_keep_other, other) = folder();
    tree(&one, 20, 5);
    tree(&other, 30, 9);
    let server = server(scanner(), Config::default());

    let scans: Vec<_> = [(one, 5_u64, 25_u64), (other, 9, 39)]
        .into_iter()
        .map(|(dir, detections, files)| {
            let server = Arc::clone(&server);
            thread::spawn(move || {
                let (mut client, service) = caller(&server);
                let mut live = 0;
                let result = client
                    .scan(vec![text(&dir)], &mut |event| {
                        if let ScanEvent::Detection(detection) = event {
                            assert!(
                                detection["path"].as_str().unwrap().starts_with(&text(&dir)),
                                "{detection}"
                            );
                            live += 1;
                        }
                    })
                    .unwrap();
                assert_eq!(live, detections);
                assert_eq!(result.report["stats"]["detections"], detections);
                assert_eq!(result.report["stats"]["files_scanned"], files);
                drop(client);
                service.join().unwrap();
            })
        })
        .collect();
    for scan in scans {
        scan.join().unwrap();
    }
    assert_eq!(server.jobs().finished(), 2);
}

#[test]
fn an_error_of_the_caller_is_not_taken_for_the_services() {
    // What `Client` makes of a turned-down request, seen from outside.
    let server = server(scanner(), Config::default());
    let (mut client, service) = caller(&server);
    let error = client.scan(vec![String::new()], &mut |_| {}).unwrap_err();
    assert!(matches!(
        error,
        ClientError::Service {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
    drop(client);
    service.join().unwrap();
}
