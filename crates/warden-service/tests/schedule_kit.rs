//! The second kit for the virtual machine agrees with the installer on
//! names, with the service on the words of its log, and with the
//! protocol on what an answer is made of.
//!
//! `scripts/win/schedule-kit.ps1` runs on a machine that no test
//! reaches, by hand, with a shutdown in the middle. Like the first
//! kit's script, it looks for what the installer makes by the names
//! the installer gives it. Unlike that one, it also reads the service's
//! log for what the service says when the computer shuts down and when
//! a scan is run once more, and takes the service's answers about
//! schedules and about its history apart, field by field. If a word or
//! a field changed here and not there, the script would look for a line
//! that is never written, and call a check wrong that the service has
//! passed. So all three are compared, on every system: the script is
//! only read, and so are the two files of the service that have the
//! words.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use serde_json::json;
use warden_ipc::{Days, History, LastRun, RunEnd, Runs, Scheduled, Schedules, TimeOfDay};
use warden_service::RECORD_FILE;
use warden_service::clock::WAIT;
use warden_service::history::{ADMINISTRATORS_FILE, USERS_FILE};
use warden_service::installed::{COMMAND_LINE_PROGRAM, LOG_FILE, SERVICE_NAME, SERVICE_PROGRAM};
use warden_service::schedules::{Schedules as Set, Served};
use warden_service::state::Stored;

const SCRIPT: &str = "schedule-kit.ps1";

fn script(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/win")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn script_text() -> String {
    String::from_utf8(script(SCRIPT)).unwrap()
}

/// A file of the service's own source, as text.
fn source(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn the_second_kit_knows_the_installed_service_by_the_names_the_installer_gives_it() {
    let text = script_text();
    for name in [
        format!("$serviceName = '{SERVICE_NAME}'"),
        // The two folders, under the folders that Windows has for
        // programs and for their data.
        "Join-Path $env:ProgramFiles 'Warden'".to_owned(),
        "Join-Path $env:ProgramData 'Warden'".to_owned(),
        format!("Join-Path $state '{LOG_FILE}'"),
        format!("Join-Path $programs '{COMMAND_LINE_PROGRAM}'"),
        format!("Join-Path $kit '{COMMAND_LINE_PROGRAM}'"),
        format!("Join-Path $kit '{SERVICE_PROGRAM}'"),
        // What switches the automated test on, lets it wait for the
        // computer's clock, and tells it where the programs are: read
        // by `tests/installed_schedules.rs`.
        "$env:WARDEN_SERVICE_INSTALL_TESTS = 'this-machine-may-be-changed'".to_owned(),
        "$env:WARDEN_SECOND_USER_TESTS = 'this-machine-may-be-changed'".to_owned(),
        "$env:WARDEN_SCHEDULE_TESTS = 'wait-for-the-clock'".to_owned(),
        "$env:WARDEN_KIT_PROGRAMS = $kit".to_owned(),
        // The account that the test makes, which the script looks for
        // afterwards: `tests/common/second.rs`.
        "$testUser = 'warden-test-user'".to_owned(),
    ] {
        assert!(
            text.contains(&name),
            "the second kit's script has no {name:?}"
        );
    }
}

#[test]
fn the_second_kit_looks_in_the_log_for_what_the_service_writes_there() {
    let text = script_text();
    // What the installed service says when Windows tells it to stop,
    // and when Windows tells it that the computer shuts down.
    let installed = source("installed/mod.rs");
    // What the scheduler says of a scan that it starts, and of why it
    // runs one once more.
    let scheduler = source("server/scheduled.rs");
    for (in_the_script, words, service) in [
        (
            "$saidAtShutdown",
            "the computer shuts down: scans that run are told to end",
            &installed,
        ),
        (
            "$saidAtStop",
            "Windows asks the service to stop: scans that run are told to end",
            &installed,
        ),
        (
            "$saidStopped",
            "the scan before it was stopped with the service",
            &scheduler,
        ),
        ("$saidNoEnd", "the scan before it has no end", &scheduler),
    ] {
        assert!(
            service.contains(&format!("\"{words}\"")),
            "the service does not say {words:?} any more, or not in one piece"
        );
        assert!(
            text.contains(&format!("{in_the_script} = '{words}'")),
            "the second kit's script does not look for {words:?} as {in_the_script}"
        );
    }

    // The line about a scan's start: the schedule's number, the moment,
    // and "once more" with why in brackets, before the comma.
    for piece in [
        "\"scan {number}: started by schedule {id} for {moment}{}, {}, with the service's \\",
        "\" once more ({})\",",
    ] {
        assert!(
            scheduler.contains(piece),
            "the line about the start of a scan on a schedule is not written as {piece:?} any \
             more"
        );
    }
    for piece in [
        "\"started by schedule $firstId for $firstMoment,\"",
        "\": started by schedule $FirstId for $FirstMoment once more (\"",
        "\": started by schedule $SecondId for $SecondMoment,\"",
    ] {
        assert!(
            text.contains(piece),
            "the second kit's script does not look for {piece}"
        );
    }

    // How long the service does nothing about a schedule after its
    // start and after a jump of its clock.
    assert!(
        text.contains(&format!("$quietSeconds = {}\r\n", WAIT.as_secs())),
        "the second kit's script waits another time than the service's {} s",
        WAIT.as_secs()
    );
}

#[test]
fn the_second_kit_takes_the_services_answers_apart_by_the_names_they_have() {
    let text = script_text();

    // The schedules, as `warden service schedules --json` prints them.
    let told = Schedules {
        schedules: vec![Scheduled {
            id: 1,
            days: Days::Daily,
            at: TimeOfDay::new(3, 0).unwrap(),
            everything: false,
            folders: 1,
            named: None,
            set: None,
            by: None,
            runs: Some(Runs {
                served: "2026-12-26 03:00".to_owned(),
                running: true,
                last: Some(LastRun {
                    started: "2026-12-26T02:00:05Z".to_owned(),
                    ended: Some("2026-12-26T02:00:09Z".to_owned()),
                    how: Some(RunEnd::Finished),
                    not_scanned: 0,
                    nothing_scanned: false,
                }),
                all_scanned: None,
                rests_until: None,
            }),
        }],
        added: Some(1),
        removed: None,
        notes: Vec::new(),
    };
    let printed = serde_json::to_value(&told).unwrap();
    for (pointer, in_the_script) in [
        ("/added", "$told.added"),
        ("/schedules/0/id", "$_.id -eq $Id"),
        ("/schedules/0/runs/served", ".runs.served"),
        ("/schedules/0/runs/running", ".runs.running"),
        ("/schedules/0/runs/last/started", ".runs.last.started"),
        ("/schedules/0/runs/last/ended", ".runs.last.ended"),
        ("/schedules/0/runs/last/how", ".runs.last.how"),
    ] {
        assert!(
            printed.pointer(pointer).is_some(),
            "an answer about schedules has no {pointer} any more: {printed}"
        );
        assert!(
            text.contains(in_the_script),
            "the second kit's script does not read {in_the_script}"
        );
    }
    // The word for a scan that ran to its end, and the form of a moment.
    assert_eq!(
        printed.pointer("/schedules/0/runs/last/how").unwrap(),
        "finished"
    );
    assert!(text.contains("-eq 'finished'"));
    assert!(text.contains("'yyyy-MM-dd HH:mm'"));

    // The history, as `warden service history --json` prints it. Read
    // from its JSON, so that a field which has another name by now is
    // missed here, and written again, so that one which is left out
    // when it is written is missed too.
    let history: History = serde_json::from_value(json!({
        "of_everybody": true,
        "scans": [{
            "scan": "20261226T020005.000Z-1",
            "started": "2026-12-26T02:00:05Z",
            "ended": "2026-12-26T02:00:09Z",
            "who": "",
            "administrator": true,
            "ending": "finished",
            "start": {
                "asked": "schedule",
                "as": "service",
                "archives": true,
                "roots": ["C:\\warden-test\\small"],
                "schedule": 1
            },
            "end": {"files": 2, "detected": 1, "milliseconds": 4}
        }]
    }))
    .unwrap();
    let printed = serde_json::to_value(&history).unwrap();
    for (pointer, in_the_script) in [
        ("/scans/0/start/schedule", "$_.start.schedule -eq $Id"),
        ("/scans/0/end/files", "$end.files"),
        ("/scans/0/end/detected", "$end.detected"),
    ] {
        assert!(
            printed.pointer(pointer).is_some(),
            "an answer about the history has no {pointer} any more: {printed}"
        );
        assert!(
            text.contains(in_the_script),
            "the second kit's script does not read {in_the_script}"
        );
    }
    assert_eq!(printed.pointer("/scans/0/start/schedule").unwrap(), 1);
}

/// The command lines that the script hands to `cmd.exe`, as they are
/// written in it: what stands between the quotation marks after
/// `Invoke-Tool` or `Invoke-Warden`, with PowerShell's own escapes left
/// as they are.
fn command_lines(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (number, line) in text.lines().enumerate() {
        for call in [
            "Invoke-Tool \"",
            "Invoke-Warden \"",
            "Invoke-Tool '",
            "Invoke-Warden '",
        ] {
            let Some(at) = line.find(call) else { continue };
            let closes = call.chars().last().unwrap();
            let rest = &line[at + call.len()..];
            let mut command = String::new();
            let mut characters = rest.chars();
            while let Some(character) = characters.next() {
                match character {
                    // PowerShell's escape: the next character is taken
                    // as it is, a quotation mark too.
                    '`' if closes == '"' => {
                        command.push(character);
                        command.extend(characters.next());
                    }
                    end if end == closes => break,
                    other => command.push(other),
                }
            }
            found.push((number + 1, command));
        }
    }
    found
}

#[test]
fn no_command_line_of_the_second_kit_has_a_parenthesis() {
    // The script runs a tool as `cmd /c "(the command line) 2>&1"`, as
    // the first kit's does, and a parenthesis in an argument ends that
    // pair early: see `tests/kit.rs`. This script has no command that
    // needs one, and what a command line needs from an expression is
    // worked out on the line before it. Held here, because it shows
    // only on Windows, at run time.
    let text = script_text();
    let lines = command_lines(&text);
    assert!(
        lines.len() >= 15,
        "found only {} command lines in the second kit's script: is this still how it runs a \
         tool?",
        lines.len()
    );
    for (number, command) in lines {
        assert!(
            !command.contains('(') && !command.contains(')'),
            "line {number} of the second kit's script hands cmd.exe a parenthesis: {command}"
        );
    }
}

#[test]
fn a_run_of_the_second_kit_that_fails_keeps_what_the_service_wrote_down() {
    // A run in the virtual machine that fails is read by the service's
    // log, its history and Windows' events, and the reset that follows
    // takes the service off with its log. The end of a session writes
    // them into the results, and so does the branch for a failure,
    // before the results are sent: a review found that it did not.
    let text = script_text();
    let failure = text
        .split("if ($failure) {")
        .nth(1)
        .expect("the second kit's script has no branch for a run that failed")
        .split("exit 2")
        .next()
        .unwrap();
    let kept = failure
        .find("Save-Evidence")
        .expect("a run of the second kit that fails does not keep what the service wrote down");
    let sent = failure
        .find("Send-Results")
        .expect("a run of the second kit that fails does not send its results");
    assert!(
        kept < sent,
        "a run of the second kit that fails sends its results before it has kept what the \
         service wrote down"
    );
    let end = text
        .split("function Invoke-End {")
        .nth(1)
        .expect("the second kit's script has no end of a session")
        .split("\r\n}\r\n")
        .next()
        .unwrap();
    assert!(
        end.contains("Save-Evidence"),
        "the end of a session of the second kit does not keep what the service wrote down"
    );
}

#[test]
fn the_second_kit_copies_the_services_state_by_the_names_its_files_have() {
    // Where the service does not answer after a failure, the script
    // copies the files of its state as they lie. It knows them by their
    // names, and one that is called something else here would be
    // missing from what a failure in the virtual machine leaves behind,
    // without a word.
    let text = script_text();
    let list = text
        .lines()
        .find(|line| line.contains("foreach ($name in @('schedules.json'"))
        .expect("the second kit's script has no list of the files of the state any more");
    for name in [
        <Set as Stored>::FILE,
        <Served as Stored>::FILE,
        <warden_ipc::Settings as Stored>::FILE,
        ADMINISTRATORS_FILE,
        USERS_FILE,
        RECORD_FILE,
    ] {
        assert!(
            list.contains(&format!("'{name}'")),
            "the second kit's script does not copy {name} of the service's state"
        );
    }
}

#[cfg(windows)]
mod common;

/// The account's name here and in the test that makes it are one name.
#[cfg(windows)]
#[test]
fn the_second_kit_looks_for_the_account_that_the_test_makes() {
    assert_eq!(common::second::NAME, "warden-test-user");
}

#[test]
fn the_second_kit_is_made_of_characters_that_every_windows_reads_the_same() {
    // A script that is started by hand in a virtual machine, by the
    // PowerShell that comes with Windows: plain ASCII, and the line
    // endings of Windows, or a line of a comment can swallow the next.
    for name in [SCRIPT, "schedule-kit.cmd"] {
        let bytes = script(name);
        assert!(bytes.is_ascii(), "{name} has a character that is not ASCII");
        let without = String::from_utf8(bytes).unwrap().replace("\r\n", "");
        assert!(
            !without.contains('\n') && !without.contains('\r'),
            "{name} has a line that does not end the way Windows ends lines"
        );
    }
}
