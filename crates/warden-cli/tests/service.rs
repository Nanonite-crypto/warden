//! `warden service ...`, the program, against a service in the test's own
//! process.
//!
//! The service listens at a real endpoint, a named pipe on Windows and a
//! Unix socket elsewhere, of the test's own. It is the library that the
//! program `warden-service` is made of; that program is tried by its own
//! tests. Nothing is installed. "Threats" are harmless files that a
//! throwaway signature database names.

#![allow(clippy::unwrap_used)]
// The program itself may not print with `println!` (see clippy.toml); a
// test that says how long something took may.
#![allow(clippy::disallowed_macros)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use assert_cmd::Command;
use serde_json::{Value, json};
use warden_engine::{ScanReport, Scanner};
use warden_ipc::{ClientMessage, Connection, Endpoint, PROTOCOL, ServerMessage};
use warden_layers::Layers;
use warden_service::{Config, Listener, Server, Stopper, serve};
use warden_sigdb::{Category, SigDbBuilder};

fn warden() -> Command {
    let mut command = assert_cmd::cargo_bin_cmd!("warden");
    // Keep the developer's own configuration out of the tests.
    command
        .env_remove("WARDEN_SIGDB")
        .env_remove("WARDEN_RULES")
        .env_remove("WARDEN_ENDPOINT");
    command
}

fn stdout_of(command: &mut Command) -> String {
    String::from_utf8(command.assert().get_output().stdout.clone()).unwrap()
}

/// The harmless bytes that the test database calls a threat.
const THREAT: &[u8] = b"harmless bytes that the test database calls a threat";

/// A folder with three clean files and one that the database names, and
/// the database.
struct Fixture {
    _dir: tempfile::TempDir,
    tree: PathBuf,
    clean: PathBuf,
    database: PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let tree = dir.path().join("tree");
    let clean = dir.path().join("clean");
    fs::create_dir_all(tree.join("nested")).unwrap();
    fs::create_dir_all(&clean).unwrap();
    fs::write(tree.join("readme.txt"), "nothing to see here").unwrap();
    fs::write(tree.join("nested/data.bin"), [7u8; 4096]).unwrap();
    fs::write(tree.join("nested/fixture.bin"), THREAT).unwrap();
    fs::write(clean.join("notes.txt"), "nothing here either").unwrap();

    let mut builder = SigDbBuilder::new();
    builder
        .add(
            warden_engine::sha256(THREAT),
            "Test.Fixture",
            Category::Malware,
        )
        .unwrap();
    let database = dir.path().join("test.wdb");
    fs::write(&database, builder.build().unwrap().0).unwrap();
    Fixture {
        _dir: dir,
        tree,
        clean,
        database,
    }
}

/// An endpoint that nothing else uses, and the text that names it on a
/// command line.
struct At {
    endpoint: Endpoint,
    name: String,
    _folder: Option<tempfile::TempDir>,
}

fn unused_endpoint() -> At {
    #[cfg(windows)]
    {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let name = format!(
            "warden-cli-test-{}-{}-{nanos}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        At {
            endpoint: Endpoint::new(&name).unwrap(),
            name,
            _folder: None,
        }
    }
    #[cfg(unix)]
    {
        let folder = tempfile::tempdir().unwrap();
        let name = folder.path().join("s").to_str().unwrap().to_owned();
        At {
            endpoint: Endpoint::new(&name).unwrap(),
            name,
            _folder: Some(folder),
        }
    }
}

/// A service in this process, until the test ends.
struct Service {
    server: Arc<Server>,
    at: At,
    stopper: Stopper,
    serving: Option<JoinHandle<std::io::Result<()>>>,
}

fn service_with(scanner: Scanner, config: Config) -> Service {
    serving(Server::new(scanner, config, Box::new(|_| {})))
}

/// A service that keeps its state in `folder`, as `warden-service run
/// --console --state <folder>` does.
fn service_keeping(scanner: Scanner, folder: &Path) -> Service {
    serving(Server::new(scanner, Config::default(), Box::new(|_| {})).keeping_state_in(folder))
}

fn serving(server: Server) -> Service {
    let at = unused_endpoint();
    let server = Arc::new(server);
    let listener = Listener::bind(&at.endpoint).unwrap();
    let stopper = Stopper::new(&server, &at.endpoint);
    let serving = {
        let server = Arc::clone(&server);
        thread::spawn(move || serve(&server, &listener))
    };
    Service {
        server,
        at,
        stopper,
        serving: Some(serving),
    }
}

/// A service that scans as `warden scan --sigdb <database>` does.
fn service(database: &Path) -> Service {
    service_with(scanner_with(database), Config::default())
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stopper.stop();
        if let Some(serving) = self.serving.take() {
            let _ = serving.join();
        }
    }
}

/// The lines of a text report that do not depend on how long the scan
/// took.
fn steady(report: &str) -> Vec<&str> {
    report
        .lines()
        .filter(|line| !line.starts_with("Scanned ") && !line.starts_with("Speed "))
        .collect()
}

/// A JSON report without what differs between two scans of the same
/// files by two programs: the times, the two rates that follow from them,
/// and when each program put its built-in rules together, which is when
/// it started, with the digest that includes that moment.
fn without_times(mut report: Value) -> Value {
    for key in ["started_at", "finished_at", "duration_ms"] {
        report.as_object_mut().unwrap().remove(key).unwrap();
    }
    let stats = report["stats"].as_object_mut().unwrap();
    for key in ["files_per_second", "megabytes_per_second"] {
        stats.remove(key).unwrap();
    }
    for detector in report["detectors"].as_array_mut().unwrap() {
        if detector["id"] == "yara" {
            let details = detector["details"].as_object_mut().unwrap();
            for key in ["bundle_created_unix_secs", "bundle_digest"] {
                details.remove(key).unwrap();
            }
        }
    }
    report
}

#[test]
fn without_a_service_it_says_how_to_start_one() {
    let at = unused_endpoint();
    let fixture = fixture();
    for arguments in [vec!["service", "status"], vec!["service", "scan", "."]] {
        warden()
            .args(arguments)
            .args(["--endpoint", &at.name])
            .current_dir(&fixture.tree)
            .assert()
            .code(2)
            .stdout("")
            .stderr(predicates::str::contains("no service listens at"))
            .stderr(predicates::str::contains("warden-service run --console"));
    }
}

// `warden service install` and `uninstall` change the computer, so no
// test here runs them on Windows: the tests of the command line run on a
// developer's machine too. They are run on the machines of the
// continuous integration, by a step of the workflow that says what it
// does, and what is behind them is tested in `warden-service`, behind a
// variable.
#[cfg(not(windows))]
#[test]
fn installing_is_for_windows_and_says_so_elsewhere() {
    for command in ["install", "uninstall"] {
        let output = warden().args(["service", command]).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{command}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("on Windows only"), "{said}");
        assert!(said.contains("warden-service run --console"), "{said}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn a_scan_through_the_service_prints_what_warden_scan_prints() {
    let fixture = fixture();
    let service = service(&fixture.database);

    let through = warden()
        .args(["service", "scan", "--endpoint", &service.at.name])
        .arg(&fixture.tree)
        .assert()
        .code(1)
        .stderr("")
        .get_output()
        .stdout
        .clone();
    let through = String::from_utf8(through).unwrap();
    assert!(through.contains("MALICIOUS   Test.Fixture"), "{through}");
    assert!(through.contains("fixture.bin"), "{through}");
    assert!(through.contains("Scanned     3 files"), "{through}");

    let direct = stdout_of(
        warden()
            .arg("scan")
            .arg("--sigdb")
            .arg(&fixture.database)
            .arg(&fixture.tree),
    );
    assert_eq!(steady(&through), steady(&direct));
    assert_eq!(service.server.jobs().finished(), 1);
}

#[test]
fn a_clean_folder_is_clean_through_the_service_too() {
    let fixture = fixture();
    let service = service(&fixture.database);
    warden()
        .args(["service", "scan", "--endpoint", &service.at.name])
        .arg(&fixture.clean)
        .assert()
        .success()
        .stdout(predicates::str::contains("No threats found."));
}

#[test]
fn the_json_report_is_the_one_warden_scan_writes() {
    let fixture = fixture();
    let service = service(&fixture.database);
    let written = fixture.tree.parent().unwrap().join("report.json");

    let through = stdout_of(
        warden()
            .args(["service", "scan", "--json", "--endpoint", &service.at.name])
            .arg("--report")
            .arg(&written)
            .arg(&fixture.tree),
    );
    let report: ScanReport = serde_json::from_str(&through).unwrap();
    assert_eq!(report.detections.len(), 1);
    assert_eq!(report.stats.files_scanned, 3);
    // The file holds what was printed.
    assert_eq!(
        fs::read_to_string(&written).unwrap().trim_end(),
        through.trim_end()
    );

    let direct = stdout_of(
        warden()
            .args(["scan", "--json", "--sigdb"])
            .arg(&fixture.database)
            .arg(&fixture.tree),
    );
    let through: Value = serde_json::from_str(&through).unwrap();
    let direct: Value = serde_json::from_str(&direct).unwrap();
    assert_eq!(without_times(through), without_times(direct));
}

#[test]
fn a_path_is_understood_as_the_caller_means_it() {
    // The service was started somewhere else. "This folder" is the
    // caller's.
    let fixture = fixture();
    let service = service(&fixture.database);
    let found = stdout_of(
        warden()
            .args(["service", "scan", "--endpoint", &service.at.name, "nested"])
            .current_dir(&fixture.tree),
    );
    assert!(found.contains("Scanned     2 files"), "{found}");
    assert!(found.contains("Test.Fixture"), "{found}");

    // Back up and down again, which the service itself does not take.
    let detour = fixture.tree.join("nested").join("..").join("nested");
    let found = stdout_of(
        warden()
            .args(["service", "scan", "--endpoint", &service.at.name])
            .arg(detour),
    );
    assert!(found.contains("Scanned     2 files"), "{found}");
}

#[test]
fn what_the_service_turns_down_is_an_error_with_its_reason() {
    let fixture = fixture();
    let service = service(&fixture.database);
    warden()
        .args(["service", "scan", "--endpoint", &service.at.name])
        .arg(fixture.tree.join("not-there"))
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicates::str::contains("cannot scan"))
        .stderr(predicates::str::contains("not-there"));
}

#[test]
fn the_variable_names_a_service_in_a_terminal_and_never_takes_the_place_of_an_installed_one() {
    let fixture = fixture();
    let service = service(&fixture.database);
    let output = warden()
        .args(["service", "status"])
        .env("WARDEN_ENDPOINT", &service.at.name)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    let noted = String::from_utf8_lossy(&output.stderr);

    // Whether this computer has Warden's service installed. No machine
    // that the tests are meant for has, and the test holds on one that
    // does.
    #[cfg(windows)]
    let installed = warden_service::installed::registered().unwrap().is_some();
    #[cfg(not(windows))]
    let installed = false;

    if installed {
        // Any program of a user's can write a variable into that
        // user's environment. With a service installed, the command
        // goes to that one whatever the variable says, and says so.
        assert!(
            noted.contains("WARDEN_ENDPOINT is set and is not used"),
            "{noted}"
        );
        assert!(!said.contains(&service.at.endpoint.to_string()), "{said}");
    } else {
        assert!(output.status.success(), "{noted}");
        assert!(
            said.contains(&format!(" at {}\n", service.at.endpoint)),
            "{said}"
        );
        assert!(!noted.contains("WARDEN_ENDPOINT"), "{noted}");
    }
}

#[test]
fn status_says_how_the_service_is_doing() {
    let fixture = fixture();
    let service = service(&fixture.database);
    warden()
        .args(["service", "scan", "--endpoint", &service.at.name])
        .arg(&fixture.clean)
        .assert()
        .success();

    let said = stdout_of(warden().args(["service", "status", "--endpoint", &service.at.name]));
    let version = env!("CARGO_PKG_VERSION");
    assert!(
        said.starts_with(&format!(
            "Warden service {version} (engine {version}) at {}\n",
            service.at.endpoint
        )),
        "{said}"
    );
    assert!(
        ["0 s", "1 s", "2 s", "3 s"]
            .iter()
            .any(|time| said.contains(&format!("Running for     {time}\n"))),
        "{said}"
    );
    assert!(said.contains("Scans running   none\n"), "{said}");
    assert!(said.contains("Scans finished  1\n"), "{said}");
    // Who the service takes the caller for: the user that the service
    // itself runs as, in these tests.
    let calling_as = said
        .lines()
        .find_map(|line| line.strip_prefix("Calling as      "))
        .unwrap_or_else(|| panic!("no line that says who is calling:\n{said}"));
    assert!(
        calling_as.starts_with(if cfg!(windows) { "S-1-5-" } else { "uid " }),
        "{calling_as}"
    );

    let json = stdout_of(warden().args([
        "service",
        "status",
        "--json",
        "--endpoint",
        &service.at.name,
    ]));
    let status: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(status["service"], version);
    assert_eq!(status["jobs"], json!([]));
    assert_eq!(status["scans_finished"], 1);
    assert!(status["caller"]["user"].is_string(), "{json}");
    assert!(status["caller"]["administrator"].is_boolean(), "{json}");

    // What the service scans with, in the words of a scan's report, and
    // what it is set to.
    let report = stdout_of(
        warden()
            .args(["service", "scan", "--endpoint", &service.at.name])
            .arg(&fixture.clean),
    );
    for label in ["Signatures", "Rules", "Heuristics", "Trust"] {
        let of_the_report = report
            .lines()
            .find_map(|line| line.strip_prefix(label))
            .unwrap_or_else(|| panic!("the report has no line {label}:\n{report}"))
            .trim_start();
        let of_the_status = said
            .lines()
            .find_map(|line| line.strip_prefix(label))
            .unwrap_or_else(|| panic!("the status has no line {label}:\n{said}"))
            .trim_start();
        // The report's line about signatures of files goes on to say
        // how many files of this scan were checked. The status has the
        // part before that.
        assert!(
            of_the_report.starts_with(of_the_status),
            "{label}: {of_the_status:?} is not how {of_the_report:?} begins"
        );
    }
    assert!(
        said.contains("Signatures      1 built-in, 1 from database"),
        "{said}"
    );
    assert!(
        said.contains("Archives        on: scans look inside zip archives\n"),
        "{said}"
    );
    assert_eq!(status["settings"], json!({"archives": true}));
    assert_eq!(status["runs_with"]["detectors"][0]["id"], "hash");
    assert!(status.get("notes").is_none(), "{json}");
}

/// A zip archive with one member, as bytes.
fn zip_with(name: &str, bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    writer
        .start_file(name, zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.write_all(bytes).unwrap();
    writer.finish().unwrap().into_inner()
}

/// A scanner as `warden scan --sigdb <database>` has it.
fn scanner_with(database: &Path) -> Scanner {
    let layers = Layers {
        sigdb: Some(database.to_path_buf()),
        ..Layers::default()
    };
    warden_layers::scanner(&layers, 0, Vec::new()).unwrap()
}

#[test]
fn a_setting_is_shown_changed_and_kept_through_the_command_line() {
    let fixture = fixture();
    let state = tempfile::tempdir().unwrap();
    // A folder whose one threat is inside an archive.
    let packed = tempfile::tempdir().unwrap();
    fs::write(
        packed.path().join("packed.zip"),
        zip_with("inside/fixture.bin", THREAT),
    )
    .unwrap();
    let on = "Archives        on: scans look inside zip archives\n";
    let off =
        "Archives        off: scans do not look inside zip archives, and their reports say so\n";

    {
        let service = service_keeping(scanner_with(&fixture.database), state.path());
        let at = &service.at.name;
        let ask = |words: &[&str]| {
            let mut command = warden();
            command.arg("service").args(words).args(["--endpoint", at]);
            command
        };

        assert_eq!(stdout_of(&mut ask(&["settings"])), on);
        // As it is, the threat in the archive is found.
        ask(&["scan"]).arg(packed.path()).assert().code(1);

        // Switched off: the answer is the settings as they are now.
        ask(&["set", "archives", "off"])
            .assert()
            .success()
            .stdout(off)
            .stderr("");
        assert_eq!(stdout_of(&mut ask(&["settings"])), off);
        assert_eq!(
            serde_json::from_str::<Value>(&stdout_of(&mut ask(&["settings", "--json"]))).unwrap(),
            json!({"settings": {"archives": false}, "notes": []})
        );
        // The status has it too, before what it says about the folders
        // that scans leave out, about the scans that are set for a
        // time of day, and about the quarantine.
        assert!(stdout_of(&mut ask(&["status"])).ends_with(&format!(
            "{off}Left out        nothing: the list of folders that scans leave out is empty\n\
             Scheduled       nothing: no scan is set for a time of day\n\
             Quarantine      no entry that is yours to see\n"
        )));

        // The same scan finds nothing now, and its report says that
        // nobody looked into the archive.
        let output = ask(&["scan"])
            .arg(packed.path())
            .assert()
            .code(0)
            .get_output()
            .clone();
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(
            report.contains("Archives    not unpacked: that was switched off for this scan\n"),
            "{report}"
        );
        assert!(report.contains("No threats found."), "{report}");

        // Who changed what: one line, with the two values.
        let changes = stdout_of(&mut ask(&["changes"]));
        let [line] = changes.lines().collect::<Vec<_>>()[..] else {
            panic!("not one line:\n{changes}");
        };
        assert!(
            line.ends_with("  settings.archives: true -> false"),
            "{line}"
        );
        let record: Value =
            serde_json::from_str(&stdout_of(&mut ask(&["changes", "--json"]))).unwrap();
        assert_eq!(record["changes"].as_array().unwrap().len(), 1);
        assert_eq!(record["changes"][0]["what"], "settings.archives");
        assert_eq!(record["changes"][0]["to"], false);
        assert!(
            line.starts_with(&format!(
                "{}  {}  ",
                record["changes"][0]["at"].as_str().unwrap(),
                record["changes"][0]["who"].as_str().unwrap()
            )),
            "{line}"
        );
    }

    // Another service with the same folder, as after a restart: the
    // setting is as it was left, and so is the record.
    let service = service_keeping(scanner_with(&fixture.database), state.path());
    let at = &service.at.name;
    let ask = |words: &[&str]| {
        let mut command = warden();
        command.arg("service").args(words).args(["--endpoint", at]);
        command
    };
    assert_eq!(stdout_of(&mut ask(&["settings"])), off);
    ask(&["scan"]).arg(packed.path()).assert().code(0);
    ask(&["set", "archives", "on"])
        .assert()
        .success()
        .stdout(on);
    ask(&["scan"]).arg(packed.path()).assert().code(1);
    let changes = stdout_of(&mut ask(&["changes"]));
    assert_eq!(changes.lines().count(), 2, "{changes}");
    assert!(
        changes.ends_with("  settings.archives: false -> true\n"),
        "{changes}"
    );
    // The newest only, with a word about the rest.
    let newest = stdout_of(&mut ask(&["changes", "--limit", "1"]));
    assert_eq!(
        newest.lines().collect::<Vec<_>>(),
        [
            "1 older change is in the record and not shown (--limit)",
            changes.lines().last().unwrap()
        ]
    );
}

/// The lines that every answer to a caller without administrator rights
/// ends with, if the answer is such a one.
fn whose(of_everybody: bool) -> &'static str {
    if of_everybody {
        ""
    } else {
        "These are the scans that this user asked for without administrator rights. Others are \
         shown to administrators.\n"
    }
}

#[test]
fn the_history_of_scans_is_shown_and_outlasts_the_service() {
    let fixture = fixture();
    let state = tempfile::tempdir().unwrap();
    let tree = fixture.tree.to_str().unwrap().to_owned();
    let found = fixture
        .tree
        .join("nested")
        .join("fixture.bin")
        .to_str()
        .unwrap()
        .to_owned();
    let missing = fixture.tree.join("not-there").to_str().unwrap().to_owned();
    let lines_of_both;
    {
        let service = service_keeping(scanner_with(&fixture.database), state.path());
        let at = &service.at.name;
        let ask = |words: &[&str]| {
            let mut command = warden();
            command.arg("service").args(words).args(["--endpoint", at]);
            command
        };
        // Whose scans the service shows this program depends on who
        // runs the tests: an administrator's terminal is shown
        // everybody's. The answer says which, and the text follows it.
        let nothing: Value =
            serde_json::from_str(&stdout_of(&mut ask(&["history", "--json"]))).unwrap();
        let of_everybody = nothing["of_everybody"].as_bool().unwrap();
        assert_eq!(nothing, json!({"of_everybody": of_everybody, "scans": []}));
        assert_eq!(
            stdout_of(&mut ask(&["history"])),
            format!(
                "{}\n{}",
                if of_everybody {
                    "No scan is in the service's history."
                } else {
                    "No scan of this user's is in the service's history."
                },
                whose(of_everybody)
            )
        );

        // A scan that finds something, and one of a folder that is not
        // there.
        ask(&["scan"]).arg(&fixture.tree).assert().code(1);
        ask(&["scan"]).arg(&missing).assert().code(2);

        let answer: Value =
            serde_json::from_str(&stdout_of(&mut ask(&["history", "--json"]))).unwrap();
        let scans = answer["scans"].as_array().unwrap();
        assert_eq!(scans.len(), 2);
        assert_eq!(scans[0]["ending"], "finished");
        assert_eq!(scans[0]["start"]["roots"], json!([tree]));
        assert_eq!(scans[0]["end"]["files"], 3);
        assert_eq!(
            scans[0]["end"]["found"],
            json!([{"path": found, "verdict": "malicious", "name": "Test.Fixture"}])
        );
        assert_eq!(scans[1]["ending"], "failed");
        let why = scans[1]["end"]["why"].as_str().unwrap();
        assert!(why.contains("not-there"), "{why}");

        // As text: what became of each scan, then what was scanned and
        // what was reported, set in.
        let said = stdout_of(&mut ask(&["history"]));
        let by = |scan: &Value| {
            if of_everybody {
                format!(
                    "    by {}{}; scan {}\n",
                    scan["who"].as_str().unwrap(),
                    if scan["administrator"] == true {
                        ", with administrator rights"
                    } else {
                        ""
                    },
                    scan["scan"].as_str().unwrap()
                )
            } else {
                String::new()
            }
        };
        let first = format!(
            "{}  finished  3 files, 1 detected, ",
            scans[0]["started"].as_str().unwrap()
        );
        assert!(said.starts_with(&first), "{said}");
        let after_the_time = said[first.len()..].split_once('\n').unwrap().1;
        assert_eq!(
            after_the_time,
            format!(
                "{}    {tree}\n    malicious  {found}  (Test.Fixture)\n{}  failed: {why}\n{}    \
                 {missing}\n{}",
                by(&scans[0]),
                scans[1]["started"].as_str().unwrap(),
                by(&scans[1]),
                whose(of_everybody)
            ),
            "{said}"
        );
        lines_of_both = said;

        // The newest only, with a word about the rest.
        let newest = stdout_of(&mut ask(&["history", "--limit", "1"]));
        assert_eq!(
            newest,
            format!(
                "1 older scan is in the history and not shown (--limit)\n{}",
                &lines_of_both[lines_of_both.find("  failed: ").unwrap() - 20..]
            )
        );
    }

    // Another service with the same folder, as after a restart: the
    // scans are still there, and what the new one ran comes after them.
    let service = service_keeping(scanner_with(&fixture.database), state.path());
    let at = &service.at.name;
    let ask = |words: &[&str]| {
        let mut command = warden();
        command.arg("service").args(words).args(["--endpoint", at]);
        command
    };
    assert_eq!(stdout_of(&mut ask(&["history"])), lines_of_both);
    ask(&["set", "archives", "off"]).assert().success();
    ask(&["scan"]).arg(&fixture.clean).assert().code(0);
    let said = stdout_of(&mut ask(&["history", "--limit", "0"]));
    let rest = said.strip_prefix(lines_of_both.trim_end_matches(whose(false)));
    let rest = rest.unwrap_or_else(|| panic!("{said}"));
    assert!(rest.contains("  finished  1 file, 0 detected, "), "{rest}");
    assert!(
        rest.contains(&format!(
            "    {}\n    archives were not unpacked\n",
            fixture.clean.to_str().unwrap()
        )),
        "{rest}"
    );
}

#[test]
fn a_service_that_keeps_nothing_has_no_history_and_says_so() {
    let fixture = fixture();
    let service = service(&fixture.database);
    let output = warden()
        .args(["service", "history", "--endpoint", &service.at.name])
        .assert()
        .code(2)
        .stdout("")
        .get_output()
        .clone();
    let remarked = String::from_utf8(output.stderr).unwrap();
    assert!(
        remarked.contains("started without a folder for its state, and keeps no history"),
        "{remarked}"
    );
}

#[test]
fn a_history_from_the_other_end_cannot_rewrite_the_terminal() {
    use warden_ipc::{
        Asked, Ending, Found, History, NotScanned, PassedOver, PastScan, ReadAs, ScanEnd, ScanStart,
    };
    // The escape in every place that takes text, texts without an end,
    // counts that are as large as a count gets, and a scan that has
    // neither a start nor an end.
    let hostile = |of_everybody: bool| {
        move |id| {
            vec![ServerMessage::History {
                id,
                history: History {
                    of_everybody,
                    scans: vec![
                        PastScan {
                            scan: format!("run-1{ESCAPE}"),
                            started: format!("2026-12-22{ESCAPE}"),
                            ended: format!("2026-12-23{ESCAPE}"),
                            who: format!("S-1-5-21{ESCAPE}"),
                            administrator: true,
                            ending: Ending::Finished,
                            start: Some(ScanStart {
                                asked: Asked::Other,
                                read_as: ReadAs::Other,
                                archives: false,
                                roots: vec![format!("C:\\a folder{ESCAPE}"), "r".repeat(100_000)],
                                roots_more: u64::MAX,
                                schedule: None,
                            }),
                            end: Some(ScanEnd {
                                files: u64::MAX,
                                detected: u64::MAX,
                                milliseconds: u64::MAX,
                                found: vec![Found {
                                    path: format!("C:\\a file{ESCAPE}{}", "p".repeat(100_000)),
                                    verdict: format!("malicious{ESCAPE}"),
                                    name: format!("A.Name{ESCAPE}{}", "n".repeat(100_000)),
                                }],
                                found_more: u64::MAX,
                                folders_left_out: u64::MAX,
                                files_left_out: u64::MAX,
                                list_resting: u64::MAX,
                                why: None,
                                places_not_scanned: 0,
                                not_scanned: Vec::new(),
                                passed_over: Vec::new(),
                                list_taken_out: 0,
                            }),
                        },
                        PastScan {
                            scan: String::new(),
                            started: String::new(),
                            ended: String::new(),
                            who: String::new(),
                            administrator: false,
                            ending: Ending::Failed,
                            start: None,
                            end: Some(ScanEnd {
                                files: 0,
                                detected: 0,
                                milliseconds: 0,
                                found: Vec::new(),
                                found_more: 0,
                                folders_left_out: 0,
                                files_left_out: 0,
                                list_resting: 0,
                                why: Some(format!("no such folder{ESCAPE}{}", "w".repeat(100_000))),
                                places_not_scanned: 0,
                                not_scanned: Vec::new(),
                                passed_over: Vec::new(),
                                list_taken_out: 0,
                            }),
                        },
                        PastScan {
                            scan: String::new(),
                            started: "2026-12-24".to_owned(),
                            ended: String::new(),
                            who: "S-1-5-21-7".to_owned(),
                            administrator: false,
                            ending: Ending::Other,
                            start: None,
                            end: None,
                        },
                        // A scan on a schedule, with all that such a
                        // scan can say.
                        PastScan {
                            scan: "run-9".to_owned(),
                            started: "2026-12-25".to_owned(),
                            ended: "2026-12-25".to_owned(),
                            who: String::new(),
                            administrator: true,
                            ending: Ending::Finished,
                            start: Some(ScanStart {
                                asked: Asked::Schedule,
                                read_as: ReadAs::Service,
                                archives: true,
                                roots: vec!["D:\\".to_owned()],
                                roots_more: 0,
                                schedule: Some(u64::MAX),
                            }),
                            end: Some(ScanEnd {
                                files: 0,
                                detected: 0,
                                milliseconds: 5,
                                found: Vec::new(),
                                found_more: 0,
                                folders_left_out: 0,
                                files_left_out: 0,
                                list_resting: 0,
                                why: None,
                                places_not_scanned: u64::MAX,
                                not_scanned: vec![NotScanned {
                                    place: format!("E:\\a place{ESCAPE}{}", "q".repeat(100_000)),
                                    why: format!("nothing is there{ESCAPE}{}", "y".repeat(100_000)),
                                }],
                                passed_over: vec![
                                    PassedOver {
                                        why: "held_back".to_owned(),
                                        folders: false,
                                        count: u64::MAX,
                                        paths: vec![
                                            format!("D:\\held{ESCAPE}{}", "h".repeat(100_000)),
                                            "D:\\second".to_owned(),
                                        ],
                                    },
                                    PassedOver {
                                        why: "in_use".to_owned(),
                                        folders: true,
                                        count: 1,
                                        paths: vec!["D:\\one folder".to_owned()],
                                    },
                                    PassedOver {
                                        why: format!("of_a_later_kind{ESCAPE}"),
                                        folders: false,
                                        count: 2,
                                        paths: Vec::new(),
                                    },
                                ],
                                list_taken_out: u64::MAX,
                            }),
                        },
                    ],
                    omitted: u64::MAX,
                    notes: vec![format!("the history is not whole{ESCAPE}")],
                },
            }]
        }
    };

    let (at, serving) = stand_in(honest_hello(), hostile(true));
    let said = stdout_of(warden().args(["service", "history", "--endpoint", &at.name]));
    serving.join().unwrap();
    for expected in [
        // Fewer scans than were asked for, and some left out all the
        // same: that is not the limit's doing.
        "18,446,744,073,709,551,615 older scans are in the history and not shown: one answer of \
         the service holds no more\n",
        "2026-12-22",
        "  finished  18,446,744,073,709,551,615 files, 18,446,744,073,709,551,615 detected, ",
        "    by S-1-5-21",
        ", with administrator rights; scan run-1",
        "    C:\\a folder",
        "    and 18,446,744,073,709,551,615 more paths\n",
        "    archives were not unpacked\n",
        "    it came to be in a way that this program does not know\n",
        "    malicious",
        "C:\\a file",
        "    and 18,446,744,073,709,551,615 more files that the history does not name\n",
        "at an unknown time  failed: no such folder",
        "    what was scanned is not known: the line about its start is not in the history\n",
        "2026-12-24  ended in a way that this program does not know\n",
        "    by S-1-5-21-7\n",
        // The scan on a schedule: nobody's, and what it did not look
        // at is said as loudly as a finding would be.
        "2026-12-25  finished  0 files, 0 detected, ",
        ", 18,446,744,073,709,551,615 places of its schedule not scanned: nothing was scanned\n",
        "    by schedule 18446744073709551615, with the service's own rights and by no name; \
         scan run-9\n",
        "    not scanned  E:\\a place",
        "    and 18,446,744,073,709,551,614 more places that the history does not name\n",
        "    passed over  18,446,744,073,709,551,615 files that another program held back, the \
         first: D:\\held",
        "    passed over  1 folder that another program held: D:\\one folder\n",
        "    passed over  2 files (of_a_later_kind",
        "    the service took 18,446,744,073,709,551,615 folders out of the list of what scans \
         leave out: each was gone, or was not the folder that was named\n",
        "Note: the history is not whole",
    ] {
        assert!(said.contains(expected), "{expected:?} is missing in {said}");
    }
    assert!(!said.contains('\u{1b}'), "{said:?}");
    assert!(said.len() < 30_000, "{} bytes", said.len());
    // An answer about everybody's scans does not end with the words
    // about the caller's own.
    assert!(
        !said.contains("These are the scans that this user"),
        "{said}"
    );

    // The same as an answer about the caller's own: nobody is named,
    // and the last line says whose scans these are.
    let (at, serving) = stand_in(honest_hello(), hostile(false));
    let said = stdout_of(warden().args(["service", "history", "--endpoint", &at.name]));
    serving.join().unwrap();
    assert!(!said.contains("    by "), "{said}");
    assert!(!said.contains("run-1"), "{said}");
    assert!(
        said.contains(&format!("{}Note: the history is not whole", whose(false))),
        "{said}"
    );
    assert!(!said.contains('\u{1b}'), "{said:?}");
}

#[test]
fn a_service_that_keeps_nothing_says_that_nothing_can_be_changed() {
    let fixture = fixture();
    let service = service(&fixture.database);
    let at = &service.at.name;
    // It can be asked what it is set to: the defaults.
    assert_eq!(
        stdout_of(warden().args(["service", "settings", "--endpoint", at])),
        "Archives        on: scans look inside zip archives\n"
    );
    for words in [&["set", "archives", "off"][..], &["changes"][..]] {
        let output = warden()
            .arg("service")
            .args(words)
            .args(["--endpoint", at])
            .assert()
            .code(2)
            .stdout("")
            .get_output()
            .clone();
        let remarked = String::from_utf8(output.stderr).unwrap();
        assert!(
            remarked.contains("started without a folder for its state"),
            "{remarked}"
        );
    }
    // And nothing was.
    assert_eq!(
        stdout_of(warden().args(["service", "settings", "--endpoint", at])),
        "Archives        on: scans look inside zip archives\n"
    );
}

#[test]
fn only_a_setting_that_there_is_can_be_set_and_only_to_on_or_off() {
    // Refused by the command line itself, before anybody is asked: no
    // service listens here.
    let at = unused_endpoint();
    for words in [
        &["set", "archives", "perhaps"][..],
        &["set", "cloud", "on"][..],
        &["set", "archives"][..],
        &["set"][..],
    ] {
        let output = warden()
            .arg("service")
            .args(words)
            .args(["--endpoint", &at.name])
            .assert()
            .code(2)
            .stdout("")
            .get_output()
            .clone();
        let remarked = String::from_utf8(output.stderr).unwrap();
        assert!(!remarked.contains("no service listens"), "{remarked}");
    }
}

#[test]
fn a_refusal_for_want_of_an_administrators_rights_is_an_error_with_the_services_words() {
    for words in [
        &["set", "archives", "off"][..],
        &["changes"][..],
        &["exclusions"][..],
        &[
            "exclusions",
            "add",
            if cfg!(windows) { "C:\\Games" } else { "/games" },
        ][..],
        &["exclusions", "remove", "1"][..],
        &[
            "schedules",
            "add",
            "daily",
            "03:00",
            if cfg!(windows) { "C:\\Games" } else { "/games" },
        ][..],
        &["schedules", "add", "daily", "03:00", "--everything"][..],
        &["schedules", "remove", "1"][..],
    ] {
        let (at, serving) = stand_in(honest_hello(), |id| {
            vec![ServerMessage::Error {
                id,
                code: warden_ipc::ErrorCode::NeedsAdministrator,
                message: format!("this takes an administrator's rights{ESCAPE}"),
            }]
        });
        let output = warden()
            .arg("service")
            .args(words)
            .args(["--endpoint", &at.name])
            .assert()
            .code(2)
            .stdout("")
            .get_output()
            .clone();
        serving.join().unwrap();
        let remarked = String::from_utf8(output.stderr).unwrap();
        assert!(
            remarked.contains("refuses: this takes an administrator's rights"),
            "{remarked}"
        );
        assert!(!remarked.contains('\u{1b}'), "{remarked:?}");
    }
}

#[test]
fn settings_and_changes_from_the_other_end_cannot_rewrite_the_terminal() {
    // The settings, with a note that carries the escape.
    let (at, serving) = stand_in(honest_hello(), |id| {
        vec![ServerMessage::Settings {
            id,
            settings: warden_ipc::Settings { archives: false },
            notes: vec![format!("a file was put aside{ESCAPE}"), "x".repeat(100_000)],
        }]
    });
    let said = stdout_of(warden().args(["service", "settings", "--endpoint", &at.name]));
    serving.join().unwrap();
    assert!(said.contains("Note: a file was put aside"), "{said}");
    assert!(!said.contains('\u{1b}'), "{said:?}");
    // A note without an end is cut.
    assert!(said.len() < 10_000, "{} bytes", said.len());

    // The record, with the escape in every place that takes text and a
    // value that has no end.
    let (at, serving) = stand_in(honest_hello(), |id| {
        vec![ServerMessage::Changes {
            id,
            record: warden_ipc::Record {
                changes: vec![
                    warden_ipc::Change {
                        at: format!("2026-12-22{ESCAPE}"),
                        by: warden_ipc::By::User,
                        who: format!("S-1-5-21{ESCAPE}"),
                        what: format!("settings.archives{ESCAPE}"),
                        from: json!(format!("on{ESCAPE}")),
                        to: json!({"deep": [format!("off{ESCAPE}"), "y".repeat(100_000)]}),
                        reason: None,
                    },
                    // A line of the service's own, and a name where
                    // none belongs: it is not printed as who it was.
                    warden_ipc::Change {
                        at: "2026-12-23".to_owned(),
                        by: warden_ipc::By::Service,
                        who: "S-1-5-21-not-the-service".to_owned(),
                        what: "record.gap".to_owned(),
                        from: Value::Null,
                        to: Value::Null,
                        reason: Some(format!(
                            "2 lines are missing{ESCAPE}{}",
                            "z".repeat(100_000)
                        )),
                    },
                ],
                omitted: u64::MAX,
                notes: vec![format!("3 lines could not be read{ESCAPE}")],
            },
        }]
    });
    let said = stdout_of(warden().args(["service", "changes", "--endpoint", &at.name]));
    serving.join().unwrap();
    for expected in [
        "18,446,744,073,709,551,615 older changes are in the record and not shown",
        "2026-12-22",
        "S-1-5-21",
        "settings.archives",
        "2026-12-23  the service  record.gap: 2 lines are missing",
        "Note: 3 lines could not be read",
    ] {
        assert!(said.contains(expected), "{expected:?} is missing in {said}");
    }
    assert!(!said.contains("not-the-service"), "{said}");
    assert!(!said.contains('\u{1b}'), "{said:?}");
    assert!(said.len() < 10_000, "{} bytes", said.len());
}

#[test]
fn folders_that_scans_leave_out_are_named_shown_and_taken_back_through_the_command_line() {
    let fixture = fixture();
    let state = tempfile::tempdir().unwrap();
    let nested = fixture.tree.join("nested");
    let none = "Scans through the service leave no folder out.\n";
    {
        let service = service_keeping(scanner_with(&fixture.database), state.path());
        let at = &service.at.name;
        let ask = |words: &[&str]| {
            let mut command = warden();
            command.arg("service").args(words).args(["--endpoint", at]);
            command
        };

        assert_eq!(stdout_of(&mut ask(&["exclusions"])), none);
        assert!(stdout_of(&mut ask(&["status"])).contains(
            "Left out        nothing: the list of folders that scans leave out is empty\n"
        ));
        ask(&["scan"]).arg(&fixture.tree).assert().code(1);

        // Named: the answer says which number it got, and shows the
        // list as it is now.
        let named = stdout_of(ask(&["exclusions", "add"]).arg(&nested));
        let head = format!(
            "Left out of every scan through the service from now on, as number 1.\n\nScans \
             through the service leave out what is in this folder:\n\n  1  {}\n",
            nested.display()
        );
        assert!(named.starts_with(&head), "{named}");
        assert!(named.contains("\n     named 20"), "{named}");
        assert!(named.contains("\n     scans leave it out\n"), "{named}");
        assert!(
            named.contains("\n     Note: when it was named, there was no folder below it\n"),
            "{named}"
        );
        // The list by itself is the same without the first line.
        let listed = stdout_of(&mut ask(&["exclusions"]));
        assert_eq!(
            listed,
            named.split_once("\n\n").unwrap().1,
            "{listed}\n---\n{named}"
        );
        let json: Value =
            serde_json::from_str(&stdout_of(&mut ask(&["exclusions", "--json"]))).unwrap();
        assert_eq!(json["folders"][0]["id"], 1);
        assert_eq!(json["folders"][0]["stands"], "left_out");
        assert_eq!(json["folders"][0]["as"], nested.to_str().unwrap());
        // Whether somebody other than an administrator can write into
        // the folder depends on who runs the tests, and is said between
        // these two or not.
        let status = stdout_of(&mut ask(&["status"]));
        assert!(
            status.contains(
                "Left out        1 folder in the list of what scans leave out: 1 left out of \
                 every scan through the service at this moment"
            ),
            "{status}"
        );
        assert!(
            status.contains(". `warden service exclusions` lists it.\n"),
            "{status}"
        );

        // A scan of the folder above: the threat is not found, because
        // nobody looked, and the report says so in so many words.
        let output = ask(&["scan"])
            .arg(&fixture.tree)
            .assert()
            .code(0)
            .get_output()
            .clone();
        let report = String::from_utf8(output.stdout).unwrap();
        for expected in [
            "Scanned     1 file, ",
            "Left out    1 folder, for where it is: an administrator has set that scans leave \
             that out\n            What is in a folder that was left out was not scanned, and \
             not counted.\n",
            "\nNo threats found.\n",
            "Run again with --show-skipped to list what was skipped, left out or not checked \
             in full.\n",
        ] {
            assert!(
                report.contains(expected),
                "{expected:?} is missing in\n{report}"
            );
        }
        let listing = stdout_of(ask(&["scan", "--show-skipped"]).arg(&fixture.tree));
        assert!(
            listing.ends_with(&format!(
                "\nLeft out for where they are\n  folder  {}\n",
                nested.display()
            )),
            "{listing}"
        );

        // A scan of the folder itself reads nothing. It does not end
        // like a scan that found nothing, in words or in its exit code.
        let output = ask(&["scan"])
            .arg(&nested)
            .assert()
            .code(3)
            .get_output()
            .clone();
        let report = String::from_utf8(output.stdout).unwrap();
        let (_, after_the_version) = report.split_once("\n\n").unwrap();
        assert!(
            after_the_version.starts_with(&format!(
                "Left out    {}\n            Asked for, and not scanned: an administrator has \
                 set that scans through the service leave it out.\n\nScanned     0 files, ",
                nested.display()
            )),
            "{report}"
        );
        assert!(
            report.ends_with(
                "\nNothing was scanned: all that this scan came to is left out. That is not a \
                 clean result.\n"
            ),
            "{report}"
        );
        assert!(!report.contains("No threats found"), "{report}");
        // The same in JSON, with the same exit code.
        let output = ask(&["scan", "--json"])
            .arg(&nested)
            .assert()
            .code(3)
            .get_output()
            .clone();
        let json: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["left_out"][0]["root"], true);
        assert_eq!(json["stats"]["folders_left_out"], 1);
        // A file in it, asked for by name, is left out by itself.
        ask(&["scan"])
            .arg(nested.join("fixture.bin"))
            .assert()
            .code(3);
        // Asked for together with something that is scanned: the exit
        // code is that of the scan, and the first thing the report says
        // is what was asked for and not scanned.
        let output = ask(&["scan"])
            .arg(&nested)
            .arg(fixture.tree.join("readme.txt"))
            .assert()
            .code(0)
            .get_output()
            .clone();
        let report = String::from_utf8(output.stdout).unwrap();
        let (_, after_the_version) = report.split_once("\n\n").unwrap();
        assert!(
            after_the_version.starts_with(&format!("Left out    {}\n", nested.display())),
            "{report}"
        );
        assert!(report.contains("\nNo threats found.\n"), "{report}");

        // The history says how much each scan left out, and which of
        // them scanned nothing.
        let history = stdout_of(&mut ask(&["history", "--limit", "0"]));
        let firsts: Vec<&str> = history
            .lines()
            .filter(|line| line.contains("  finished  "))
            .collect();
        assert_eq!(firsts.len(), 7, "{history}");
        assert!(!firsts[0].contains("left out"), "{history}");
        for (line, ends) in [
            (firsts[1], ", 1 folder left out"),
            (firsts[3], ", 1 folder left out: nothing was scanned"),
            (firsts[5], ", 1 file left out: nothing was scanned"),
            (firsts[6], ", 1 folder left out"),
        ] {
            assert!(line.ends_with(ends), "{line}");
        }
        // And the record says who named the folder.
        let changes = stdout_of(&mut ask(&["changes"]));
        assert!(
            changes.contains("  exclusions.added: null -> {\"id\":1,\"as\":"),
            "{changes}"
        );

        // What cannot be left out is an error with the service's reason.
        ask(&["exclusions", "add"])
            .arg(fixture.tree.join("readme.txt"))
            .assert()
            .code(2)
            .stdout("")
            .stderr(predicates::str::contains(
                "only a folder can be left out, and this is a file",
            ));
        ask(&["exclusions", "add"])
            .arg(&nested)
            .assert()
            .code(2)
            .stderr(predicates::str::contains(
                "it is left out already, as number 1",
            ));

        // Taken back: the answer says what was taken back, and the
        // folder is scanned again.
        assert_eq!(
            stdout_of(&mut ask(&["exclusions", "remove", "1"])),
            format!(
                "Taken back: number 1, {}. Scans read it again.\n\n{none}",
                nested.display()
            )
        );
        ask(&["exclusions", "remove", "1"])
            .assert()
            .code(2)
            .stdout("")
            .stderr(predicates::str::contains("has no number 1"));
        ask(&["scan"]).arg(&fixture.tree).assert().code(1);
        // Named once more, for the next start to find.
        assert!(
            stdout_of(ask(&["exclusions", "add"]).arg(&nested)).starts_with(
                "Left out of every scan through the service from now on, as number 2."
            )
        );
    }

    // Another service with the same folder, as after a restart: the
    // list is as it was left, and holds.
    let service = service_keeping(scanner_with(&fixture.database), state.path());
    let at = &service.at.name;
    let listed = stdout_of(warden().args(["service", "exclusions", "--endpoint", at]));
    assert!(
        listed.starts_with(&format!(
            "Scans through the service leave out what is in this folder:\n\n  2  {}\n",
            nested.display()
        )),
        "{listed}"
    );
    let scan = warden()
        .args(["service", "scan", "--endpoint", at])
        .arg(&fixture.tree)
        .assert()
        .code(0)
        .get_output()
        .clone();
    // Every folder of the list was left out, and nothing is said about
    // one that was not.
    let said = String::from_utf8(scan.stderr).unwrap();
    assert!(!said.contains("note:"), "{said}");

    // The folder goes. Until a scan has seen that, its entry is in the
    // list and rests, and the status says so.
    std::fs::remove_dir_all(&nested).unwrap();
    let status = stdout_of(warden().args(["service", "status", "--endpoint", at]));
    assert!(
        status.contains(
            "Left out        1 folder in the list of what scans leave out: none left out of \
             every scan through the service at this moment, 1 not (not there, or not the folder \
             that was named). `warden service exclusions` lists it.\n"
        ),
        "{status}"
    );
    // The next scan says that a folder of the list was not left out,
    // and that the service took it out of the list: next to its report
    // and not in it. Here the report is JSON, and is all that is
    // written where the report goes.
    const NOTE: &str = "note: 1 folder of the list of what scans leave out was not left out by \
                        this scan: it was not there, was not the folder that was named, or could \
                        not be looked at. The service has taken 1 folder out of that list: the \
                        folder that was named is gone, or something else is at its place. Name \
                        the folder again if it is to be left out. `warden service exclusions` \
                        shows the list, and `warden service changes` what was taken out of it, \
                        to an administrator.\n";
    let scan = warden()
        .args([
            "service",
            "scan",
            "--json",
            "--no-progress",
            "--endpoint",
            at,
        ])
        .arg(&fixture.tree)
        .assert()
        .code(0)
        .get_output()
        .clone();
    assert_eq!(String::from_utf8(scan.stderr).unwrap(), NOTE);
    let json: Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(json["stats"]["folders_left_out"], 0);
    // The list is empty from then on, and the next scan has nothing to
    // say about it.
    let status = stdout_of(warden().args(["service", "status", "--endpoint", at]));
    assert!(
        status.contains(
            "Left out        nothing: the list of folders that scans leave out is empty\n"
        ),
        "{status}"
    );
    let scan = warden()
        .args(["service", "scan", "--no-progress", "--endpoint", at])
        .arg(&fixture.tree)
        .assert()
        .code(0)
        .get_output()
        .clone();
    assert_eq!(String::from_utf8(scan.stderr).unwrap(), "");
    // The history has it with the scan that saw it, and the record of
    // changes has what the service did, as the service's own.
    let history =
        stdout_of(warden().args(["service", "history", "--limit", "2", "--endpoint", at]));
    let of_the_scans: Vec<&str> = history
        .lines()
        .filter(|line| line.contains("  finished  "))
        .collect();
    assert_eq!(of_the_scans.len(), 2, "{history}");
    assert!(
        of_the_scans[0].ends_with("; 1 folder of the list not left out"),
        "{history}"
    );
    assert!(!of_the_scans[1].contains("of the list"), "{history}");
    let changes = stdout_of(warden().args(["service", "changes", "--endpoint", at]));
    let ended = changes.lines().last().unwrap();
    assert!(
        ended.contains("  the service  exclusions.ended: {\"id\":2,\"as\":")
            && ended.contains(" started, no folder was at its place. An entry is for the folder"),
        "{changes}"
    );
}

#[test]
fn a_list_of_folders_from_the_other_end_cannot_rewrite_the_terminal() {
    let folder = |id: u64, stands: warden_ipc::Stands| warden_ipc::Exclusion {
        id,
        written: format!("C:\\Games{ESCAPE}{}", "g".repeat(20_000)),
        place: format!("D:\\Elsewhere{ESCAPE}{}", "e".repeat(20_000)),
        at: format!("2026-12-23{ESCAPE}"),
        by: format!("S-1-5-21{ESCAPE}"),
        stands,
        notes: vec![
            format!("every user can write into it{ESCAPE}"),
            "n".repeat(20_000),
        ],
    };
    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![ServerMessage::Exclusions {
            id,
            exclusions: warden_ipc::Exclusions {
                folders: vec![
                    folder(u64::MAX, warden_ipc::Stands::LeftOut),
                    folder(2, warden_ipc::Stands::NotThere),
                    folder(3, warden_ipc::Stands::AnotherFolder),
                    folder(4, warden_ipc::Stands::NotLookedAt),
                    folder(5, warden_ipc::Stands::Other),
                ],
                added: Some(u64::MAX),
                removed: Some(folder(7, warden_ipc::Stands::LeftOut)),
                notes: vec![format!("a file of the exclusions was put aside{ESCAPE}")],
            },
        }]
    });
    let said = stdout_of(warden().args(["service", "exclusions", "--endpoint", &at.name]));
    serving.join().unwrap();
    for expected in [
        "Left out of every scan through the service from now on, as number \
         18446744073709551615.",
        "Taken back: number 7, C:\\Games",
        "Scans through the service leave out what is in these 5 folders:",
        "18446744073709551615  C:\\Games",
        "     really at D:\\Elsewhere",
        "     named 2026-12-23",
        " by S-1-5-21",
        "     scans leave it out",
        "     NOT LEFT OUT: its folder is not there",
        "     NOT LEFT OUT: something else is at its place",
        "     NOT LEFT OUT: the service could not look at its folder",
        "     how it stands is not known to this program",
        "     Note: every user can write into it",
        "Note: a file of the exclusions was put aside",
    ] {
        assert!(said.contains(expected), "{expected:?} is missing in {said}");
    }
    assert!(!said.contains('\u{1b}'), "{said:?}");
    // Six folders with five texts each that have no end: each is cut.
    assert!(said.len() < 40_000, "{} bytes", said.len());
}

/// What is said of a schedule whose time has not come since it was
/// set.
const NOT_RUN_YET: &str = "No scan of it has run yet.";

#[test]
fn scans_are_set_for_a_time_of_day_shown_and_taken_back_through_the_command_line() {
    let fixture = fixture();
    let state = tempfile::tempdir().unwrap();
    let nested = fixture.tree.join("nested");
    let none = "No scan is set for a time of day.\n";
    {
        let service = service_keeping(scanner_with(&fixture.database), state.path());
        let at = &service.at.name;
        let ask = |words: &[&str]| {
            let mut command = warden();
            command.arg("service").args(words).args(["--endpoint", at]);
            command
        };

        assert_eq!(stdout_of(&mut ask(&["schedules"])), none);
        assert!(
            stdout_of(&mut ask(&["status"]))
                .contains("\nScheduled       nothing: no scan is set for a time of day\n")
        );

        // Set: the answer says which number it got, and shows the
        // schedules as they are now. Capitals in the day are a
        // person's to write.
        let set = stdout_of(ask(&["schedules", "add", "Sunday", "03:00"]).arg(&nested));
        let head = format!(
            "Set, as number 1.\n\nThis scan is set for a time of day, by the clock of the \
             computer that the service runs on:\n\n  1  sunday at 03:00: 1 folder\n       \
             {}\n",
            nested.display()
        );
        assert!(set.starts_with(&head), "{set}");
        assert!(set.contains("\n     set 20"), "{set}");
        // Its time has not come yet, and the command says so. A
        // service in order has nothing to add about its schedules.
        assert!(set.ends_with(&format!("\n     {NOT_RUN_YET}\n")), "{set}");
        assert!(!set.contains("Note:"), "{set}");
        // The schedules by themselves are the same without the first
        // line.
        let listed = stdout_of(&mut ask(&["schedules"]));
        assert_eq!(
            listed,
            set.split_once("\n\n").unwrap().1,
            "{listed}\n---\n{set}"
        );
        let json: Value =
            serde_json::from_str(&stdout_of(&mut ask(&["schedules", "--json"]))).unwrap();
        assert_eq!(json["schedules"][0]["id"], 1);
        assert_eq!(json["schedules"][0]["days"], "sunday");
        assert_eq!(json["schedules"][0]["at"], "03:00");
        assert_eq!(json["schedules"][0]["everything"], false);
        assert_eq!(json["schedules"][0]["folders"], 1);
        assert_eq!(
            json["schedules"][0]["named"][0]["as"],
            nested.to_str().unwrap()
        );
        let status = stdout_of(&mut ask(&["status"]));
        assert!(
            status.contains(
                "Scheduled       1 scan is set for a time of day. `warden service schedules` \
                 shows it.\n"
            ),
            "{status}"
        );
        // And how the scans of each have gone, which every caller is
        // told.
        assert!(
            status.contains(&format!("\n                Number 1: {NOT_RUN_YET}\n")),
            "{status}"
        );

        // Two folders, every day, and then there are two schedules.
        let set = stdout_of(
            ask(&["schedules", "add", "daily", "23:59"])
                .arg(&nested)
                .arg(&fixture.tree),
        );
        assert!(
            set.starts_with("Set, as number 2.\n\nThese 2 scans are set"),
            "{set}"
        );
        assert!(set.contains("\n  2  daily at 23:59: 2 folders\n"), "{set}");
        assert!(stdout_of(&mut ask(&["status"])).contains(
            "Scheduled       2 scans are set for a time of day. `warden service schedules` \
                 shows them.\n"
        ));

        // What is no time of day, and what are no days, does not reach
        // the service: the command says how each is written.
        for (words, why) in [
            (
                &["schedules", "add", "sunday", "3:00", "x"][..],
                "a time of day is written with two digits each for the hour and the minute",
            ),
            (
                &["schedules", "add", "sunday", "24:00", "x"][..],
                "a time of day is written with two digits each for the hour and the minute",
            ),
            (
                &["schedules", "add", "someday", "03:00", "x"][..],
                "the days of a schedule are written as daily, or as one day of the week",
            ),
            // Neither folders nor everything, and both.
            (
                &["schedules", "add", "daily", "03:00"][..],
                "name at least one folder, or say --everything",
            ),
            (
                &["schedules", "add", "daily", "03:00", "--everything", "x"][..],
                "--everything",
            ),
            (&["schedules", "remove", "the-first"][..], "NUMBER"),
        ] {
            let output = ask(words).assert().code(2).stdout("").get_output().clone();
            let remarked = String::from_utf8(output.stderr).unwrap();
            assert!(remarked.contains(why), "{words:?}: {remarked}");
        }
        // What the service refuses is an error with its reason: a
        // folder that is not there, a number that no schedule has.
        let output = ask(&["schedules", "add", "daily", "03:00"])
            .arg(fixture.tree.join("not-there"))
            .assert()
            .code(2)
            .stdout("")
            .get_output()
            .clone();
        let remarked = String::from_utf8(output.stderr).unwrap();
        assert!(
            remarked.contains("cannot be scanned on a schedule") && remarked.contains("not-there"),
            "{remarked}"
        );
        let output = ask(&["schedules", "remove", "9"])
            .assert()
            .code(2)
            .stdout("")
            .get_output()
            .clone();
        let remarked = String::from_utf8(output.stderr).unwrap();
        assert!(
            remarked.contains("no schedule has the number 9"),
            "{remarked}"
        );
        // "Everything" is for a system that has drives to find.
        let everything = ask(&["schedules", "add", "daily", "04:30", "--everything"])
            .assert()
            .get_output()
            .clone();
        if cfg!(windows) {
            let set = String::from_utf8(everything.stdout).unwrap();
            assert!(set.starts_with("Set, as number 3."), "{set}");
            assert!(set.contains("\n  3  daily at 04:30: everything\n"), "{set}");
            ask(&["schedules", "remove", "3"]).assert().success();
        } else {
            assert_eq!(everything.status.code(), Some(2));
            let remarked = String::from_utf8(everything.stderr).unwrap();
            assert!(
                remarked.contains("on this system a schedule names the folders that it scans"),
                "{remarked}"
            );
        }

        // Taken back: the answer says what it was, and shows what is
        // left.
        let taken = stdout_of(&mut ask(&["schedules", "remove", "1"]));
        assert!(
            taken.starts_with(
                "Taken back: number 1, sunday at 03:00: 1 folder.\n\nThis scan is set for a \
                 time of day"
            ),
            "{taken}"
        );
        assert!(
            taken.contains("\n  2  daily at 23:59: 2 folders\n"),
            "{taken}"
        );
    }

    // The service is stopped and started: what was set is still set.
    let service = service_keeping(scanner_with(&fixture.database), state.path());
    let listed = stdout_of(warden().args(["service", "schedules", "--endpoint", &service.at.name]));
    assert!(
        listed.starts_with("This scan is set for a time of day")
            && listed.contains("\n  2  daily at 23:59: 2 folders\n"),
        "{listed}"
    );
    let taken = stdout_of(warden().args([
        "service",
        "schedules",
        "remove",
        "2",
        "--endpoint",
        &service.at.name,
    ]));
    assert_eq!(
        taken,
        format!("Taken back: number 2, daily at 23:59: 2 folders.\n\n{none}")
    );
}

#[test]
fn schedules_from_the_other_end_cannot_rewrite_the_terminal() {
    use warden_ipc::{Days, LastRun, RunEnd, Runs, Scheduled, ScheduledFolder, TimeOfDay};

    let runs = |how: Option<RunEnd>, running: bool| Runs {
        served: format!("2026-12-24 03:00{ESCAPE}"),
        running,
        last: Some(LastRun {
            started: format!("2026-12-24T03:00:00Z{ESCAPE}{}", "s".repeat(20_000)),
            ended: how.map(|_| format!("2026-12-24T04:00:00Z{ESCAPE}")),
            how,
            not_scanned: u64::MAX,
            nothing_scanned: true,
        }),
        all_scanned: Some(format!("2026-12-01T03:00:00Z{ESCAPE}")),
        rests_until: None,
    };
    let schedule = move |id: u64, named: bool| Scheduled {
        id,
        days: Days::Sunday,
        at: TimeOfDay::new(3, 0).unwrap(),
        everything: false,
        folders: u64::MAX,
        named: named.then(|| {
            vec![
                ScheduledFolder {
                    written: format!("C:\\Games{ESCAPE}{}", "g".repeat(20_000)),
                    place: format!("D:\\Elsewhere{ESCAPE}{}", "e".repeat(20_000)),
                },
                ScheduledFolder {
                    written: "D:\\Same".to_owned(),
                    place: "\\\\?\\D:\\Same".to_owned(),
                },
            ]
        }),
        set: named.then(|| format!("2026-12-24{ESCAPE}")),
        by: named.then(|| format!("S-1-5-21{ESCAPE}")),
        runs: Some(if named {
            runs(Some(RunEnd::Other), false)
        } else {
            runs(None, true)
        }),
    };
    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![ServerMessage::Schedules {
            id,
            schedules: warden_ipc::Schedules {
                schedules: vec![
                    schedule(u64::MAX, true),
                    schedule(2, false),
                    Scheduled {
                        id: 3,
                        days: Days::Daily,
                        at: TimeOfDay::new(23, 59).unwrap(),
                        everything: true,
                        folders: 0,
                        named: None,
                        set: None,
                        by: None,
                        runs: None,
                    },
                ],
                added: Some(u64::MAX),
                removed: Some(schedule(7, true)),
                notes: vec![
                    format!("a file of the schedules was put aside{ESCAPE}"),
                    "n".repeat(20_000),
                ],
            },
        }]
    });
    let said = stdout_of(warden().args(["service", "schedules", "--endpoint", &at.name]));
    serving.join().unwrap();
    for expected in [
        "Set, as number 18446744073709551615.",
        "Taken back: number 7, sunday at 03:00: 18,446,744,073,709,551,615 folders.",
        "These 3 scans are set for a time of day, by the clock of the computer that the service \
         runs on:",
        "18446744073709551615  sunday at 03:00: 18,446,744,073,709,551,615 folders",
        "       C:\\Games",
        "         really at D:\\Elsewhere",
        "       D:\\Same\n     set 2026-12-24",
        " by S-1-5-21",
        "  2  sunday at 03:00: 18,446,744,073,709,551,615 folders\n",
        // How the scans of each have gone, in words that are the
        // command's own, with the service's times made safe.
        "     Its last scan started 2026-12-24T03:00:00Z",
        ", in a way that this program does not know.\n",
        "     That scan scanned nothing.\n",
        "     That scan did not scan 18,446,744,073,709,551,615 places that the schedule \
         names.\n",
        "     A scan last scanned all that the schedule names 2026-12-01T03:00:00Z",
        "     A scan of it has been running since 2026-12-24T03:00:00Z",
        "  3  daily at 23:59: everything\n",
        "Which folders a schedule names is shown to whoever may set one.",
        "Note: a file of the schedules was put aside",
    ] {
        assert!(said.contains(expected), "{expected:?} is missing in {said}");
    }
    assert!(!said.contains('\u{1b}'), "{said:?}");
    // Two texts without an end in the one schedule that names its
    // folders, one in what each schedule says of its last scan, and a
    // note without one: each is cut.
    assert!(said.len() < 30_000, "{} bytes", said.len());
}

/// A disk that has room for anything, or none at all: the test says
/// which. The disk of the machine that the tests run on is not asked.
struct Disk {
    full: std::sync::atomic::AtomicBool,
}

impl warden_service::quarantine::Measures for Disk {
    fn room_of(&self, _folder: &Path) -> std::io::Result<warden_service::quarantine::Room> {
        let full = self.full.load(std::sync::atomic::Ordering::SeqCst);
        Ok(warden_service::quarantine::Room {
            free: if full { 0 } else { 1 << 39 },
            total: 1 << 40,
        })
    }
}

/// How a file begins that the guard of the test leaves where it is.
const LEFT_BY_THE_GUARD: &[u8] = b"a file that the guard of this test leaves";

/// A guard in the place of the one for files of Windows: it leaves
/// every file that begins with its mark, and reads the others to their
/// end.
#[derive(Debug)]
struct LeavesMarked;

impl warden_service::quarantine::guards::Guard for LeavesMarked {
    fn which(&self) -> warden_service::quarantine::guards::Which {
        warden_service::quarantine::guards::Which::SystemFiles
    }

    fn look_at(
        &self,
        mut open: &fs::File,
        _written: &Path,
    ) -> warden_service::quarantine::guards::Verdict {
        use std::io::{Read, Seek, SeekFrom};
        use warden_service::quarantine::guards::Verdict;

        let mut content = Vec::new();
        open.seek(SeekFrom::Start(0)).unwrap();
        open.read_to_end(&mut content).unwrap();
        if content.starts_with(LEFT_BY_THE_GUARD) {
            Verdict::Leave("the guard of the test knows it".to_owned())
        } else {
            Verdict::Take {
                sha256: Some(warden_engine::sha256(&content)),
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn a_file_is_taken_listed_and_shown_through_the_command_line() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let fixture = fixture();
    let state = tempfile::tempdir().unwrap();
    let disk = Arc::new(Disk {
        full: AtomicBool::new(false),
    });
    let nothing = "The service's quarantine has no entry that is yours to see.\n";
    let service = serving(
        Server::new(
            scanner_with(&fixture.database),
            Config::default(),
            Box::new(|_| {}),
        )
        .keeping_state_in(state.path())
        .guarded_by(vec![Arc::new(LeavesMarked)])
        .measuring_room_with(disk.clone()),
    );
    let at = &service.at.name;
    let ask = |words: &[&str]| {
        let mut command = warden();
        command
            .args(["service", "quarantine"])
            .args(words)
            .args(["--endpoint", at]);
        command
    };
    let stderr_of = |command: &mut Command, code: i32| {
        let output = command.assert().code(code).get_output().clone();
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };

    assert_eq!(stdout_of(&mut ask(&["list"])), nothing);

    // A file is taken: the command says as which entry, and what the
    // entry holds. The service is one in a terminal, whose every
    // caller is its owner, so who asked is said too.
    let threat = fixture.tree.join("nested").join("fixture.bin");
    let taken = stdout_of(ask(&["add", "--reason", "found by a scan"]).arg(&threat));
    let lines: Vec<&str> = taken.lines().collect();
    assert_eq!(
        lines[0],
        format!("Quarantined  {}", threat.display()),
        "{taken}"
    );
    let id = lines[1].strip_prefix("  entry      ").unwrap().to_owned();
    assert_eq!(id.len(), 16, "{taken}");
    assert!(id.chars().all(|digit| digit.is_ascii_hexdigit()), "{taken}");
    assert!(lines[2].starts_with("  taken      20"), "{taken}");
    assert_eq!(
        lines[3],
        format!(
            "  sha256     {} ({} bytes)",
            hex(&warden_engine::sha256(THREAT)),
            THREAT.len()
        )
    );
    assert!(taken.contains("\n  asked by   "), "{taken}");
    assert!(
        taken.ends_with("\n  reason     found by a scan\n"),
        "{taken}"
    );
    assert!(!taken.contains("  still      "), "{taken}");
    assert!(!threat.exists());

    // The list has it, and the one entry is shown by the beginning of
    // its identifier: the same lines, with the identifier in front of
    // the name where the taking had "Quarantined".
    let listed = stdout_of(&mut ask(&["list"]));
    let entry: Vec<&str> = listed.lines().collect();
    assert_eq!(entry[0], format!("{id}  {}", threat.display()), "{listed}");
    assert_eq!(entry[1..], lines[2..], "{listed}\n---\n{taken}");
    assert_eq!(stdout_of(&mut ask(&["info", &id[..6]])), listed);
    let json: Value = serde_json::from_str(&stdout_of(&mut ask(&["list", "--json"]))).unwrap();
    assert_eq!(json["entries"].as_array().unwrap().len(), 1, "{json}");
    assert_eq!(json["entries"][0]["entry"], id.as_str());
    assert_eq!(json["entries"][0]["path"], threat.to_str().unwrap());
    assert_eq!(json["entries"][0]["size"], THREAT.len());
    assert_eq!(json["entries"][0]["note"], "found by a scan");
    assert_eq!(json["notes"], json!([]));
    let one: Value = serde_json::from_str(&stdout_of(&mut ask(&["info", &id, "--json"]))).unwrap();
    assert_eq!(one, json["entries"][0]);

    // An identifier that no entry has, and nothing where a file should
    // be: each an error in the service's words, and the exit code 2.
    let (out, err) = stderr_of(&mut ask(&["info", "xyz"]), 2);
    assert_eq!(out, "");
    assert!(err.contains("there is no quarantine entry xyz"), "{err}");
    let (out, err) = stderr_of(ask(&["add"]).arg(&threat), 2);
    assert_eq!(out, "");
    assert!(err.contains("was not taken: nothing is there"), "{err}");

    // A path that goes up and down again is followed here, as far as
    // the folder: the service takes no `..`.
    let data = fixture.tree.join("nested").join("data.bin");
    let detour = fixture
        .tree
        .join("nested")
        .join("..")
        .join("nested")
        .join("data.bin");
    let taken = stdout_of(ask(&["add"]).arg(&detour));
    assert!(taken.starts_with("Quarantined  "), "{taken}");
    assert!(taken.contains("data.bin\n"), "{taken}");
    assert!(!taken.contains(".."), "{taken}");
    assert!(!taken.contains("  reason     "), "{taken}");
    assert!(!data.exists());

    // A file that a guard leaves: an error that names the word which
    // takes it past the guard, and the file stays. With the word it
    // goes. The other guard's word waves it past nothing here.
    let kept = fixture.tree.join("kept-by-the-guard.sys");
    fs::write(&kept, [LEFT_BY_THE_GUARD, b", and more"].concat()).unwrap();
    for more in [&[][..], &["--even-if-loaded-at-boot"][..]] {
        let (out, err) = stderr_of(ask(&["add"]).args(more).arg(&kept), 2);
        assert_eq!(out, "");
        assert!(
            err.contains(
                "was left where it is: the guard of the test knows it; \
                 --even-if-signed-by-windows takes it all the same"
            ),
            "{err}"
        );
        assert!(kept.exists());
    }
    let taken = stdout_of(ask(&["add", "--even-if-signed-by-windows"]).arg(&kept));
    assert!(taken.starts_with("Quarantined  "), "{taken}");
    assert!(!kept.exists());

    // A file with a second name: the name that was given goes, the
    // command says that the content is still on the disk under the
    // other, and ends with a code of its own.
    let first = fixture.tree.join("first-name.bin");
    let second = fixture.tree.join("second-name.bin");
    fs::write(&first, b"one content under two names").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let (out, err) = stderr_of(ask(&["add"]).arg(&first), 4);
    assert_eq!(err, "", "{out}");
    assert!(
        out.contains(
            "\n  still      the content is on the disk under 1 other name: only the name that \
             was given is gone\n"
        ),
        "{out}"
    );
    assert!(
        out.contains("\n  names      1 other name led to its content when it was taken\n"),
        "{out}"
    );
    assert!(!first.exists());
    assert_eq!(fs::read(&second).unwrap(), b"one content under two names");

    // Two files in one command, one of which is not there: the other
    // is taken all the same, and the command ends with the error's
    // code.
    let readme = fixture.tree.join("readme.txt");
    let (out, err) = stderr_of(
        ask(&["add"])
            .arg(fixture.tree.join("not-there"))
            .arg(&readme),
        2,
    );
    assert!(err.contains("not-there"), "{err}");
    assert!(err.contains("nothing is there"), "{err}");
    assert!(
        out.starts_with(&format!("Quarantined  {}\n", readme.display())),
        "{out}"
    );
    assert!(!readme.exists());

    // No room: the refusal, and under it what there is to do about it,
    // once for the two files that were refused for it.
    disk.full.store(true, Ordering::SeqCst);
    let notes = fixture.clean.join("notes.txt");
    let (out, err) = stderr_of(ask(&["add"]).arg(&notes).arg(&second), 2);
    assert_eq!(out, "");
    assert_eq!(err.matches("with less than").count(), 2, "{err}");
    assert!(
        err.ends_with(
            "An administrator can make room: warden service quarantine delete removes an entry \
             for good, and warden service quarantine restore puts its file back. There is also \
             your own quarantine: warden quarantine add.\n"
        ),
        "{err}"
    );
    assert_eq!(
        err.matches("An administrator can make room").count(),
        1,
        "{err}"
    );
    assert!(notes.exists());
    assert!(second.exists());
    disk.full.store(false, Ordering::SeqCst);

    // Five entries by now, the oldest first, with an empty line
    // between two.
    let listed = stdout_of(&mut ask(&["list"]));
    let entries: Vec<&str> = listed.split("\n\n").collect();
    assert_eq!(entries.len(), 5, "{listed}");
    for (entry, name) in entries.iter().zip([
        "fixture.bin",
        "data.bin",
        "kept-by-the-guard.sys",
        "first-name.bin",
        "readme.txt",
    ]) {
        assert!(entry.lines().next().unwrap().ends_with(name), "{listed}");
    }
    assert!(entries[0].starts_with(&id), "{listed}");

    // And they are there for the next service that is given the
    // folder.
    drop(service);
    let service = serving(
        Server::new(
            scanner_with(&fixture.database),
            Config::default(),
            Box::new(|_| {}),
        )
        .keeping_state_in(state.path())
        .measuring_room_with(disk),
    );
    let again = stdout_of(warden().args([
        "service",
        "quarantine",
        "list",
        "--endpoint",
        &service.at.name,
    ]));
    assert_eq!(again, listed);
}

#[test]
fn a_service_that_keeps_nothing_keeps_no_quarantine_and_the_command_says_so() {
    let fixture = fixture();
    let service = service(&fixture.database);
    let kept = fixture.tree.join("readme.txt");
    for words in [&["list"][..], &["info", "abc"][..]] {
        let output = warden()
            .args(["service", "quarantine"])
            .args(words)
            .args(["--endpoint", &service.at.name])
            .assert()
            .code(2)
            .stdout("")
            .get_output()
            .clone();
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(
            said.contains("keeps no state, and so no quarantine"),
            "{said}"
        );
    }
    warden()
        .args([
            "service",
            "quarantine",
            "add",
            "--endpoint",
            &service.at.name,
        ])
        .arg(&kept)
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicates::str::contains(
            "keeps no state, and so no quarantine",
        ));
    assert!(kept.exists());
}

#[test]
fn a_quarantine_from_the_other_end_cannot_rewrite_the_terminal() {
    use warden_ipc::{Identity, Quarantined, Taken};

    let entry = |number: u64, told_all: bool| Quarantined {
        entry: format!("{number:016x}{ESCAPE}"),
        path: format!(
            "C:\\Users\\me\\Downloads\\setup{ESCAPE}.exe{}",
            "p".repeat(20_000)
        ),
        taken: format!("2026-12-26T09:00:00Z{ESCAPE}"),
        size: u64::MAX,
        sha256: format!("{}{ESCAPE}", "ab".repeat(32)),
        note: Some(format!("found by a scan{ESCAPE}{}", "r".repeat(20_000))),
        cut_off: true,
        back_cut_off: true,
        other_names: u64::MAX,
        asked_by: told_all.then(|| Identity {
            user: format!("S-1-5-21{ESCAPE}"),
            administrator: true,
        }),
        place: told_all.then(|| format!("D:\\Elsewhere{ESCAPE}{}", "e".repeat(20_000))),
        notes: vec![
            format!("its file system keeps no owner{ESCAPE}"),
            "n".repeat(20_000),
        ],
    };

    // The list, in two parts, with a note of the service's about the
    // quarantine itself.
    let listed = entry;
    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![
            ServerMessage::QuarantinePart {
                id,
                entries: vec![listed(1, true)],
            },
            ServerMessage::QuarantinePart {
                id,
                entries: vec![listed(2, false)],
            },
            ServerMessage::QuarantineList {
                id,
                entries: 2,
                notes: vec![
                    format!("entry 3 cannot be shown{ESCAPE}"),
                    "s".repeat(20_000),
                ],
            },
        ]
    });
    let said = stdout_of(warden().args(["service", "quarantine", "list", "--endpoint", &at.name]));
    serving.join().unwrap();
    for expected in [
        "0000000000000001",
        "  C:\\Users\\me\\Downloads\\setup",
        "  taken      2026-12-26T09:00:00Z",
        " (18,446,744,073,709,551,615 bytes)",
        "  was at     D:\\Elsewhere",
        "  asked by   S-1-5-21",
        ", with administrator rights\n",
        "  reason     found by a scan",
        "  names      18446744073709551615 other names led to its content when it was taken\n",
        "  note       its file system keeps no owner",
        "\n\n0000000000000002",
        "Note: entry 3 cannot be shown",
    ] {
        assert!(said.contains(expected), "{expected:?} is missing in {said}");
    }
    assert_eq!(said.matches("  asked by   ").count(), 1, "{said}");
    assert!(!said.contains('\u{1b}'), "{said:?}");
    // Two entries with four texts without an end each, one of them
    // told where the file was, and a note without one: each is cut.
    assert!(said.len() < 60_000, "{} bytes", said.len());

    // One entry, and a taking with the names that still lead to the
    // content.
    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![ServerMessage::QuarantineInfo {
            id,
            entry: entry(4, true),
        }]
    });
    let said = stdout_of(warden().args([
        "service",
        "quarantine",
        "info",
        "0000",
        "--endpoint",
        &at.name,
    ]));
    serving.join().unwrap();
    assert!(said.starts_with("0000000000000004"), "{said}");
    assert!(!said.contains('\u{1b}'), "{said:?}");
    assert!(said.len() < 30_000, "{} bytes", said.len());

    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![ServerMessage::Quarantined {
            id,
            taken: Taken {
                entry: entry(5, true),
                names: vec![
                    format!("C:\\Users\\me\\another-name{ESCAPE}.exe"),
                    "o".repeat(20_000),
                ],
            },
        }]
    });
    let file = tempfile::NamedTempFile::new().unwrap();
    let output = warden()
        .args(["service", "quarantine", "add", "--endpoint", &at.name])
        .arg(file.path())
        .assert()
        .code(4)
        .get_output()
        .clone();
    serving.join().unwrap();
    let said = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "Quarantined  C:\\Users\\me\\Downloads\\setup",
        "  entry      0000000000000005",
        "  still      the content is on the disk under 18446744073709551615 other names: only \
         the name that was given is gone\n",
        "             C:\\Users\\me\\another-name",
    ] {
        assert!(said.contains(expected), "{expected:?} is missing in {said}");
    }
    assert!(!said.contains('\u{1b}'), "{said:?}");
    assert!(said.len() < 40_000, "{} bytes", said.len());
    // The stand-in took nothing: the file is where it was.
    assert!(file.path().exists());

    // And a refusal, with its code, in the stand-in's words.
    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![ServerMessage::Error {
            id,
            code: warden_ipc::ErrorCode::InUse,
            message: format!("a program uses it{ESCAPE}{}", "u".repeat(20_000)),
        }]
    });
    let output = warden()
        .args(["service", "quarantine", "add", "--endpoint", &at.name])
        .arg(file.path())
        .assert()
        .code(2)
        .stdout("")
        .get_output()
        .clone();
    serving.join().unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("a program uses it"), "{said}");
    assert!(
        said.ends_with(
            "End the program that uses the file, and ask again. The service does not stop \
             programs yet.\n"
        ),
        "{said}"
    );
    assert!(!said.contains('\u{1b}'), "{said:?}");
    assert!(said.len() < 10_000, "{} bytes", said.len());

    // A file that was put back, and an entry that was removed.
    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![ServerMessage::QuarantineRestored {
            id,
            back: warden_ipc::Returned {
                entry: format!("0000000000000006{ESCAPE}"),
                path: format!("D:\\Elsewhere{ESCAPE}\\setup.exe{}", "b".repeat(20_000)),
                replaced: true,
                notes: vec![
                    format!("its owner could not be set back{ESCAPE}"),
                    "n".repeat(20_000),
                ],
            },
        }]
    });
    let said = stdout_of(warden().args([
        "service",
        "quarantine",
        "restore",
        "0000",
        "--overwrite",
        "--endpoint",
        &at.name,
    ]));
    serving.join().unwrap();
    for expected in [
        "Restored     D:\\Elsewhere",
        "  entry      0000000000000006",
        ", which is gone from the quarantine\n",
        "  replaced   the file that was there\n",
        "  note       its owner could not be set back",
    ] {
        assert!(said.contains(expected), "{expected:?} is missing in {said}");
    }
    assert!(!said.contains('\u{1b}'), "{said:?}");
    assert!(said.len() < 20_000, "{} bytes", said.len());

    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![ServerMessage::QuarantineDeleted {
            id,
            entry: format!("0000000000000007{ESCAPE}"),
            notes: vec![format!("what it had left there was removed{ESCAPE}")],
        }]
    });
    let said = stdout_of(warden().args([
        "service",
        "quarantine",
        "delete",
        "0000",
        "--endpoint",
        &at.name,
    ]));
    serving.join().unwrap();
    assert!(
        said.starts_with("Removed      entry 0000000000000007"),
        "{said}"
    );
    assert!(
        said.contains(": its file cannot be brought back\n  note       what it had left there"),
        "{said}"
    );
    assert!(!said.contains('\u{1b}'), "{said:?}");

    // A refusal to put a file back, with its code, and what there is
    // to do about it.
    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![ServerMessage::Error {
            id,
            code: warden_ipc::ErrorCode::ALinkOnTheWay,
            message: format!("a link has the name{ESCAPE}{}", "l".repeat(20_000)),
        }]
    });
    let output = warden()
        .args([
            "service",
            "quarantine",
            "restore",
            "0000",
            "--endpoint",
            &at.name,
        ])
        .assert()
        .code(2)
        .stdout("")
        .get_output()
        .clone();
    serving.join().unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.starts_with("error: "), "{said}");
    assert!(said.contains("a link has the name"), "{said}");
    assert!(
        said.ends_with(
            "Somebody put a link where a folder of the file's place was. Look at where it \
             leads before anything else. --to puts the file in a folder of your choosing.\n"
        ),
        "{said}"
    );
    assert!(!said.contains('\u{1b}'), "{said:?}");
    assert!(said.len() < 10_000, "{} bytes", said.len());

    // And one for want of an administrator's rights, at a service that
    // is not the installed one: its own words are all there is to say.
    let (at, serving) = stand_in(honest_hello(), move |id| {
        vec![ServerMessage::Error {
            id,
            code: warden_ipc::ErrorCode::NeedsAdministrator,
            message: format!("this caller has none{ESCAPE}"),
        }]
    });
    let output = warden()
        .args([
            "service",
            "quarantine",
            "delete",
            "0000",
            "1111",
            "--endpoint",
            &at.name,
        ])
        .assert()
        .failure()
        .stdout("")
        .get_output()
        .clone();
    serving.join().unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("refuses: "), "{said}");
    assert!(said.contains("this caller has none"), "{said}");
    assert!(!said.contains('\u{1b}'), "{said:?}");
}

#[test]
fn a_file_is_put_back_and_an_entry_removed_through_the_command_line() {
    let fixture = fixture();
    let state = tempfile::tempdir().unwrap();
    // A service in a terminal: every caller is its owner, and may put
    // back and remove.
    let service = serving(
        Server::new(
            scanner_with(&fixture.database),
            Config::default(),
            Box::new(|_| {}),
        )
        .keeping_state_in(state.path())
        .measuring_room_with(Arc::new(Disk {
            full: std::sync::atomic::AtomicBool::new(false),
        })),
    );
    let at = &service.at.name;
    let ask = |words: &[&str]| {
        let mut command = warden();
        command
            .args(["service", "quarantine"])
            .args(words)
            .args(["--endpoint", at]);
        command
    };
    let both = |command: &mut Command, code: i32| {
        let output = command.assert().code(code).get_output().clone();
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let taken = |file: &Path| {
        let said = stdout_of(ask(&["add"]).arg(file));
        said.lines()
            .nth(1)
            .and_then(|line| line.strip_prefix("  entry      "))
            .unwrap_or_else(|| panic!("no entry in {said}"))
            .to_owned()
    };
    // As the system writes it: the service says where the file really
    // is.
    let tree = fixture.tree.canonicalize().unwrap();
    #[cfg(windows)]
    let tree = PathBuf::from(tree.to_str().unwrap().strip_prefix(r"\\?\").unwrap());
    let threat = tree.join("nested").join("fixture.bin");

    // Taken, and put back by the beginning of its identifier: the
    // command says where the file is, and that the entry is gone.
    let id = taken(&threat);
    assert!(!threat.exists());
    assert!(
        stdout_of(warden().args(["service", "status", "--endpoint", at]))
            .contains("\nQuarantine      1 entry that is yours to see\n")
    );
    let said = stdout_of(&mut ask(&["restore", &id[..6]]));
    assert_eq!(
        said,
        format!(
            "Restored     {}\n  entry      {id}, which is gone from the quarantine\n  Its \
             content is the one that was taken, and what was kept with it is back.\n",
            threat.display()
        )
    );
    assert_eq!(fs::read(&threat).unwrap(), THREAT);
    assert_eq!(
        stdout_of(&mut ask(&["list"])),
        "The service's quarantine has no entry that is yours to see.\n"
    );
    assert!(
        stdout_of(warden().args(["service", "status", "--endpoint", at]))
            .contains("\nQuarantine      no entry that is yours to see\n")
    );

    // Taken again. Something has the name meanwhile: refused, with
    // what there is to do about it, and the entry stays.
    let id = taken(&threat);
    fs::write(&threat, b"another file").unwrap();
    let (out, err) = both(&mut ask(&["restore", &id]), 2);
    assert_eq!(out, "");
    assert!(err.starts_with("error: "), "{err}");
    assert!(err.contains("a file is at"), "{err}");
    assert!(
        err.ends_with(
            "--overwrite replaces a file that is there. --to puts this one elsewhere. A folder \
             or a link is never replaced.\n"
        ),
        "{err}"
    );
    assert_eq!(fs::read(&threat).unwrap(), b"another file");

    // To another place, named from where the command runs, as JSON.
    let elsewhere = tree.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let json = stdout_of(
        ask(&[
            "restore",
            &id,
            "--json",
            "--to",
            "elsewhere/../elsewhere/back.bin",
        ])
        .current_dir(&tree),
    );
    let back: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(back["entry"], id.as_str());
    assert_eq!(back["path"], elsewhere.join("back.bin").to_str().unwrap());
    assert!(back.get("replaced").is_none(), "{json}");
    assert_eq!(fs::read(elsewhere.join("back.bin")).unwrap(), THREAT);

    // In the place of the file that is there, with the word.
    fs::remove_file(&threat).unwrap();
    fs::write(&threat, THREAT).unwrap();
    let id = taken(&threat);
    fs::write(&threat, b"another file").unwrap();
    let said = stdout_of(&mut ask(&["restore", &id, "--overwrite"]));
    assert!(
        said.contains("\n  replaced   the file that was there\n"),
        "{said}"
    );
    assert_eq!(fs::read(&threat).unwrap(), THREAT);

    // Removed for good: two entries in one command, and one that is
    // not there, which is an error and does not keep the others.
    let first = taken(&threat);
    let second = taken(&elsewhere.join("back.bin"));
    let (out, err) = both(
        &mut ask(&["delete", &first[..8], "0123456789abcdef", &second]),
        2,
    );
    assert_eq!(
        out,
        format!(
            "Removed      entry {first}: its file cannot be brought back\nRemoved      entry \
             {second}: its file cannot be brought back\n"
        )
    );
    assert_eq!(
        err,
        "error: there is no quarantine entry 0123456789abcdef\n"
    );
    assert!(!threat.exists() && !elsewhere.join("back.bin").exists());
    assert_eq!(
        stdout_of(&mut ask(&["list"])),
        "The service's quarantine has no entry that is yours to see.\n"
    );
    // The same as JSON, for one that is there and gone after.
    fs::write(&threat, THREAT).unwrap();
    let id = taken(&threat);
    let removed: Value =
        serde_json::from_str(&stdout_of(&mut ask(&["delete", &id, "--json"]))).unwrap();
    assert_eq!(removed, json!([{ "entry": id, "notes": [] }]));
}

/// A program that has the endpoint and is not the service: it answers
/// `hello`, and then sends whatever `answer` makes of the next request.
fn stand_in(
    hello: ServerMessage,
    answer: impl Fn(u64) -> Vec<ServerMessage> + Send + 'static,
) -> (At, JoinHandle<()>) {
    let at = unused_endpoint();
    let listener = Listener::bind(&at.endpoint).unwrap();
    let serving = thread::spawn(move || {
        let mut connection = Connection::new(listener.accept().unwrap());
        assert!(matches!(
            connection.receive::<ClientMessage>().unwrap(),
            ClientMessage::Hello { .. }
        ));
        connection.send(&hello).unwrap();
        let id = match connection.receive::<ClientMessage>() {
            Ok(
                ClientMessage::Scan { id, .. }
                | ClientMessage::Status { id }
                | ClientMessage::Settings { id }
                | ClientMessage::Set { id, .. }
                | ClientMessage::Changes { id, .. }
                | ClientMessage::History { id, .. }
                | ClientMessage::Exclusions { id }
                | ClientMessage::Exclude { id, .. }
                | ClientMessage::Include { id, .. }
                | ClientMessage::Schedules { id }
                | ClientMessage::Schedule { id, .. }
                | ClientMessage::Unschedule { id, .. }
                | ClientMessage::QuarantineAdd { id, .. }
                | ClientMessage::QuarantineList { id }
                | ClientMessage::QuarantineInfo { id, .. }
                | ClientMessage::QuarantineRestore { id, .. }
                | ClientMessage::QuarantineDelete { id, .. },
            ) => id,
            // The caller did not like the `hello` and has hung up.
            Err(error) if error.is_closed() => return,
            other => panic!("{other:?}"),
        };
        for message in answer(id) {
            connection.send(&message).unwrap();
        }
        // Until the caller has read it all and gone.
        let _ = connection.receive::<ClientMessage>();
    });
    (at, serving)
}

fn honest_hello() -> ServerMessage {
    ServerMessage::Hello {
        protocol: PROTOCOL,
        service: "0.1.0".to_owned(),
        engine: "0.1.0".to_owned(),
    }
}

/// Text that would clear a terminal and move the cursor if it were
/// printed as it is.
const ESCAPE: &str = "\u{1b}[2J\u{1b}[H";

#[test]
fn text_from_the_other_end_cannot_rewrite_the_terminal() {
    let fixture = fixture();
    // A report with the escape in every place that takes text, and with
    // counts that do not fit its lists.
    let hostile = move |id| {
        let finding = json!({
            "detector": format!("hash{ESCAPE}"), "name": format!("Name{ESCAPE}"),
            "category": "malware", "confidence": "definitive",
            "reasons": [format!("because{ESCAPE}")],
            "member": {"path": [format!("inner{ESCAPE}")], "size": 1, "sha256": format!("ab{ESCAPE}")}
        });
        let entry = json!({
            "path": format!("/x{ESCAPE}"), "size": 1, "sha256": format!("00{ESCAPE}"),
            "verdict": "malicious", "findings": [finding]
        });
        let report = json!({
            "schema": 9, "engine_version": format!("9.9{ESCAPE}"),
            "started_at": "2026-12-17T10:00:00Z", "finished_at": "2026-12-17T10:00:01Z",
            "duration_ms": 1000, "cancelled": false, "roots": [format!("/x{ESCAPE}")],
            "threads": 1,
            "detectors": [{"id": format!("hash{ESCAPE}"), "details": {format!("k{ESCAPE}"): format!("v{ESCAPE}")}}],
            "stats": {
                "files_scanned": 1, "bytes_scanned": 1, "detections": 1, "files_recorded": 1,
                "trust_checks": 0, "files_trusted": 0, "files_skipped": 1, "folders_skipped": 0,
                "skipped_by_reason": {}, "links_not_followed": 0, "excluded": 0,
                "files_partially_scanned": 1, "partial_by_reason": {},
                "archives_unpacked": 0, "archive_members_scanned": 0, "archive_member_bytes": 0,
                "files_per_second": 1e308, "megabytes_per_second": 1e308
            },
            "detections": [entry.clone()],
            // More on record than the count says.
            "recorded": vec![entry; 30],
            "recorded_truncated": false,
            "skipped": [{"path": format!("/s{ESCAPE}"), "folder": false, "reason": "read_error", "detail": format!("d{ESCAPE}")}],
            "skipped_truncated": false,
            "partially_scanned": [{"path": format!("/p{ESCAPE}"), "reason": "too_large", "detail": format!("d{ESCAPE}")}],
            "partially_scanned_truncated": false
        });
        vec![
            ServerMessage::Accepted { id, job: 1 },
            ServerMessage::Finished {
                id,
                report,
                omitted: 3,
                list_resting: 0,
                list_taken_out: 0,
            },
        ]
    };
    let (at, serving) = stand_in(honest_hello(), hostile);
    let output = warden()
        .args(["service", "scan", "--show-skipped", "--endpoint", &at.name])
        .arg(&fixture.clean)
        .assert()
        .code(1)
        .get_output()
        .clone();
    serving.join().unwrap();
    let printed = String::from_utf8(output.stdout).unwrap();
    let remarked = String::from_utf8(output.stderr).unwrap();
    // It was all printed, and none of it as it came.
    for expected in [
        "Warden 9.9",
        "MALICIOUS   Name",
        "because",
        "inner",
        "/s",
        "/p",
    ] {
        assert!(
            printed.contains(expected),
            "{expected:?} is missing in {printed}"
        );
    }
    assert!(!printed.contains('\u{1b}'), "{printed:?}");
    assert!(!remarked.contains('\u{1b}'), "{remarked:?}");
    assert!(remarked.contains("3 entries of the report"), "{remarked}");
}

#[test]
fn an_error_from_the_other_end_cannot_rewrite_the_terminal_either() {
    let fixture = fixture();
    let (at, serving) = stand_in(honest_hello(), |id| {
        vec![ServerMessage::Error {
            id,
            code: warden_ipc::ErrorCode::Internal,
            message: format!("it broke{ESCAPE}"),
        }]
    });
    let output = warden()
        .args(["service", "scan", "--endpoint", &at.name])
        .arg(&fixture.clean)
        .assert()
        .code(2)
        .stdout("")
        .get_output()
        .clone();
    serving.join().unwrap();
    let remarked = String::from_utf8(output.stderr).unwrap();
    assert!(remarked.contains("it broke"), "{remarked}");
    assert!(!remarked.contains('\u{1b}'), "{remarked:?}");

    // And what it says about itself.
    let (at, serving) = stand_in(
        ServerMessage::Hello {
            protocol: PROTOCOL,
            service: format!("1.0{ESCAPE}"),
            engine: format!("2.0{ESCAPE}"),
        },
        |id| {
            vec![ServerMessage::Status {
                id,
                status: warden_ipc::Status {
                    service: format!("1.0{ESCAPE}"),
                    engine: format!("2.0{ESCAPE}"),
                    uptime_seconds: u64::MAX,
                    jobs: vec![u64::MAX],
                    scans_finished: u64::MAX,
                    runs_with: Some(json!({
                        "detectors": [{"id": format!("hash{ESCAPE}"), "details": {
                            "builtin_signatures": 1, "database_digest": format!("ab{ESCAPE}")
                        }}],
                        "trust_check": null,
                    })),
                    settings: None,
                    exclusions: Some(u64::MAX),
                    exclusions_resting: Some(u64::MAX),
                    exclusions_open: Some(u64::MAX),
                    quarantine_entries: Some(u64::MAX),
                    quarantine_marked: Some(u64::MAX),
                    schedules: Some(u64::MAX),
                    scheduled: vec![warden_ipc::ScheduleRuns {
                        id: u64::MAX,
                        runs: warden_ipc::Runs {
                            served: format!("2026-12-24 03:00{ESCAPE}"),
                            running: false,
                            last: Some(warden_ipc::LastRun {
                                started: format!("2026-12-24T03:00:00Z{ESCAPE}"),
                                ended: Some(format!("2026-12-24T04:00:00Z{ESCAPE}")),
                                how: Some(warden_ipc::RunEnd::Finished),
                                not_scanned: u64::MAX,
                                nothing_scanned: false,
                            }),
                            all_scanned: None,
                            rests_until: None,
                        },
                    }],
                    notes: vec![format!("the settings{ESCAPE} were put aside")],
                    caller: Some(warden_ipc::Identity {
                        user: format!("S-1-5-21{ESCAPE}"),
                        administrator: true,
                    }),
                },
            }]
        },
    );
    let said = stdout_of(warden().args(["service", "status", "--endpoint", &at.name]));
    serving.join().unwrap();
    assert!(said.contains("Warden service 1.0"), "{said}");
    assert!(
        said.contains("Calling as      S-1-5-21") && said.contains(", with administrator rights"),
        "{said}"
    );
    // How the scans of a schedule have gone, a line for each schedule.
    assert!(
        said.contains("                Number 18446744073709551615: Its last scan started 2026-12-24T03:00:00Z")
            && said.contains(
                " That scan did not scan 18,446,744,073,709,551,615 places that the schedule \
                 names. No scan has scanned all that the schedule names yet.\n"
            ),
        "{said}"
    );
    assert!(!said.contains('\u{1b}'), "{said:?}");
}

#[test]
fn a_report_of_another_layout_is_not_read_as_if_it_were_this_one() {
    let fixture = fixture();
    let (at, serving) = stand_in(honest_hello(), |id| {
        vec![ServerMessage::Finished {
            id,
            report: json!({"schema": 99, "detections": []}),
            omitted: 0,
            list_resting: 0,
            list_taken_out: 0,
        }]
    });
    warden()
        .args(["service", "scan", "--endpoint", &at.name])
        .arg(&fixture.clean)
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicates::str::contains("layout 99"));
    serving.join().unwrap();
}

#[test]
fn a_service_of_another_protocol_is_an_error_and_no_scan() {
    let fixture = fixture();
    let (at, serving) = stand_in(
        ServerMessage::Refused {
            message: "this service speaks protocol 7".to_owned(),
            protocols: vec![7],
        },
        |_| Vec::new(),
    );
    warden()
        .args(["service", "scan", "--endpoint", &at.name])
        .arg(&fixture.clean)
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicates::str::contains("protocol"));
    serving.join().unwrap();
}

/// Ctrl-C, where a test can send it: a signal to the program, on systems
/// that have signals.
#[cfg(unix)]
mod ctrl_c {
    use std::process::{Command as Process, Stdio};
    use std::time::Duration;

    use super::*;

    /// A detector that finds nothing and takes its time over every file.
    struct Slow;

    impl warden_engine::Detector for Slow {
        fn id(&self) -> &'static str {
            "slow"
        }

        fn session(&self) -> Box<dyn warden_engine::Session + '_> {
            Box::new(self)
        }
    }

    impl warden_engine::Session for &Slow {
        fn inspect(
            &mut self,
            _file: &warden_engine::FileView<'_>,
        ) -> Result<Vec<warden_engine::Finding>, warden_engine::DetectorError> {
            thread::sleep(Duration::from_millis(50));
            Ok(Vec::new())
        }
    }

    #[test]
    fn ctrl_c_cancels_the_scan_in_the_service_and_prints_what_there_is() {
        // Four hundred files at a twentieth of a second each, one after the
        // other: twenty seconds, if nobody stops it.
        let dir = tempfile::tempdir().unwrap();
        for number in 0..400 {
            fs::write(dir.path().join(format!("{number:04}.txt")), "nothing").unwrap();
        }
        let scanner = Scanner::builder()
            .detector(warden_engine::HashDetector::new())
            .detector(Slow)
            .options(warden_engine::ScanOptions {
                threads: 1,
                ..warden_engine::ScanOptions::default()
            })
            .build();
        let service = service_with(scanner, Config::default());

        let child = Process::new(assert_cmd::cargo::cargo_bin!("warden"))
            .args(["service", "scan", "--endpoint", &service.at.name])
            .arg(dir.path())
            .env_remove("WARDEN_ENDPOINT")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Until the scan runs in the service.
        let started = std::time::Instant::now();
        while service.server.jobs().running().is_empty() {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "no scan started"
            );
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(300));

        // What Ctrl-C in the caller's terminal sends.
        let asked = std::time::Instant::now();
        let sent = Process::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        let output = child.wait_with_output().unwrap();
        let took = asked.elapsed();
        println!("the caller had its report {took:?} after Ctrl-C");
        assert!(took < Duration::from_secs(2), "{took:?}");

        let printed = String::from_utf8(output.stdout).unwrap();
        let remarked = String::from_utf8(output.stderr).unwrap();
        // Nothing was found in what it got through, so the scan is clean as
        // far as it went.
        assert_eq!(output.status.code(), Some(0), "{printed}{remarked}");
        assert!(remarked.contains("Cancelling."), "{remarked}");
        assert!(
            printed.contains("The scan was cancelled. These results are partial."),
            "{printed}"
        );
        // And it is over in the service, not only for the caller.
        assert!(
            service
                .server
                .jobs()
                .wait_until_idle(Duration::from_secs(5))
        );
        assert_eq!(service.server.jobs().finished(), 1);
    }
}
