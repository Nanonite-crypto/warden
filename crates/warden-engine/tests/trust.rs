//! Findings that yield to a trusted signature, and the check the engine
//! asks about one.
//!
//! The detectors and the check here are stand-ins. The detectors react to
//! marker strings, and the check goes by the file's name, so nothing in
//! this file is, or looks like, malware, and nothing is really signed.
//!
//! A real check does not go by a file's name. It is handed the file as
//! the scan read it, still open, and the last tests here show what
//! else it is handed: the file's path only where the scan went by that
//! path itself.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use warden_engine::{
    ByName, CancelToken, Confidence, Detector, DetectorError, FileView, Finding, NetworkUse,
    NoObserver, ScanReport, Scanner, Session, Sha256, ThreatCategory, TrustAnswer, TrustCheck,
    TrustCheckInfo, Verdict,
};
use zip::write::SimpleFileOptions;

const PUBLISHED: &[u8] = b"WARDEN-TEST-MATCHES-A-PUBLISHED-RULE";
const WEAK: &[u8] = b"WARDEN-TEST-MATCHES-A-WEAK-PUBLISHED-RULE";
const EXACT: &[u8] = b"WARDEN-TEST-IS-A-KNOWN-FILE";

fn contains(file: &FileView<'_>, marker: &[u8]) -> bool {
    file.content()
        .is_some_and(|content| content.windows(marker.len()).any(|window| window == marker))
}

/// Stands in for the rules of a bundle: its findings yield.
struct Published;

impl Detector for Published {
    fn id(&self) -> &'static str {
        "published"
    }

    fn needs_content(&self) -> bool {
        true
    }

    fn session(&self) -> Box<dyn Session + '_> {
        Box::new(self)
    }
}

impl Session for &Published {
    fn inspect(&mut self, file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        let mut findings = Vec::new();
        for (marker, name, confidence) in [
            (PUBLISHED, "Test.Published", Confidence::High),
            (WEAK, "Test.Weak", Confidence::Low),
        ] {
            if contains(file, marker) {
                findings.push(
                    Finding::new(
                        "published",
                        name,
                        ThreatCategory::Malware,
                        confidence,
                        vec!["contains a marker".to_owned()],
                    )
                    .yielding_to_trust(),
                );
            }
        }
        Ok(findings)
    }
}

/// Stands in for a hash match: its finding does not yield.
struct Exact;

impl Detector for Exact {
    fn id(&self) -> &'static str {
        "exact"
    }

    fn needs_content(&self) -> bool {
        true
    }

    fn session(&self) -> Box<dyn Session + '_> {
        Box::new(self)
    }
}

impl Session for &Exact {
    fn inspect(&mut self, file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        if !contains(file, EXACT) {
            return Ok(Vec::new());
        }
        Ok(vec![Finding::new(
            "exact",
            "Test.Exact",
            ThreatCategory::Malware,
            Confidence::Definitive,
            vec!["is the known file".to_owned()],
        )])
    }
}

/// What is read through a file that is open, from its start.
fn read_through(mut open: &fs::File) -> Vec<u8> {
    let mut content = Vec::new();
    open.seek(SeekFrom::Start(0)).unwrap();
    open.read_to_end(&mut content).unwrap();
    content
}

/// A check that trusts every file whose name starts with `signed-`, and
/// counts how often it was asked.
struct SignedByItsName {
    available: bool,
    asked: Arc<AtomicUsize>,
}

impl TrustCheck for SignedByItsName {
    fn describe(&self) -> TrustCheckInfo {
        TrustCheckInfo {
            available: self.available,
            trust_list: "00".repeat(32),
            publishers: 1,
            network: NetworkUse::Never,
        }
    }

    fn check(&self, open: &fs::File, sha256: &Sha256, by_name: ByName<'_>) -> TrustAnswer {
        self.asked.fetch_add(1, Ordering::SeqCst);
        // A scan that goes by paths, with the program's own rights: it
        // has no rights to hand over, and the file's path is the
        // check's to go by.
        let ByName::AsItself(path) = by_name else {
            panic!("handed {by_name:?}");
        };
        // The engine has to hand over the file that it scanned, and the
        // digest of what it read of it.
        let through_it = warden_engine::sha256(&read_through(open));
        assert_eq!(*sha256, through_it, "{}", path.display());
        let on_disk = warden_engine::sha256(&fs::read(path).unwrap());
        assert_eq!(*sha256, on_disk, "{}", path.display());
        let name = path.file_name().unwrap().to_string_lossy();
        if name.starts_with("signed-") {
            TrustAnswer::Trusted {
                publisher: "Example".to_owned(),
                route: "embedded".into(),
                detail: "signed for Example, found in the file itself".to_owned(),
            }
        } else {
            TrustAnswer::NotTrusted {
                reason: "no_signature".into(),
                detail: "no signature was found".to_owned(),
            }
        }
    }
}

struct Setup {
    scanner: Scanner,
    asked: Arc<AtomicUsize>,
}

impl Setup {
    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    fn scan(&self, root: &Path) -> ScanReport {
        self.scanner
            .scan(&[root.to_path_buf()], &mut NoObserver, &CancelToken::new())
            .unwrap()
    }
}

fn setup(available: bool) -> Setup {
    let asked = Arc::new(AtomicUsize::new(0));
    let scanner = Scanner::builder()
        .detector(Published)
        .detector(Exact)
        .trust(SignedByItsName {
            available,
            asked: Arc::clone(&asked),
        })
        .build();
    Setup { scanner, asked }
}

fn zip_of(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in members {
        writer
            .start_file(*name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn a_file_without_findings_is_never_asked_about() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("signed-notes.txt"), "nothing to see here").unwrap();
    fs::write(dir.path().join("signed-weak.bin"), WEAK).unwrap();
    fs::write(dir.path().join("known.bin"), EXACT).unwrap();

    let setup = setup(true);
    let report = setup.scan(dir.path());
    assert_eq!(report.stats.files_scanned, 3);
    assert_eq!(
        setup.asked(),
        0,
        "no finding, a finding that is only on record, and one that does not yield"
    );
    assert_eq!(report.stats.trust_checks, 0);
    assert_eq!(report.stats.detections, 1);
    assert!(report.detections[0].trust.is_none());
}

#[test]
fn a_published_rule_match_in_a_file_of_a_trusted_publisher_is_recorded_not_reported() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("signed-tool.bin"), PUBLISHED).unwrap();

    let setup = setup(true);
    let report = setup.scan(dir.path());
    assert_eq!(setup.asked(), 1);
    assert!(report.is_clean(), "{:?}", report.detections);
    assert_eq!(report.stats.files_recorded, 1);
    assert_eq!(report.stats.trust_checks, 1);
    assert_eq!(report.stats.files_trusted, 1);

    let recorded = &report.recorded[0];
    assert!(recorded.trust.as_ref().is_some_and(TrustAnswer::is_trusted));
    let finding = &recorded.findings[0];
    assert_eq!(finding.name, "Test.Published");
    assert_eq!(finding.confidence, Confidence::Low);
    assert!(finding.yields_to_trust);
    let last = finding.reasons.last().unwrap();
    assert!(
        last.ends_with("does not change the verdict: signed for Example, found in the file itself"),
        "{last}"
    );
}

#[test]
fn the_same_match_in_a_file_nobody_vouches_for_is_reported_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("tool.bin"), PUBLISHED).unwrap();

    let setup = setup(true);
    let report = setup.scan(dir.path());
    assert_eq!(setup.asked(), 1);
    assert_eq!(report.stats.detections, 1);
    assert_eq!(report.stats.trust_checks, 1);
    assert_eq!(report.stats.files_trusted, 0);

    let detection = &report.detections[0];
    assert_eq!(detection.verdict, Verdict::Malicious);
    assert_eq!(
        detection.trust,
        Some(TrustAnswer::NotTrusted {
            reason: "no_signature".into(),
            detail: "no signature was found".to_owned(),
        })
    );
    assert_eq!(
        detection.findings[0].reasons.last().map(String::as_str),
        Some(
            "No signature of a publisher on the trust list speaks for the file: no signature \
             was found"
        )
    );
}

#[test]
fn a_finding_that_does_not_yield_is_reported_whoever_signed_the_file() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("signed-both.bin"),
        [PUBLISHED, b" and ", EXACT].concat(),
    )
    .unwrap();

    let setup = setup(true);
    let report = setup.scan(dir.path());
    assert_eq!(setup.asked(), 1);
    assert_eq!(report.stats.detections, 1);
    assert_eq!(report.stats.files_trusted, 1);

    let detection = &report.detections[0];
    assert_eq!(detection.verdict, Verdict::Malicious);
    assert!(
        detection
            .trust
            .as_ref()
            .is_some_and(TrustAnswer::is_trusted)
    );
    assert_eq!(detection.findings[0].name, "Test.Published");
    assert_eq!(detection.findings[0].confidence, Confidence::Low);
    assert_eq!(detection.findings[1].name, "Test.Exact");
    assert_eq!(detection.findings[1].confidence, Confidence::Definitive);
    assert_eq!(detection.findings[1].reasons.len(), 1);
}

#[test]
fn a_file_inside_an_archive_is_never_asked_about_and_its_finding_counts() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("signed-archive.zip"),
        zip_of(&[("tool.bin", PUBLISHED)]),
    )
    .unwrap();

    let setup = setup(true);
    let report = setup.scan(dir.path());
    assert_eq!(report.stats.archive_members_scanned, 1);
    assert_eq!(setup.asked(), 0);
    assert_eq!(report.stats.detections, 1);
    let detection = &report.detections[0];
    assert!(detection.trust.is_none());
    let finding = &detection.findings[0];
    assert_eq!(finding.member.as_ref().unwrap().path, ["tool.bin"]);
    assert_eq!(finding.confidence, Confidence::High);
    assert_eq!(finding.reasons.len(), 1);
}

#[test]
fn the_archive_itself_can_be_asked_about_and_that_says_nothing_about_what_is_in_it() {
    // The marker is stored, not packed, so the rule matches the archive's
    // own bytes as well as the member.
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    writer.start_file("tool.bin", stored).unwrap();
    writer.write_all(PUBLISHED).unwrap();
    let archive = writer.finish().unwrap().into_inner();

    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("signed-archive.zip"), archive).unwrap();

    let setup = setup(true);
    let report = setup.scan(dir.path());
    assert_eq!(setup.asked(), 1);
    assert_eq!(report.stats.detections, 1);
    let detection = &report.detections[0];
    assert!(
        detection
            .trust
            .as_ref()
            .is_some_and(TrustAnswer::is_trusted)
    );
    assert_eq!(detection.findings.len(), 2);
    assert!(detection.findings[0].member.is_none());
    assert_eq!(detection.findings[0].confidence, Confidence::Low);
    assert!(detection.findings[1].member.is_some());
    assert_eq!(detection.findings[1].confidence, Confidence::High);
}

#[test]
fn bytes_in_memory_have_no_file_to_ask_about() {
    let setup = setup(true);
    let result = setup.scanner.scan_bytes(PUBLISHED);
    assert_eq!(setup.asked(), 0);
    assert_eq!(result.verdict, Verdict::Malicious);
    assert!(result.trust.is_none());
    assert_eq!(result.findings[0].reasons.len(), 1);
}

#[test]
fn a_check_that_cannot_work_here_is_described_and_never_asked() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("signed-tool.bin"), PUBLISHED).unwrap();

    let setup = setup(false);
    let report = setup.scan(dir.path());
    assert_eq!(setup.asked(), 0);
    assert_eq!(report.stats.detections, 1);
    assert_eq!(report.stats.trust_checks, 0);
    assert_eq!(report.detections[0].findings[0].reasons.len(), 1);
    let info = report.trust_check.as_ref().unwrap();
    assert!(!info.available);
}

#[test]
fn without_a_check_nothing_yields() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("signed-tool.bin"), PUBLISHED).unwrap();

    let scanner = Scanner::builder().detector(Published).build();
    let report = scanner
        .scan(
            &[dir.path().to_path_buf()],
            &mut NoObserver,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(report.stats.detections, 1);
    assert!(report.trust_check.is_none());
}

#[test]
fn the_report_says_what_was_asked_and_what_was_found() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("signed-tool.bin"), PUBLISHED).unwrap();
    fs::write(dir.path().join("tool.bin"), PUBLISHED).unwrap();
    fs::write(dir.path().join("known.bin"), EXACT).unwrap();

    let report = setup(true).scan(dir.path());
    let json: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();

    assert_eq!(json["schema"], 10);
    assert_eq!(json["trust_check"]["available"], true);
    assert_eq!(json["trust_check"]["publishers"], 1);
    assert_eq!(json["trust_check"]["trust_list"], "00".repeat(32));
    // And whom the check asks, in a word.
    assert_eq!(json["trust_check"]["network"], "never");
    assert_eq!(json["stats"]["trust_checks"], 2);
    assert_eq!(json["stats"]["files_trusted"], 1);

    let recorded = &json["recorded"][0];
    assert_eq!(recorded["trust"]["answer"], "trusted");
    assert_eq!(recorded["trust"]["publisher"], "Example");
    assert_eq!(recorded["trust"]["route"], "embedded");
    assert_eq!(recorded["findings"][0]["yields_to_trust"], true);
    assert_eq!(recorded["findings"][0]["confidence"], "low");

    let detections = json["detections"].as_array().unwrap();
    assert_eq!(detections.len(), 2);
    // Sorted by path: known.bin, then tool.bin.
    assert!(
        detections[0].get("trust").is_none(),
        "nobody was asked about a file whose finding does not yield"
    );
    assert!(
        detections[0]["findings"][0]
            .get("yields_to_trust")
            .is_none()
    );
    assert_eq!(detections[1]["trust"]["answer"], "not_trusted");
    assert_eq!(detections[1]["trust"]["reason"], "no_signature");
}

/// A check that vouches for every file, says of itself that it asks the
/// computers of its list, and counts how often it was asked.
struct VouchesForAll {
    asked: Arc<AtomicUsize>,
}

impl TrustCheck for VouchesForAll {
    fn describe(&self) -> TrustCheckInfo {
        TrustCheckInfo {
            available: true,
            trust_list: "11".repeat(32),
            publishers: 2,
            network: NetworkUse::ListedSigners,
        }
    }

    fn check(&self, _: &fs::File, _: &Sha256, _: ByName<'_>) -> TrustAnswer {
        self.asked.fetch_add(1, Ordering::SeqCst);
        TrustAnswer::Trusted {
            publisher: "Example".to_owned(),
            route: "embedded".into(),
            detail: "signed for Example, found in the file itself".to_owned(),
        }
    }
}

/// A program that keeps one scanner for a long time, as a service does,
/// can have a second way to ask about a signature beside the first:
/// the scanner's sibling with another check. Each scan goes one way
/// from its start to its end, and its report says which.
#[test]
fn a_scanner_with_another_check_shares_everything_but_the_check() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("tool.bin"), PUBLISHED).unwrap();
    fs::write(dir.path().join("known.bin"), EXACT).unwrap();

    let first = setup(true);
    let asked_of_the_other = Arc::new(AtomicUsize::new(0));
    let second = first.scanner.with_trust(VouchesForAll {
        asked: Arc::clone(&asked_of_the_other),
    });
    assert_eq!(second.options(), first.scanner.options());
    assert_eq!(
        serde_json::to_value(second.detectors()).unwrap(),
        serde_json::to_value(first.scanner.detectors()).unwrap()
    );

    // The scanner that was there goes on as it was: it asks its own
    // check, which vouches for neither file.
    let report = first.scan(dir.path());
    assert_eq!(first.asked(), 1);
    assert_eq!(asked_of_the_other.load(Ordering::SeqCst), 0);
    assert_eq!(report.stats.detections, 2);
    assert_eq!(report.stats.files_trusted, 0);
    let says = report.trust_check.as_ref().unwrap();
    assert_eq!(says.network, NetworkUse::Never);
    assert_eq!(says.publishers, 1);

    // Its sibling has the same detectors, so the same findings, and
    // asks the other check about them. The finding that yields is
    // vouched for; the one that does not yield is reported as before.
    let report = second
        .scan(
            &[dir.path().to_path_buf()],
            &mut NoObserver,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(
        first.asked(),
        1,
        "no scan of the sibling asks the first check"
    );
    assert_eq!(asked_of_the_other.load(Ordering::SeqCst), 1);
    assert_eq!(report.stats.detections, 1);
    assert_eq!(report.stats.files_trusted, 1);
    assert_eq!(report.detections[0].findings[0].name, "Test.Exact");
    let says = report.trust_check.as_ref().unwrap();
    assert_eq!(says.network, NetworkUse::ListedSigners);
    assert_eq!(says.publishers, 2);
    assert_eq!(says.trust_list, "11".repeat(32));

    // A check that cannot work on this system is described and never
    // asked, as one that a scanner is built with.
    let asked = Arc::new(AtomicUsize::new(0));
    let third = second.with_trust(SignedByItsName {
        available: false,
        asked: Arc::clone(&asked),
    });
    let report = third
        .scan(
            &[dir.path().to_path_buf()],
            &mut NoObserver,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    assert_eq!(asked_of_the_other.load(Ordering::SeqCst), 1);
    assert_eq!(report.stats.trust_checks, 0);
    assert_eq!(report.stats.detections, 2);
    assert!(!report.trust_check.as_ref().unwrap().available);
}

/// A report from before a check said whom it asks is read, and says
/// that it does not say: not that nobody was asked.
#[test]
fn a_description_from_before_the_word_for_the_network_does_not_say() {
    let as_it_was = serde_json::json!({
        "available": true,
        "trust_list": "00".repeat(32),
        "publishers": 2,
    });
    let old: TrustCheckInfo = serde_json::from_value(as_it_was.clone()).unwrap();
    assert_eq!(old.network, NetworkUse::NotSaid);
    // Written again, it is what it was: nothing is put into an old
    // report that it did not say.
    assert_eq!(serde_json::to_value(&old).unwrap(), as_it_was);
    // One that says it, says it again when it is read and written.
    let mut says = as_it_was;
    says["network"] = "listed_signers".into();
    let new: TrustCheckInfo = serde_json::from_value(says.clone()).unwrap();
    assert_eq!(new.network, NetworkUse::ListedSigners);
    assert_eq!(serde_json::to_value(&new).unwrap(), says);
    for (way, word) in [
        (NetworkUse::NotSaid, "not_said"),
        (NetworkUse::Never, "never"),
        (NetworkUse::ListedSigners, "listed_signers"),
        (NetworkUse::AsTheSystemSeesFit, "as_the_system_sees_fit"),
    ] {
        assert_eq!(serde_json::to_value(way).unwrap(), word);
    }
}

/// A check that vouches for nothing and notes what it was told about
/// names: the path that it may go by, if it may go by one. A path is
/// noted in the form for people, which on Windows is another one than
/// the form that a scan by paths works with.
#[derive(Clone, Default)]
struct NotesItsNames {
    handed: Arc<Mutex<Vec<Option<PathBuf>>>>,
}

impl TrustCheck for NotesItsNames {
    fn describe(&self) -> TrustCheckInfo {
        TrustCheckInfo {
            available: true,
            trust_list: "00".repeat(32),
            publishers: 0,
            network: NetworkUse::Never,
        }
    }

    fn check(&self, open: &fs::File, sha256: &Sha256, by_name: ByName<'_>) -> TrustAnswer {
        // Whichever way the scan came to the file, the check is handed
        // the file that was scanned.
        assert_eq!(warden_engine::sha256(&read_through(open)), *sha256);
        // None of these scans was handed rights.
        assert!(by_name.rights().is_none());
        self.handed.lock().unwrap().push(
            by_name
                .path()
                .map(|path| warden_path::shown(path).into_owned()),
        );
        TrustAnswer::NotTrusted {
            reason: "no_signature".into(),
            detail: "no signature was found".to_owned(),
        }
    }
}

/// The check is handed the file's path only where the file was opened
/// by that path. A file that is handed over open was come to by other
/// means, and what it is called is then a name for people and nothing
/// to go by: the check gets no path. Bytes in memory are no file, and
/// nobody is asked about them.
#[test]
fn the_check_is_handed_a_path_only_where_the_file_was_opened_by_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool.bin");
    fs::write(&path, PUBLISHED).unwrap();
    let check = NotesItsNames::default();
    let scanner = Scanner::builder()
        .detector(Published)
        .trust(check.clone())
        .build();
    let mut session = scanner.session();

    let by_its_path = session.scan_file(&path).unwrap();
    assert!(by_its_path.trust.is_some());
    let handed_over = session
        .scan_open(
            Path::new("what it is called"),
            fs::File::open(&path).unwrap(),
        )
        .unwrap();
    assert!(handed_over.trust.is_some());
    let in_memory = session.scan_bytes(PUBLISHED);
    assert_eq!(in_memory.verdict, Verdict::Malicious);
    assert!(in_memory.trust.is_none());

    assert_eq!(*check.handed.lock().unwrap(), [Some(path.clone()), None]);

    // And a whole scan that goes by paths hands over each file's path.
    check.handed.lock().unwrap().clear();
    let report = scanner
        .scan(
            &[dir.path().to_path_buf()],
            &mut NoObserver,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(report.stats.trust_checks, 1);
    assert_eq!(*check.handed.lock().unwrap(), [Some(path)]);
}
