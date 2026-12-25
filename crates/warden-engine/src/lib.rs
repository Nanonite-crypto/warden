//! Warden scan engine.
//!
//! The engine is a plain library: no user interface, no service code and no
//! operating-system specifics beyond a few file-opening hints. Everything
//! else in Warden (the command-line tool, and later the Windows service and
//! the desktop app) is a client of this crate.
//!
//! # How a scan works
//!
//! 1. A walker thread enumerates the scan roots and queues every regular
//!    file. Symbolic links and junctions are not followed, and files that
//!    only exist in the cloud are not downloaded.
//! 2. Worker threads read each file exactly once, computing its SHA-256 on
//!    the way, and hand a [`FileView`] to every [`Detector`].
//! 3. Detectors report [`Finding`]s: what they saw and why it matters.
//! 4. A [`VerdictPolicy`] turns the findings for a file into a [`Verdict`].
//!    Detection and decision are separate on purpose, so that a new detector
//!    never has to know what the product does about a finding. The policy
//!    is also where layers meet: a finding that is too weak to count by
//!    itself counts when another layer has a sign about the same file. And
//!    it is where a signature comes in: the match of a published rule is
//!    recorded and not reported when a [`TrustCheck`] says that a trusted
//!    publisher signed the file.
//! 5. The calling thread collects the results into a [`ScanReport`]. Files
//!    that could not be read are listed with a reason, never silently
//!    dropped.
//!
//! There are two scans. [`Scanner::scan`] is for a program that its user
//! runs: it finds its files by their paths, with the program's own
//! rights, and where another program holds a folder or a file it waits,
//! as any program does. A scan that must not be led elsewhere between a
//! listing and an opening, or that must not be kept waiting by another
//! program, walks on what is open: [`Scanner::scan_open_folders_as`],
//! and see [`tree`]. That is the scan of a service, and two things are
//! its alone:
//!
//! - A program that scans for somebody with fewer rights than its own
//!   hands the scan that somebody's [`Rights`], and every folder is then
//!   listed and every file opened with those: see [`rights`].
//! - It can be told to leave folders out by where they really are, which
//!   a path does not say: see [`places`] for what it asks the system and
//!   when.
//!
//! # Example
//!
//! ```
//! use warden_engine::{CancelToken, HashDetector, NoObserver, Scanner, Verdict, eicar};
//!
//! let scanner = Scanner::builder().detector(HashDetector::new()).build();
//!
//! // The EICAR test file is a harmless 68-byte string that every antivirus
//! // product agrees to detect. Warden ships a built-in signature for it.
//! let result = scanner.scan_bytes(&eicar::test_file());
//! assert_eq!(result.verdict, Verdict::Malicious);
//! assert_eq!(result.findings[0].name, eicar::DETECTION_NAME);
//!
//! // Scanning a directory tree works the same way.
//! let dir = tempfile::tempdir()?;
//! std::fs::write(dir.path().join("notes.txt"), "nothing to see here")?;
//! let report = scanner.scan(&[dir.path().to_path_buf()], &mut NoObserver, &CancelToken::new())?;
//! assert_eq!(report.stats.files_scanned, 1);
//! assert!(report.is_clean());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod archive;
mod cancel;
mod detector;
pub mod eicar;
mod error;
mod file;
mod finding;
mod hash_detector;
mod observer;
mod options;
mod paths;
pub mod places;
mod report;
pub mod rights;
mod scanner;
mod session;
pub mod text;
pub mod tree;
mod trust;
mod verdict;

pub use cancel::CancelToken;
pub use detector::{Detector, DetectorError, DetectorInfo, FileView, InfoValue, Session};
pub use error::ScanError;
pub use finding::{Confidence, Counts, Finding, Member, ThreatCategory, Verdict};
pub use hash_detector::HashDetector;
pub use observer::{NoObserver, Progress, ScanObserver};
pub use options::{ArchiveOptions, ScanOptions};
pub use places::{LeaveOut, Place, Places};
pub use report::{
    Detection, LeftOut, Partial, PartialReason, PartialScan, Recorded, ScanReport, ScanStats,
    SkipReason, Skipped,
};
pub use rights::{Rights, Whose};
pub use scanner::{SECOND_TRY_AFTER, Scanner, ScannerBuilder, Start};
pub use session::{FileResult, ScanSession};
pub use tree::{Entry, Kind, Listing, Tree, Unopened};
pub use trust::{ByName, NetworkUse, TrustAnswer, TrustCheck, TrustCheckInfo};
pub use verdict::VerdictPolicy;

/// A SHA-256 digest.
pub type Sha256 = [u8; 32];

/// A short fixed name in a report: a detector's, a reason's, a route's.
///
/// In a report that the engine writes it is a name from the program
/// itself and costs nothing. In a report that was read back, from the
/// service or from a file, it is text that the report owns. Either way it
/// compares with a plain `&str`.
pub type Name = std::borrow::Cow<'static, str>;

/// Version of the engine crate, as recorded in every report.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version of the JSON report layout. Bumped on incompatible changes.
///
/// Version 2 added archive members to findings and replaced the separate
/// lists of oversized files and detector failures with one list of partially
/// scanned files.
///
/// Version 3 added `counts` to the findings that do not count by
/// themselves, and the list of files that kept a clean verdict with
/// findings on record.
///
/// Version 4 tells folders from files among what could not be scanned.
/// `files_skipped` used to count both and counts files only now; the
/// folders are in `folders_skipped`, and every entry of `skipped` says
/// which of the two it is.
///
/// Version 5 adds the check of who signed a file. A finding says whether
/// it yields to a trusted signature (`yields_to_trust`), a file says what
/// the check found if it was asked (`trust`), the counters say how often
/// it was asked and how often a trusted publisher had signed
/// (`trust_checks`, `files_trusted`), and `trust_check` names the list of
/// publishers. A file that an older report lists as a detection can be
/// among the recorded files of a newer one for that reason.
///
/// Version 6 says whether archives were unpacked at all (`archives`). A
/// scan that was told not to look inside them used to say nothing about
/// it, and its report read like that of a scan that had looked.
///
/// Version 7 adds what a scan left out because of where it really is:
/// the list `left_out`, with `left_out_truncated`, the counters
/// `folders_left_out`, `files_left_out`, `scanned_with_more_names` and
/// `places_not_told`, and `place_not_told_because`. A report of a
/// version before it has none of them and is read as one of a scan that
/// left nothing out, which is what every scan before it was.
///
/// Version 8 has two more reasons for what was not scanned, both of a
/// scan that walks on what is open. `too_deep` is a folder that lies
/// deeper below where the scan started than such a scan goes.
/// `held_back` is a file that another program held back at two tries.
///
/// Version 9 has one more: `too_large_to_read` is a file of more bytes
/// than a scan reads of one file, of which nothing was checked. Until
/// then a scan read every file to its end, whatever its size. The
/// word is not `too_large`, which a file that was scanned in part has
/// had since the first layout: of that one the hash was checked.
///
/// Version 10 says whom the check of who signed a file asks over the
/// network (`trust_check.network`): nobody, the computers that the
/// trust list names for a publisher, or whomever the system sees fit. A
/// report of a version before it does not say, and is read as one that
/// does not say.
pub const REPORT_SCHEMA: u32 = 10;

/// Computes the SHA-256 of a byte slice.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Sha256 {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// Computes the SHA-256 of everything a reader yields, in constant memory.
///
/// This is the same routine the scan pipeline uses for files it does not
/// buffer, so a hash printed by a tool built on it always agrees with a scan.
///
/// # Errors
///
/// Returns the first error the reader reports.
pub fn sha256_reader(reader: &mut impl std::io::Read) -> std::io::Result<Sha256> {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    let mut chunk = vec![0u8; session::STREAM_CHUNK_BYTES];
    // Nothing stops it and nothing bounds it, so it gets to the end.
    session::hash_stream(reader, &mut hasher, &mut chunk, u64::MAX, &|| false, &|| {})?;
    Ok(hasher.finalize().into())
}
