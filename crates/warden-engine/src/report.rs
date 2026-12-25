use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

use crate::Name;
use crate::detector::DetectorInfo;
use crate::finding::{Finding, Verdict};
use crate::trust::{TrustAnswer, TrustCheckInfo};

/// Why a file was not scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// The operating system refused access.
    AccessDenied,
    /// Another program holds the file open exclusively.
    InUse,
    /// The file disappeared between being listed and being opened.
    NotFound,
    /// Not a regular file: a device, pipe, socket or similar.
    SpecialFile,
    /// A cloud placeholder whose content is not on this disk.
    CloudPlaceholder,
    /// The file could be opened but reading it failed.
    ReadError,
    /// A directory could not be listed.
    WalkError,
    /// A folder that lies deeper below where the scan started than the
    /// scan goes. What is in it was neither scanned nor counted. Only a
    /// scan that walks on what is open has such a bound: every level
    /// that it is in is an open folder.
    TooDeep,
    /// Another program held the file back, at the first try and again
    /// when everything else had been read, and the scan does not wait
    /// for a program that holds a file: how long that would be is the
    /// holder's to decide. Only a scan that walks on what is open says
    /// so; a scan by paths waits for such a file where it opens it.
    HeldBack,
    /// Larger than a scan reads: more bytes than the scan's bound for
    /// one file, by what the system says of it or by what came from it.
    /// Nothing of it was checked. This is another word than the one
    /// for a file that was scanned in part because it is larger than
    /// the limit for content ([`PartialReason::TooLarge`]): of that
    /// one the hash was checked, of this one nothing.
    TooLargeToRead,
    /// Not about the file: a bug in Warden, where a detector panicked
    /// on it, or rights that the scan was to open it with and could not
    /// take on.
    InternalError,
}

impl SkipReason {
    /// Stable lowercase identifier, as used in JSON reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccessDenied => "access_denied",
            Self::InUse => "in_use",
            Self::NotFound => "not_found",
            Self::SpecialFile => "special_file",
            Self::CloudPlaceholder => "cloud_placeholder",
            Self::ReadError => "read_error",
            Self::WalkError => "walk_error",
            Self::TooDeep => "too_deep",
            Self::HeldBack => "held_back",
            Self::TooLargeToRead => "too_large_to_read",
            Self::InternalError => "internal_error",
        }
    }
}

/// Why part of a file was not examined.
///
/// A file in this state was read and checked as far as possible; what the
/// reason names is the part that was not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartialReason {
    /// Larger than the content limit: checked by hash, but detectors that
    /// read content did not run and archives were not unpacked.
    TooLarge,
    /// A detector failed on the file or on one of its members.
    DetectorError,
    /// A detector ran out of time on the file or on one of its members.
    Timeout,
    /// An archive holds password-protected members, which cannot be read.
    EncryptedArchive,
    /// An unpacking limit was reached: nesting depth, member count,
    /// unpacked size or compression ratio.
    ArchiveLimit,
    /// The file is an archive that could not be read in full.
    DamagedArchive,
    /// An archive member is packed with a method Warden cannot unpack.
    UnsupportedCompression,
}

impl PartialReason {
    /// Stable lowercase identifier, as used in JSON reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::DetectorError => "detector_error",
            Self::Timeout => "timeout",
            Self::EncryptedArchive => "encrypted_archive",
            Self::ArchiveLimit => "archive_limit",
            Self::DamagedArchive => "damaged_archive",
            Self::UnsupportedCompression => "unsupported_compression",
        }
    }
}

/// One reason a file was scanned only in part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Partial {
    /// What kept the scan from being complete.
    pub reason: PartialReason,
    /// The specifics, written for a person.
    pub detail: String,
}

/// A file that was scanned only in part, as listed in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialScan {
    /// The file.
    #[serde(serialize_with = "lossy_path", deserialize_with = "path_from_text")]
    pub path: PathBuf,
    /// What kept the scan from being complete.
    pub reason: PartialReason,
    /// The specifics, written for a person.
    pub detail: String,
}

/// A file or folder that could not be scanned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    /// The path that was skipped.
    #[serde(serialize_with = "lossy_path", deserialize_with = "path_from_text")]
    pub path: PathBuf,
    /// Whether this is a folder. A folder that could not be opened hides
    /// what is in it: none of that was scanned, and none of it is counted
    /// anywhere, so one such entry can stand for any number of files.
    pub folder: bool,
    /// Why it was skipped.
    pub reason: SkipReason,
    /// The underlying error message, when there is one.
    pub detail: String,
}

/// A file or a folder that the scan left out, because it lies in a
/// folder that the scan was told to leave out: see
/// [`places`](crate::places).
///
/// It is named as the scan reached it, which is not what it was left
/// out for: that was the place where it really is, and which of the
/// folders to leave out that place lies in is not said here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    /// The path that was left out, as the scan reached it.
    #[serde(serialize_with = "lossy_path", deserialize_with = "path_from_text")]
    pub path: PathBuf,
    /// Whether this is a folder. A folder that was left out was not
    /// listed: nothing says how many files are in it, and one such
    /// entry can stand for any number of them.
    pub folder: bool,
    /// Whether this is one of the paths that the scan was given, and
    /// not something found below one.
    pub root: bool,
}

/// A file whose verdict is not clean.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    /// Where the file is.
    #[serde(serialize_with = "lossy_path", deserialize_with = "path_from_text")]
    pub path: PathBuf,
    /// Number of bytes read.
    pub size: u64,
    /// SHA-256 of the file, in lowercase hexadecimal.
    pub sha256: String,
    /// The decision about the file.
    pub verdict: Verdict,
    /// What the check of the file's signature said, if it was asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustAnswer>,
    /// What the detectors found, with reasons. A finding about a file
    /// inside an archive says which member it is about. At most 100 are
    /// listed; when there are more, the strongest stay.
    pub findings: Vec<Finding>,
    /// Findings left out because there were more than 100.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub findings_omitted: u64,
}

/// A file whose verdict is clean and that has findings on record.
///
/// Nothing is wrong with such a file as far as Warden can tell. What is
/// kept is what a detector noticed and the verdict policy did not count: a
/// rule match that waits for a second sign and got none, for example, or
/// one in a file that a trusted publisher signed. It is kept so that "why
/// was this file not flagged?" has an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recorded {
    /// Where the file is.
    #[serde(serialize_with = "lossy_path", deserialize_with = "path_from_text")]
    pub path: PathBuf,
    /// Number of bytes read.
    pub size: u64,
    /// SHA-256 of the file, in lowercase hexadecimal.
    pub sha256: String,
    /// What the check of the file's signature said, if it was asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustAnswer>,
    /// What the detectors noticed, with reasons. At most 100 are listed.
    pub findings: Vec<Finding>,
    /// Findings left out because there were more than 100.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub findings_omitted: u64,
}

/// Counters for a whole scan.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScanStats {
    /// Files read and checked.
    pub files_scanned: u64,
    /// Bytes read.
    pub bytes_scanned: u64,
    /// Files whose verdict is not clean.
    pub detections: u64,
    /// Files whose verdict is clean and that have findings on record.
    pub files_recorded: u64,
    /// Files whose signature was checked: the ones with a finding that
    /// yields to a trusted signature and would otherwise have been
    /// reported.
    pub trust_checks: u64,
    /// How many of those have a valid signature of a publisher on the
    /// trust list. Their yielding findings are on record and did not
    /// count; a file among them can still be a detection for another
    /// reason.
    pub files_trusted: u64,
    /// Files that could not be scanned.
    pub files_skipped: u64,
    /// Folders that could not be opened. What is in them was neither
    /// scanned nor counted, so this is not a number of files: one folder
    /// can hide any number of them.
    pub folders_skipped: u64,
    /// How many of those folders were not gone into because another
    /// program held them: open so that nobody else may list them. Their
    /// reason is `in_use`, as that of a file that is open so. A folder
    /// is counted apart because it can hide any number of files.
    ///
    /// A folder that is held with a word to be told first would be
    /// counted here as well. By what the reviewer tried on a Windows,
    /// such a hold on a folder keeps others out only together with an
    /// opening that shares nothing, and then shows itself as that.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub folders_held: u64,
    /// Both together, broken down by reason.
    pub skipped_by_reason: BTreeMap<SkipReason, u64>,
    /// Symbolic links and junctions that were not followed. Their targets
    /// are scanned if they lie inside the scan roots themselves.
    pub links_not_followed: u64,
    /// Files and directories left out by an exclusion that names a path:
    /// the scan did not go where the path leads.
    pub excluded: u64,
    /// Folders that were passed over because of where they really are:
    /// they lie in a folder that the scan was told to leave out. What is
    /// in them was not listed, so this is not a number of files: one
    /// folder can hold any number of them.
    #[serde(default)]
    pub folders_left_out: u64,
    /// Files that were opened and not read because of where they really
    /// are: they lie in a folder that the scan was told to leave out, and
    /// have no second name. These are the files that were asked one by
    /// one. What is in a folder that was passed over is not among them.
    #[serde(default)]
    pub files_left_out: u64,
    /// Files that lie in a folder which the scan was told to leave out
    /// and were scanned all the same, because they have more than one
    /// name.
    #[serde(default)]
    pub scanned_with_more_names: u64,
    /// Files and folders about which the system did not say where they
    /// are, or how many names they have. None of them was left out: the
    /// files were scanned and the folders were walked.
    #[serde(default)]
    pub places_not_told: u64,
    /// Files that were scanned only in part.
    pub files_partially_scanned: u64,
    /// How often each reason for a partial scan occurred. A file with two
    /// reasons counts under both.
    pub partial_by_reason: BTreeMap<PartialReason, u64>,
    /// Files that were unpacked as archives.
    pub archives_unpacked: u64,
    /// Archive members that were unpacked and checked, at every nesting
    /// level.
    pub archive_members_scanned: u64,
    /// Total size of those members after unpacking, in bytes.
    pub archive_member_bytes: u64,
    /// Throughput in files per second over the whole scan.
    pub files_per_second: f64,
    /// Throughput in megabytes (10^6 bytes) per second over the whole scan.
    pub megabytes_per_second: f64,
}

/// The result of a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    /// Version of this layout, see [`REPORT_SCHEMA`](crate::REPORT_SCHEMA).
    pub schema: u32,
    /// Version of the engine that produced the report.
    pub engine_version: Name,
    /// When the scan started.
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    /// When the scan finished.
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
    /// How long the scan took.
    #[serde(
        rename = "duration_ms",
        serialize_with = "duration_as_millis",
        deserialize_with = "duration_from_millis"
    )]
    pub duration: Duration,
    /// Whether the scan was stopped before it covered everything.
    pub cancelled: bool,
    /// The paths that were scanned, made absolute.
    #[serde(serialize_with = "lossy_paths", deserialize_with = "paths_from_text")]
    pub roots: Vec<PathBuf>,
    /// Number of worker threads used.
    pub threads: usize,
    /// The detectors that ran, with their signature counts.
    pub detectors: Vec<DetectorInfo>,
    /// What was asked who signed a file, if the scan had such a check.
    pub trust_check: Option<TrustCheckInfo>,
    /// Whether archives were unpacked and their members checked. False
    /// for a scan that was told not to look inside archives: such a scan
    /// says nothing about what is in them, and a report that kept quiet
    /// about that would read like one that had looked. A report from
    /// before this field says nothing here and is read as one of a scan
    /// that did unpack them, which was the only kind that said so.
    #[serde(default = "as_before_the_field")]
    pub archives: bool,
    /// Counters.
    pub stats: ScanStats,
    /// Every file whose verdict is not clean, sorted by path.
    pub detections: Vec<Detection>,
    /// Files whose verdict is clean and that have findings on record,
    /// sorted by path.
    pub recorded: Vec<Recorded>,
    /// Whether `recorded` was cut short. The counters are always complete.
    pub recorded_truncated: bool,
    /// Files and folders that could not be scanned, sorted by path.
    pub skipped: Vec<Skipped>,
    /// Whether `skipped` was cut short. The counters are always complete.
    pub skipped_truncated: bool,
    /// Files that were scanned only in part, sorted by path. A file appears
    /// once per reason.
    pub partially_scanned: Vec<PartialScan>,
    /// Whether `partially_scanned` was cut short. The counters are always
    /// complete.
    pub partially_scanned_truncated: bool,
    /// What was left out because of where it really is, sorted by path.
    /// Empty for a scan that was told to leave nothing out, and in a
    /// report from before this list.
    #[serde(default)]
    pub left_out: Vec<LeftOut>,
    /// Whether `left_out` was cut short. The paths that the scan was
    /// given are never the ones that are missing, and the counters are
    /// always complete.
    #[serde(default)]
    pub left_out_truncated: bool,
    /// Why the system did not say where a file or a folder is, for the
    /// first of them that the scan came upon, if there was one: see
    /// `places_not_told` among the counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place_not_told_because: Option<String>,
}

impl ScanReport {
    /// Whether no file received a verdict other than clean.
    ///
    /// That is not yet a clean result: see
    /// [`nothing_was_scanned`](Self::nothing_was_scanned).
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.detections.is_empty()
    }

    /// Whether the scan read no file at all, and left something out
    /// because of where it is.
    ///
    /// Such a scan found nothing, and that says nothing: nobody looked.
    /// Whoever shows its result must not show it as that of a scan which
    /// looked and found nothing.
    ///
    /// This goes by what was read and not by which of the scan's paths
    /// were left out. A folder whose place the system does not tell is
    /// walked, and its files are left out one by one: no path of the
    /// scan was left out then, and still nothing was read.
    #[must_use]
    pub fn nothing_was_scanned(&self) -> bool {
        self.stats.files_scanned == 0 && self.stats.folders_left_out + self.stats.files_left_out > 0
    }
}

/// What `archives` is for a report that was written before it had the
/// field.
fn as_before_the_field() -> bool {
    true
}

// Serde hands the field over by reference.
fn is_zero(count: &u64) -> bool {
    *count == 0
}

fn lossy_path<S: Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    // File names are not guaranteed to be valid Unicode on any platform. A
    // report must still be writable, so unrepresentable parts are replaced.
    serializer.serialize_str(&path.to_string_lossy())
}

fn lossy_paths<S: Serializer>(paths: &[PathBuf], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(paths.iter().map(|path| path.to_string_lossy()))
}

// A report that is read back has its paths as the text they were written
// as. Where a name was not valid Unicode, the text is what it was shown as,
// and no longer the name.
fn path_from_text<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PathBuf, D::Error> {
    String::deserialize(deserializer).map(PathBuf::from)
}

fn paths_from_text<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<PathBuf>, D::Error> {
    let texts = Vec::<String>::deserialize(deserializer)?;
    Ok(texts.into_iter().map(PathBuf::from).collect())
}

fn duration_from_millis<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    u64::deserialize(deserializer).map(Duration::from_millis)
}

fn duration_as_millis<S: Serializer>(
    duration: &Duration,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The word that a report has a reason under.
    fn in_a_report<T: Serialize>(reason: &T) -> String {
        match serde_json::to_value(reason) {
            Ok(serde_json::Value::String(word)) => word,
            other => panic!("a reason is no word in a report: {other:?}"),
        }
    }

    /// A reason has one word, and it is the word that a report has the
    /// reason under: what a program reads out of a report and what the
    /// engine says of a reason in words are the same.
    #[test]
    fn the_word_of_every_reason_is_the_one_that_a_report_has_it_under() {
        for reason in [
            SkipReason::AccessDenied,
            SkipReason::InUse,
            SkipReason::NotFound,
            SkipReason::SpecialFile,
            SkipReason::CloudPlaceholder,
            SkipReason::ReadError,
            SkipReason::WalkError,
            SkipReason::TooDeep,
            SkipReason::HeldBack,
            SkipReason::TooLargeToRead,
            SkipReason::InternalError,
        ] {
            assert_eq!(in_a_report(&reason), reason.as_str(), "{reason:?}");
        }
        for reason in [
            PartialReason::TooLarge,
            PartialReason::DetectorError,
            PartialReason::Timeout,
            PartialReason::EncryptedArchive,
            PartialReason::ArchiveLimit,
            PartialReason::DamagedArchive,
            PartialReason::UnsupportedCompression,
        ] {
            assert_eq!(in_a_report(&reason), reason.as_str(), "{reason:?}");
        }
        // A file that was not read and a file that was only hashed are
        // told apart by their words, whichever list a program reads.
        assert_eq!(SkipReason::TooLargeToRead.as_str(), "too_large_to_read");
        assert_eq!(PartialReason::TooLarge.as_str(), "too_large");
    }
}
