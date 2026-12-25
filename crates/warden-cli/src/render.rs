//! Turning numbers and reports into text for people.

use std::fmt::Write as _;
use std::io::{IsTerminal, Write as _};
use std::time::Duration;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use warden_engine::text::printable;
use warden_engine::{
    DetectorInfo, Finding, InfoValue, Member, NetworkUse, Progress, ScanObserver, ScanReport,
    SkipReason, Skipped, ThreatCategory, TrustCheckInfo, Verdict,
};

/// Longest path or message printed on one line.
const MAX_LINE_CHARS: usize = 2000;
/// How many detection names are shown in the heading of one detection.
const NAMES_SHOWN: usize = 4;
/// How many files with findings on record are printed in full. The JSON
/// report holds them all.
const RECORDED_SHOWN: usize = 20;

/// Makes text that comes from the scanned system safe to print: file names
/// can hold control characters that would rewrite the terminal.
pub fn shown(text: &str) -> String {
    printable(text, MAX_LINE_CHARS)
}

/// A path, made safe to print.
///
/// A path in the form that begins with `\\?\` is printed in quotes. It
/// is in that form because one of its names is one that Windows would
/// read as something else, and what makes a name so can be a space at its
/// end, which nobody sees without them.
pub fn shown_path(path: &std::path::Path) -> String {
    let text = shown(&path.to_string_lossy());
    if warden_path::is_literal(path) {
        format!("\"{text}\"")
    } else {
        text
    }
}

/// Formats an integer with thousands separators: `1234567` becomes `1,234,567`.
pub fn group_digits(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Formats a byte count with decimal units, the same units as "MB/s".
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    if bytes < 1000 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Formats a duration as milliseconds, seconds or minutes and seconds.
///
/// Durations under ten milliseconds keep one decimal, so that a very quick
/// scan does not read as "0 ms".
pub fn human_duration(duration: Duration) -> String {
    let seconds = duration.as_secs_f64();
    if seconds < 0.01 {
        format!("{:.1} ms", seconds * 1000.0)
    } else if seconds < 1.0 {
        format!("{} ms", duration.as_millis())
    } else if seconds < 60.0 {
        format!("{seconds:.2} s")
    } else {
        let whole = duration.as_secs();
        format!("{} min {} s", whole / 60, whole % 60)
    }
}

/// Formats for how long something has been running, from whole seconds:
/// `42 s`, `3 min 5 s`, `2 h 4 min`, `3 d 2 h`.
pub fn human_uptime(seconds: u64) -> String {
    let (minutes, hours, days) = (seconds / 60, seconds / 3600, seconds / 86_400);
    if minutes == 0 {
        format!("{seconds} s")
    } else if hours == 0 {
        format!("{minutes} min {} s", seconds % 60)
    } else if days == 0 {
        format!("{hours} h {} min", minutes % 60)
    } else {
        format!("{} d {} h", group_digits(days), hours % 24)
    }
}

/// Formats seconds since the Unix epoch as an RFC 3339 UTC timestamp.
pub fn human_timestamp(unix_secs: u64) -> String {
    i64::try_from(unix_secs)
        .ok()
        .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
        .and_then(|moment| moment.format(&Rfc3339).ok())
        .unwrap_or_else(|| format!("{unix_secs} s after the Unix epoch"))
}

fn count(details: &DetectorInfo, key: &str) -> Option<u64> {
    match details.details.get(key) {
        Some(InfoValue::Count(value)) => Some(*value),
        _ => None,
    }
}

fn text<'a>(details: &'a DetectorInfo, key: &str) -> Option<&'a str> {
    match details.details.get(key) {
        Some(InfoValue::Text(value)) => Some(value),
        _ => None,
    }
}

/// One line describing which YARA rules a scan used, if it used any.
pub fn rule_summary(detectors: &[DetectorInfo]) -> Option<String> {
    let yara = detectors.iter().find(|detector| detector.id == "yara")?;
    let rules = count(yara, "rules").unwrap_or(0);
    if text(yara, "origin") == Some("built-in rules") {
        return Some(format!(
            "{} built-in YARA {}",
            group_digits(rules),
            plural(rules, "rule", "rules")
        ));
    }
    let files = count(yara, "rule_files").unwrap_or(0);
    let mut line = format!(
        "{} YARA {} from {} {}",
        group_digits(rules),
        plural(rules, "rule", "rules"),
        group_digits(files),
        plural(files, "file", "files")
    );
    if let Some(excluded) = count(yara, "rules_excluded").filter(|excluded| *excluded > 0) {
        let _ = write!(line, ", {} excluded", group_digits(excluded));
    }
    if let Some(created) = count(yara, "bundle_created_unix_secs") {
        let _ = write!(line, " (bundle built {})", human_timestamp(created));
    }
    if let Some(generated) = count(yara, "rules_generated").filter(|generated| *generated > 0) {
        let _ = write!(
            line,
            "; a tool generated {} of them, and a match of one counts only with a second sign",
            group_digits(generated)
        );
    }
    Some(line)
}

/// One line describing which signatures a scan used.
/// What the heuristic layer runs with, if it runs.
pub fn heuristic_summary(detectors: &[DetectorInfo]) -> Option<String> {
    let heuristic = detectors
        .iter()
        .find(|detector| detector.id == "heuristic")?;
    let scored = count(heuristic, "indicators_scored").unwrap_or(0);
    let mut line = format!(
        "{} scored {} of a Windows executable's structure, suspicious from a score of {}",
        group_digits(scored),
        plural(scored, "indicator", "indicators"),
        group_digits(count(heuristic, "suspicious_from").unwrap_or(0)),
    );
    if let Some(bar) = count(heuristic, "second_sign_from") {
        let _ = write!(line, ", a second sign from {}", group_digits(bar));
    }
    Some(line)
}

/// One line on the check of who signed a file, if a scan had one.
///
/// `asked` is how many files it was asked about and how many of those a
/// trusted publisher had signed, where the caller has those numbers.
/// Before them comes whom the check asks whether a certificate was
/// revoked: a check that asks nobody vouches for fewer files than one
/// that asks, and the numbers are read by that.
pub fn trust_summary(check: Option<&TrustCheckInfo>, asked: Option<(u64, u64)>) -> Option<String> {
    let check = check?;
    if !check.available {
        return Some(
            "signatures can only be checked on Windows, so no rule match yields to one".to_owned(),
        );
    }
    let mut line = format!(
        "{} {} on the trust list; the match of a bundle's rule yields to a valid signature of one",
        group_digits(check.publishers),
        plural(check.publishers, "publisher", "publishers")
    );
    if let Some(asks) = network_in_words(check.network) {
        let _ = write!(line, ". {asks}");
    }
    if let Some((checked, trusted)) = asked.filter(|(checked, _)| *checked > 0) {
        let _ = write!(
            line,
            ". Checked for {} {}, {} of them signed by a trusted publisher",
            group_digits(checked),
            plural(checked, "file", "files"),
            group_digits(trusted)
        );
    }
    Some(line)
}

/// Whom a check of who signed a file asks whether a certificate was
/// revoked, as a sentence without its full stop. Nothing for a report
/// from before a check said it.
fn network_in_words(network: NetworkUse) -> Option<&'static str> {
    match network {
        NetworkUse::NotSaid => None,
        NetworkUse::Never => Some(
            "Whether a certificate was revoked is asked of nobody: only what Windows has stored counts",
        ),
        NetworkUse::ListedSigners => Some(
            "Where Windows has nothing stored on whether a certificate of a listed publisher was revoked, the issuer's list is fetched",
        ),
        NetworkUse::AsTheSystemSeesFit => {
            Some("Whether a certificate was revoked, Windows asks as it sees fit")
        }
    }
}

pub fn signature_summary(detectors: &[DetectorInfo]) -> String {
    let Some(hash) = detectors.iter().find(|detector| detector.id == "hash") else {
        return "none".to_owned();
    };
    let builtin = count(hash, "builtin_signatures").unwrap_or(0);
    let mut line = format!("{} built-in", group_digits(builtin));
    if let Some(database) = count(hash, "database_signatures") {
        let _ = write!(line, ", {} from database", group_digits(database));
        if let Some(created) = count(hash, "database_created_unix_secs") {
            let _ = write!(line, " (built {})", human_timestamp(created));
        }
    }
    line
}

fn plural(count: u64, singular: &'static str, plural: &'static str) -> &'static str {
    if count == 1 { singular } else { plural }
}

fn category_label(category: ThreatCategory) -> &'static str {
    match category {
        ThreatCategory::Malware => "malware",
        ThreatCategory::TestFile => "test file",
        ThreatCategory::PotentiallyUnwanted => "potentially unwanted",
    }
}

/// The names of the findings, each once, in the order they were found.
fn detection_names(findings: &[Finding]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for finding in findings {
        if !names.contains(&finding.name.as_str()) {
            names.push(&finding.name);
        }
    }
    let mut line = names
        .iter()
        .take(NAMES_SHOWN)
        .map(|name| shown(name))
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > NAMES_SHOWN {
        let _ = write!(line, ", and {} more", names.len() - NAMES_SHOWN);
    }
    line
}

fn member_line(member: &Member) -> String {
    format!(
        "inside: {} ({} bytes, sha256 {})",
        shown(&member.path.join(" > ")),
        group_digits(member.size),
        shown(&member.sha256)
    )
}

/// The findings about one file, a line per reason.
fn findings_text(out: &mut String, findings: &[Finding], omitted: u64) {
    // Findings about the same archive member follow one another, so the
    // member is named once, above them.
    let mut current: Option<&Member> = None;
    for finding in findings {
        let member = finding.member.as_ref();
        if member != current {
            if let Some(member) = member {
                let _ = writeln!(out, "    {}", member_line(member));
            }
            current = member;
        }
        let indent = if member.is_some() { "      " } else { "    " };
        let category = category_label(finding.category);
        for reason in &finding.reasons {
            let _ = writeln!(
                out,
                "{indent}{} [{category}]: {}",
                shown(&finding.detector),
                shown(reason)
            );
        }
    }
    if omitted > 0 {
        let _ = writeln!(
            out,
            "    ... and {} more {}",
            group_digits(omitted),
            plural(omitted, "finding", "findings")
        );
    }
}

/// Renders a scan report as plain text.
///
/// The report may be one that this program did not make: `warden service
/// scan` prints what the service sent, and cannot be sure that the program
/// at the other end is the service. So every piece of text in a report is
/// made safe to print, the engine's own names included, and no count is
/// trusted to fit another.
pub fn report_text(report: &ScanReport, show_skipped: bool) -> String {
    let stats = &report.stats;
    let mut out = String::new();
    let _ = writeln!(out, "Warden {}", shown(&report.engine_version));
    let _ = writeln!(out);
    // A path that somebody asked for by name and that was not scanned
    // comes before everything else: the numbers below are not about it.
    let mut asked_for = report
        .left_out
        .iter()
        .filter(|left_out| left_out.root)
        .peekable();
    if asked_for.peek().is_some() {
        for left_out in asked_for {
            let _ = writeln!(out, "Left out    {}", shown_path(&left_out.path));
        }
        let _ = writeln!(
            out,
            "            Asked for, and not scanned: an administrator has set that scans \
             through the service leave it out."
        );
        let _ = writeln!(out);
    }
    let _ = writeln!(
        out,
        "Scanned     {} {}, {} in {}",
        group_digits(stats.files_scanned),
        plural(stats.files_scanned, "file", "files"),
        human_bytes(stats.bytes_scanned),
        human_duration(report.duration),
    );
    let _ = writeln!(
        out,
        "Speed       {} files/s, {:.1} MB/s on {} {}",
        group_digits(stats.files_per_second.round() as u64),
        stats.megabytes_per_second,
        report.threads,
        plural(report.threads as u64, "thread", "threads"),
    );
    let _ = writeln!(out, "Signatures  {}", signature_summary(&report.detectors));
    if let Some(rules) = rule_summary(&report.detectors) {
        let _ = writeln!(out, "Rules       {rules}");
    }
    if let Some(heuristics) = heuristic_summary(&report.detectors) {
        let _ = writeln!(out, "Heuristics  {heuristics}");
    }
    if let Some(trust) = trust_summary(
        report.trust_check.as_ref(),
        Some((stats.trust_checks, stats.files_trusted)),
    ) {
        let _ = writeln!(out, "Trust       {trust}");
    }
    if !report.archives {
        // Said even when the scan met no archive: nobody looked.
        let _ = writeln!(
            out,
            "Archives    not unpacked: that was switched off for this scan"
        );
    } else if stats.archives_unpacked > 0 {
        let _ = writeln!(
            out,
            "Archives    {} unpacked, {} {} inside ({})",
            group_digits(stats.archives_unpacked),
            group_digits(stats.archive_members_scanned),
            plural(stats.archive_members_scanned, "file", "files"),
            human_bytes(stats.archive_member_bytes),
        );
    }
    if stats.files_skipped > 0 || stats.folders_skipped > 0 {
        let reasons: Vec<String> = stats
            .skipped_by_reason
            .iter()
            .map(|(reason, count)| format!("{}: {}", reason.as_str(), group_digits(*count)))
            .collect();
        let mut kinds = Vec::new();
        if stats.folders_skipped > 0 {
            kinds.push(format!(
                "{} {}",
                group_digits(stats.folders_skipped),
                plural(stats.folders_skipped, "folder", "folders")
            ));
        }
        if stats.files_skipped > 0 {
            kinds.push(format!(
                "{} {}",
                group_digits(stats.files_skipped),
                plural(stats.files_skipped, "file", "files")
            ));
        }
        let _ = writeln!(
            out,
            "Skipped     {} ({})",
            kinds.join(" and "),
            reasons.join(", ")
        );
        // A folder that lies deeper than the scan goes is one that nobody
        // tried to open, so it is not said to be one that could not be.
        let too_deep = skipped_for(report, SkipReason::TooDeep);
        if stats.folders_skipped > too_deep {
            let _ = writeln!(
                out,
                "            What is in a folder that could not be opened was not scanned."
            );
        }
        if too_deep > 0 {
            let _ = writeln!(
                out,
                "            What is in a folder that lies deeper than the scan goes was not \
                 scanned."
            );
        }
    }
    if stats.files_partially_scanned > 0 {
        let reasons: Vec<String> = stats
            .partial_by_reason
            .iter()
            .map(|(reason, count)| format!("{}: {}", reason.as_str(), group_digits(*count)))
            .collect();
        let _ = writeln!(
            out,
            "In part     {} {} not checked in full ({})",
            group_digits(stats.files_partially_scanned),
            plural(stats.files_partially_scanned, "file", "files"),
            reasons.join(", ")
        );
    }
    if stats.links_not_followed > 0 {
        let _ = writeln!(
            out,
            "Links       {} not followed",
            group_digits(stats.links_not_followed)
        );
    }
    if stats.excluded > 0 {
        let _ = writeln!(out, "Excluded    {}", group_digits(stats.excluded));
    }
    if stats.folders_left_out > 0 || stats.files_left_out > 0 {
        let mut kinds = Vec::new();
        if stats.folders_left_out > 0 {
            kinds.push(format!(
                "{} {}",
                group_digits(stats.folders_left_out),
                plural(stats.folders_left_out, "folder", "folders")
            ));
        }
        if stats.files_left_out > 0 {
            kinds.push(format!(
                "{} {}",
                group_digits(stats.files_left_out),
                plural(stats.files_left_out, "file", "files")
            ));
        }
        let _ = writeln!(
            out,
            "Left out    {}, for where {}: an administrator has set that scans leave that out",
            kinds.join(" and "),
            if stats.folders_left_out + stats.files_left_out == 1 {
                "it is"
            } else {
                "they are"
            }
        );
        if stats.folders_left_out > 0 {
            // Never a number of files next to a folder: nobody counted.
            let _ = writeln!(
                out,
                "            What is in a folder that was left out was not scanned, and not \
                 counted."
            );
        }
    }
    if stats.scanned_with_more_names > 0 {
        let _ = writeln!(
            out,
            "            {} {} in a folder that is left out {} scanned: a file with more than \
             one name is never left out.",
            group_digits(stats.scanned_with_more_names),
            plural(stats.scanned_with_more_names, "file", "files"),
            plural(stats.scanned_with_more_names, "was", "were"),
        );
    }
    if stats.places_not_told > 0 {
        let _ = writeln!(
            out,
            "            The system did not say where {} {}, so nothing of that was left out{}.",
            group_digits(stats.places_not_told),
            plural(
                stats.places_not_told,
                "file or folder is",
                "files or folders are"
            ),
            match &report.place_not_told_because {
                Some(because) => format!(" (the first time: {})", shown(because)),
                None => String::new(),
            }
        );
    }
    if report.cancelled {
        let _ = writeln!(out);
        let _ = writeln!(out, "The scan was cancelled. These results are partial.");
    }

    let _ = writeln!(out);
    // Whoever can make folders can make them deeper than a scan goes, and
    // whoever can run a program can hold a file back from a scan that
    // does not wait: both keep something from a scan that otherwise
    // reads everything. So they are said here, next to the result, and
    // not only among what was skipped: the result is not to be read
    // without them.
    let too_deep = skipped_for(report, SkipReason::TooDeep);
    if too_deep > 0 {
        let _ = writeln!(
            out,
            "{} {} deeper than this scan goes, and what is in {} was not scanned.",
            group_digits(too_deep),
            plural(too_deep, "folder lies", "folders lie"),
            plural(too_deep, "it", "them"),
        );
    }
    let held_back = skipped_for(report, SkipReason::HeldBack);
    if held_back > 0 {
        let _ = writeln!(
            out,
            "{} {} held back by another program, and {} not scanned.",
            group_digits(held_back),
            plural(held_back, "file was", "files were"),
            plural(held_back, "was", "were"),
        );
    }
    // And whoever can make a file can make one that is larger than a
    // scan reads: a scan does not stay at one file for as long as
    // whoever made it likes.
    let too_large = skipped_for(report, SkipReason::TooLargeToRead);
    if too_large > 0 {
        let _ = writeln!(
            out,
            "{} {} larger than this scan reads, and {} not scanned.",
            group_digits(too_large),
            plural(too_large, "file is", "files are"),
            plural(too_large, "was", "were"),
        );
    }
    // A folder apart from the files: one of them can hide any number.
    if stats.folders_held > 0 {
        let _ = writeln!(
            out,
            "{} {} held by another program, and what is in {} was not scanned.",
            group_digits(stats.folders_held),
            plural(stats.folders_held, "folder was", "folders were"),
            plural(stats.folders_held, "it", "them"),
        );
    }
    // "No threats found" stands alone only over a scan that went into
    // every folder that it came to. A folder that was not gone into,
    // for whatever reason, a file that was held back, and a part of the
    // scan that broke down are each something that nobody looked at,
    // and of a size that nobody knows.
    let all_was_looked_at = stats.folders_skipped == 0
        && held_back == 0
        && too_large == 0
        && skipped_for(report, SkipReason::InternalError) == 0;
    if report.nothing_was_scanned() {
        // Not "no threats found": nobody looked.
        let _ = writeln!(
            out,
            "Nothing was scanned: all that this scan came to is left out. That is not a clean \
             result."
        );
    } else if report.detections.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            if all_was_looked_at {
                "No threats found."
            } else {
                "No threats found in what was scanned."
            }
        );
    } else {
        let _ = writeln!(
            out,
            "{} {}",
            group_digits(stats.detections),
            plural(stats.detections, "detection", "detections")
        );
        for detection in &report.detections {
            let verdict = match detection.verdict {
                Verdict::Malicious => "MALICIOUS ",
                Verdict::Suspicious => "SUSPICIOUS",
                Verdict::Clean => "CLEAN     ",
            };
            let _ = writeln!(out);
            let _ = writeln!(out, "  {verdict}  {}", detection_names(&detection.findings));
            let _ = writeln!(out, "    {}", shown_path(&detection.path));
            let _ = writeln!(
                out,
                "    sha256 {} ({} bytes)",
                shown(&detection.sha256),
                group_digits(detection.size)
            );
            findings_text(&mut out, &detection.findings, detection.findings_omitted);
        }
    }

    if stats.files_recorded > 0 {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{} {} on record that did not count. The verdict of {} is clean.",
            group_digits(stats.files_recorded),
            plural(
                stats.files_recorded,
                "file has findings",
                "files have findings"
            ),
            plural(stats.files_recorded, "that file", "those files"),
        );
        for recorded in report.recorded.iter().take(RECORDED_SHOWN) {
            let _ = writeln!(out);
            let _ = writeln!(out, "  ON RECORD   {}", detection_names(&recorded.findings));
            let _ = writeln!(out, "    {}", shown_path(&recorded.path));
            let _ = writeln!(
                out,
                "    sha256 {} ({} bytes)",
                shown(&recorded.sha256),
                group_digits(recorded.size)
            );
            findings_text(&mut out, &recorded.findings, recorded.findings_omitted);
        }
        let unlisted = stats
            .files_recorded
            .saturating_sub(report.recorded.len().min(RECORDED_SHOWN) as u64);
        if unlisted > 0 {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "  ... and {} more. The JSON report lists them.",
                group_digits(unlisted)
            );
        }
    }

    // What was found on the way and left out. A path that was asked for
    // by name is at the top of the report already.
    let found_and_left_out = || report.left_out.iter().filter(|left_out| !left_out.root);
    let anything_to_list = stats.files_skipped > 0
        || stats.folders_skipped > 0
        || stats.files_partially_scanned > 0
        || found_and_left_out().next().is_some()
        || report.left_out_truncated;
    if show_skipped {
        if found_and_left_out().next().is_some() || report.left_out_truncated {
            let _ = writeln!(out);
            let _ = writeln!(out, "Left out for where they are");
            for left_out in found_and_left_out() {
                let _ = writeln!(
                    out,
                    "  {}  {}",
                    if left_out.folder { "folder" } else { "file  " },
                    shown_path(&left_out.path)
                );
            }
            if report.left_out_truncated {
                let _ = writeln!(out, "  ... and more; the list was cut short.");
            }
        }
        // The folders first: one of them can hide more than all the files
        // that follow. Those that lie too deep apart from those that
        // could not be opened: nobody tried to open them.
        for (kind, title) in [
            (Heading::FolderNotOpened, "Folders that could not be opened"),
            (
                Heading::FolderTooDeep,
                "Folders that lie deeper than the scan goes",
            ),
            (Heading::File, "Skipped files"),
        ] {
            let mut entries = report
                .skipped
                .iter()
                .filter(|skipped| Heading::of(skipped) == kind)
                .peekable();
            if entries.peek().is_none() {
                continue;
            }
            let _ = writeln!(out);
            let _ = writeln!(out, "{title}");
            for skipped in entries {
                let _ = writeln!(
                    out,
                    "  {}  {}  ({})",
                    skipped.reason.as_str(),
                    shown_path(&skipped.path),
                    shown(&skipped.detail)
                );
            }
        }
        if report.skipped_truncated {
            let _ = writeln!(out, "  ... and more; the list was cut short.");
        }
        if !report.partially_scanned.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "Files not checked in full");
            for partial in &report.partially_scanned {
                let _ = writeln!(
                    out,
                    "  {}  {}  ({})",
                    partial.reason.as_str(),
                    shown_path(&partial.path),
                    shown(&partial.detail)
                );
            }
            if report.partially_scanned_truncated {
                let _ = writeln!(out, "  ... and more; the list was cut short.");
            }
        }
    } else if anything_to_list {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Run again with --show-skipped to list what was skipped, left out or not checked \
             in full."
        );
    }
    out
}

/// How many files or folders the scan did not read for `reason`. The
/// engine gives the reason of a folder that lies too deep to folders
/// only, and that of a file that was held back to files only.
fn skipped_for(report: &ScanReport, reason: SkipReason) -> u64 {
    report
        .stats
        .skipped_by_reason
        .get(&reason)
        .copied()
        .unwrap_or(0)
}

/// Under which heading something that was skipped is listed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Heading {
    FolderNotOpened,
    FolderTooDeep,
    File,
}

impl Heading {
    fn of(skipped: &Skipped) -> Self {
        match (skipped.folder, skipped.reason) {
            (true, SkipReason::TooDeep) => Self::FolderTooDeep,
            (true, _) => Self::FolderNotOpened,
            // Whatever its reason: a report may come from a program that
            // is not this one.
            (false, _) => Self::File,
        }
    }
}

/// A single self-overwriting status line on standard error.
#[derive(Debug)]
pub struct ProgressLine {
    enabled: bool,
    drawn: usize,
}

impl ProgressLine {
    /// Creates a progress line. It only draws when asked to and when
    /// standard error is a terminal, so redirected output stays clean.
    pub fn new(wanted: bool) -> Self {
        Self {
            enabled: wanted && std::io::stderr().is_terminal(),
            drawn: 0,
        }
    }

    /// Erases the line, so that regular output can follow.
    pub fn clear(&mut self) {
        if self.drawn > 0 {
            let mut stderr = std::io::stderr().lock();
            let _ = write!(stderr, "\r{}\r", " ".repeat(self.drawn));
            let _ = stderr.flush();
            self.drawn = 0;
        }
    }
}

impl ScanObserver for ProgressLine {
    fn on_progress(&mut self, progress: &Progress) {
        if !self.enabled {
            return;
        }
        let seconds = progress.elapsed.as_secs_f64().max(0.001);
        let line = format!(
            "  {} files, {}, {} files/s, {} detected",
            group_digits(progress.files_scanned),
            human_bytes(progress.bytes_scanned),
            group_digits((progress.files_scanned as f64 / seconds).round() as u64),
            group_digits(progress.detections),
        );
        let padding = self.drawn.saturating_sub(line.len());
        let mut stderr = std::io::stderr().lock();
        let _ = write!(stderr, "\r{line}{}", " ".repeat(padding));
        let _ = stderr.flush();
        self.drawn = line.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A report as a scan would send it, of one file that was read, with
    /// `folders` that were not gone into for the reasons in `by_reason`,
    /// and with `detections` findings.
    fn a_report(
        folders: &[(&str, &str)],
        by_reason: &serde_json::Value,
        detections: u64,
    ) -> ScanReport {
        let found = serde_json::json!({
            "path": "/tree/found.bin", "size": 1, "sha256": "00", "verdict": "malicious",
            "findings": [{
                "detector": "hash", "name": "Test.File", "category": "malware",
                "confidence": "definitive", "reasons": ["because"]
            }]
        });
        let skipped: Vec<serde_json::Value> = folders
            .iter()
            .map(|(path, reason)| {
                serde_json::json!({
                    "path": path, "folder": true, "reason": reason, "detail": "why"
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "schema": 10, "engine_version": "0.1.0",
            "started_at": "2026-12-23T10:00:00Z", "finished_at": "2026-12-23T10:00:01Z",
            "duration_ms": 1000, "cancelled": false, "roots": ["/tree"], "threads": 1,
            "detectors": [],
            "stats": {
                "files_scanned": 1, "bytes_scanned": 1, "detections": detections,
                "files_recorded": 0, "trust_checks": 0, "files_trusted": 0,
                "files_skipped": 0, "folders_skipped": folders.len(),
                "skipped_by_reason": by_reason, "links_not_followed": 0, "excluded": 0,
                "files_partially_scanned": 0, "partial_by_reason": {},
                "archives_unpacked": 0, "archive_members_scanned": 0, "archive_member_bytes": 0,
                "files_per_second": 1.0, "megabytes_per_second": 1.0
            },
            "detections": vec![found; usize::try_from(detections).unwrap()],
            "recorded": [], "recorded_truncated": false,
            "skipped": skipped, "skipped_truncated": false,
            "partially_scanned": [], "partially_scanned_truncated": false
        }))
        .unwrap()
    }

    /// The last line of a text, and the one before it.
    fn last_two(text: &str) -> (&str, &str) {
        let mut lines = text.lines().rev();
        let last = lines.next().unwrap();
        (lines.next().unwrap(), last)
    }

    /// Whoever can make folders can make them deeper than a scan goes. A
    /// report of such a scan must not end like one that saw everything.
    #[test]
    fn a_result_is_not_read_without_the_folders_that_lie_deeper_than_the_scan_goes() {
        // Nothing of the kind: the last line stands as it always has.
        let all = report_text(&a_report(&[], &serde_json::json!({}), 0), false);
        assert_eq!(last_two(&all), ("", "No threats found."));
        assert!(!all.contains("deeper"), "{all}");

        // One folder too deep, and nothing found in the rest.
        let one = a_report(
            &[("/tree/deep", "too_deep")],
            &serde_json::json!({"too_deep": 1}),
            0,
        );
        let text = report_text(&one, false);
        assert!(
            text.contains(
                "Skipped     1 folder (too_deep: 1)\n            What is in a folder that lies \
                 deeper than the scan goes was not scanned.\n"
            ),
            "{text}"
        );
        // Nobody tried to open it.
        assert!(!text.contains("could not be opened"), "{text}");
        assert!(!text.contains("No threats found.\n"), "{text}");
        assert!(
            text.contains(
                "\n\n1 folder lies deeper than this scan goes, and what is in it was not \
                 scanned.\nNo threats found in what was scanned.\n\nRun again with --show-skipped"
            ),
            "{text}"
        );

        // Listed under a heading of its own, apart from a folder that
        // could not be opened.
        let mixed = a_report(
            &[
                ("/tree/closed", "access_denied"),
                ("/tree/deep", "too_deep"),
                ("/tree/deeper", "too_deep"),
            ],
            &serde_json::json!({"access_denied": 1, "too_deep": 2}),
            0,
        );
        let text = report_text(&mixed, true);
        assert!(
            text.contains(
                "            What is in a folder that could not be opened was not scanned.\n            \
                 What is in a folder that lies deeper than the scan goes was not scanned.\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "\n\n2 folders lie deeper than this scan goes, and what is in them was not \
                 scanned.\nNo threats found in what was scanned.\n"
            ),
            "{text}"
        );
        assert!(
            text.ends_with(
                "\nFolders that could not be opened\n  access_denied  /tree/closed  (why)\n\n\
                 Folders that lie deeper than the scan goes\n  too_deep  /tree/deep  (why)\n  \
                 too_deep  /tree/deeper  (why)\n"
            ),
            "{text}"
        );

        // With something found, it is said before the count of what was
        // found, and that count is not changed by it.
        let found = a_report(
            &[("/tree/deep", "too_deep")],
            &serde_json::json!({"too_deep": 1}),
            1,
        );
        let text = report_text(&found, false);
        assert!(
            text.contains(
                "\n\n1 folder lies deeper than this scan goes, and what is in it was not \
                 scanned.\n1 detection\n\n  MALICIOUS   Test.File\n"
            ),
            "{text}"
        );
        assert!(!text.contains("No threats found"), "{text}");

        // The same for files that another program held back: said
        // before the result, which is then about what was scanned.
        let mut held: ScanReport = a_report(&[], &serde_json::json!({"held_back": 2}), 0);
        held.stats.files_skipped = 2;
        let text = report_text(&held, false);
        assert!(
            text.contains(
                "\n\n2 files were held back by another program, and were not scanned.\nNo \
                 threats found in what was scanned.\n"
            ),
            "{text}"
        );
        assert!(!text.contains("deeper"), "{text}");
        held.stats.skipped_by_reason.insert(SkipReason::HeldBack, 1);
        held.stats.skipped_by_reason.insert(SkipReason::TooDeep, 1);
        let text = report_text(&held, false);
        assert!(
            text.contains(
                "\n\n1 folder lies deeper than this scan goes, and what is in it was not \
                 scanned.\n1 file was held back by another program, and was not scanned.\nNo \
                 threats found in what was scanned.\n"
            ),
            "{text}"
        );

        // And for a file that is larger than a scan reads.
        let mut large: ScanReport = a_report(&[], &serde_json::json!({"too_large_to_read": 1}), 0);
        large.stats.files_skipped = 1;
        let text = report_text(&large, false);
        assert!(
            text.contains(
                "

1 file is larger than this scan reads, and was not scanned.
No threats \
                 found in what was scanned.
"
            ),
            "{text}"
        );
        large
            .stats
            .skipped_by_reason
            .insert(SkipReason::TooLargeToRead, 3);
        large
            .stats
            .skipped_by_reason
            .insert(SkipReason::HeldBack, 1);
        let text = report_text(&large, false);
        assert!(
            text.contains(
                "

1 file was held back by another program, and was not scanned.
3 files \
                 are larger than this scan reads, and were not scanned.
No threats found in \
                 what was scanned.
"
            ),
            "{text}"
        );

        // A folder that could not be opened is not one that lies too
        // deep and gets no line of its own here: a scan with its
        // caller's rights meets some on every computer. But the result
        // is about what was scanned.
        let closed = a_report(
            &[("/tree/closed", "access_denied")],
            &serde_json::json!({"access_denied": 1}),
            0,
        );
        let text = report_text(&closed, true);
        assert!(
            text.contains("not scanned.\n\nNo threats found in what was scanned.\n"),
            "{text}"
        );
        assert!(!text.contains("deeper"), "{text}");

        // A folder that another program held is said, apart from files.
        let mut folder_held = a_report(
            &[("/tree/held", "in_use")],
            &serde_json::json!({"in_use": 1}),
            0,
        );
        folder_held.stats.folders_held = 1;
        let text = report_text(&folder_held, false);
        assert!(
            text.contains(
                "\n\n1 folder was held by another program, and what is in it was not \
                 scanned.\nNo threats found in what was scanned.\n"
            ),
            "{text}"
        );

        // A file that could not be read for an everyday reason changes
        // nothing: it is one file, and it is named.
        let mut in_use: ScanReport = a_report(&[], &serde_json::json!({"in_use": 1}), 0);
        in_use.stats.files_skipped = 1;
        let text = report_text(&in_use, false);
        assert!(text.contains("\n\nNo threats found.\n"), "{text}");
        // A part of the scan that broke down does.
        in_use
            .stats
            .skipped_by_reason
            .insert(SkipReason::InternalError, 1);
        let text = report_text(&in_use, false);
        assert!(
            text.contains("\n\nNo threats found in what was scanned.\n"),
            "{text}"
        );
    }

    /// The line about the check of who signed a file: the list, whom
    /// the check asks, and then the numbers of a scan, in that order.
    /// What the service says it scans with has no numbers, so its line
    /// is how a report's line begins.
    #[test]
    fn the_line_about_signatures_says_whom_the_check_asks_before_the_numbers() {
        let check = |network| TrustCheckInfo {
            available: true,
            trust_list: "00".repeat(32),
            publishers: 2,
            network,
        };
        let list = "2 publishers on the trust list; the match of a bundle's rule yields to a \
                    valid signature of one";
        for (network, asks) in [
            (
                NetworkUse::Never,
                ". Whether a certificate was revoked is asked of nobody: only what Windows has \
                 stored counts",
            ),
            (
                NetworkUse::ListedSigners,
                ". Where Windows has nothing stored on whether a certificate of a listed \
                 publisher was revoked, the issuer's list is fetched",
            ),
            (
                NetworkUse::AsTheSystemSeesFit,
                ". Whether a certificate was revoked, Windows asks as it sees fit",
            ),
            // A report from before a check said it: the line as it was.
            (NetworkUse::NotSaid, ""),
        ] {
            let of_the_status = trust_summary(Some(&check(network)), None).unwrap();
            assert_eq!(of_the_status, format!("{list}{asks}"));
            let of_a_report = trust_summary(Some(&check(network)), Some((170, 169))).unwrap();
            assert_eq!(
                of_a_report,
                format!(
                    "{of_the_status}. Checked for 170 files, 169 of them signed by a trusted \
                     publisher"
                )
            );
            // A scan that asked about no file says no numbers.
            assert_eq!(
                trust_summary(Some(&check(network)), Some((0, 0))).unwrap(),
                of_the_status
            );
        }
        // Where signatures cannot be checked, nobody is asked anything,
        // and the line says the one thing.
        let nowhere = TrustCheckInfo {
            available: false,
            ..check(NetworkUse::AsTheSystemSeesFit)
        };
        assert_eq!(
            trust_summary(Some(&nowhere), Some((0, 0))).unwrap(),
            "signatures can only be checked on Windows, so no rule match yields to one"
        );
        assert!(trust_summary(None, None).is_none());
    }

    #[test]
    fn a_path_in_the_literal_form_is_printed_in_quotes() {
        // What makes a name one that Windows reads as something else can
        // be a space at its end.
        assert_eq!(
            shown_path(std::path::Path::new(r"\\?\C:\dir\invoice.exe ")),
            r#""\\?\C:\dir\invoice.exe ""#
        );
        assert_eq!(
            shown_path(std::path::Path::new(r"C:\dir\invoice.exe")),
            r"C:\dir\invoice.exe"
        );
        assert_eq!(
            shown_path(std::path::Path::new("/home/me/a file")),
            "/home/me/a file"
        );
    }

    #[test]
    fn digits_are_grouped_in_threes() {
        assert_eq!(group_digits(0), "0");
        assert_eq!(group_digits(999), "999");
        assert_eq!(group_digits(1000), "1,000");
        assert_eq!(group_digits(1_234_567), "1,234,567");
        assert_eq!(group_digits(u64::MAX), "18,446,744,073,709,551,615");
    }

    #[test]
    fn bytes_use_decimal_units() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(999), "999 B");
        assert_eq!(human_bytes(1000), "1.0 kB");
        assert_eq!(human_bytes(1_500_000), "1.5 MB");
        assert_eq!(human_bytes(2_000_000_000), "2.0 GB");
    }

    #[test]
    fn durations_pick_a_sensible_unit() {
        assert_eq!(human_duration(Duration::from_micros(830)), "0.8 ms");
        assert_eq!(human_duration(Duration::from_millis(7)), "7.0 ms");
        assert_eq!(human_duration(Duration::from_millis(250)), "250 ms");
        assert_eq!(human_duration(Duration::from_millis(1500)), "1.50 s");
        assert_eq!(human_duration(Duration::from_secs(125)), "2 min 5 s");
    }

    #[test]
    fn a_running_time_names_its_two_largest_units() {
        assert_eq!(human_uptime(0), "0 s");
        assert_eq!(human_uptime(59), "59 s");
        assert_eq!(human_uptime(60), "1 min 0 s");
        assert_eq!(human_uptime(3_599), "59 min 59 s");
        assert_eq!(human_uptime(3_600), "1 h 0 min");
        assert_eq!(human_uptime(86_399), "23 h 59 min");
        assert_eq!(human_uptime(86_400), "1 d 0 h");
        assert_eq!(human_uptime(u64::MAX), "213,503,982,334,601 d 7 h");
    }

    #[test]
    fn timestamps_are_rfc_3339() {
        assert_eq!(human_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(human_timestamp(1_800_000_000), "2027-01-15T08:00:00Z");
    }
}
