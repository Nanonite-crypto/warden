//! One thread's working state for a [`Scanner`], and the logic that turns one
//! file, with everything packed inside it, into a [`FileResult`].

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};
use std::path::Path;

use sha2::Digest;
use zip::ZipReadOptions;
use zip::read::Config;
use zip::unstable::read::ZipIterable;

use crate::Sha256;
use crate::archive::{self, Budget, Cap, ZipHint};
use crate::cancel::CancelToken;
use crate::detector::{DetectorError, FileView, Session};
use crate::file;
use crate::finding::{Finding, Member, Verdict};
use crate::places::{Answer, LeaveOut};
use crate::report::{Partial, PartialReason, SkipReason};
use crate::rights::{self, Rights, Whose};
use crate::scanner::Scanner;
use crate::trust::{ByName, TrustAnswer};

/// Read size for files that are hashed without being buffered.
pub(crate) const STREAM_CHUNK_BYTES: usize = 256 * 1024;
/// Buffers larger than this are released after the file that needed them,
/// so one huge file does not pin memory for the rest of the scan.
const RETAINED_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// How many examples are kept for each reason a file was scanned in part.
const EXAMPLES_PER_REASON: usize = 3;
/// How many findings are kept for one file. An archive can hold thousands of
/// members that all match; the strongest findings are the ones that stay.
pub(crate) const MAX_FINDINGS_PER_FILE: usize = 100;

/// The outcome of checking one file or one in-memory buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileResult {
    /// Number of bytes read.
    pub size: u64,
    /// SHA-256 of those bytes.
    pub sha256: Sha256,
    /// The decision.
    pub verdict: Verdict,
    /// What the detectors found, in the file and in anything packed inside
    /// it. At most 100 are kept; when there are more, the strongest stay.
    pub findings: Vec<Finding>,
    /// Findings left out because there were more than 100. They were never
    /// stronger than the ones that were kept.
    pub findings_omitted: u64,
    /// What was not examined, and why. Empty when the file was checked in
    /// full.
    pub partial: Vec<Partial>,
    /// What the check of the file's signature said, if it was asked. It is
    /// asked only when a finding that yields to a trusted signature would
    /// otherwise be reported.
    pub trust: Option<TrustAnswer>,
    /// Whether the file was unpacked as an archive.
    pub unpacked: bool,
    /// Archive members that were unpacked and checked, at every nesting
    /// level.
    pub members_scanned: u64,
    /// Total size of those members after unpacking, in bytes.
    pub member_bytes: u64,
}

/// What became of a file that a scan opened.
pub(crate) enum Looked {
    /// It was read and checked. With it comes what the question where
    /// the file is came to, when that is worth counting.
    Scanned(Box<FileResult>, Option<Unanswered>),
    /// The scan was cancelled while the file was being read, and the
    /// file was left: it is neither scanned nor skipped.
    Abandoned,
    /// It was not read, because it lies in a folder that the scan
    /// leaves out.
    LeftOut,
}

/// Why a file was scanned although the scan asked where it is, with
/// folders to leave out.
pub(crate) enum Unanswered {
    /// It lies in one of the folders, and has more than one name.
    MoreNames,
    /// The system did not say where it is, or how many names it has.
    NotTold(String),
}

/// Everything gathered while one file is being checked.
#[derive(Default)]
struct Collected {
    findings: Vec<Finding>,
    findings_omitted: u64,
    notes: BTreeMap<PartialReason, Notes>,
    trust: Option<TrustAnswer>,
    unpacked: bool,
    members_scanned: u64,
    member_bytes: u64,
    /// The scan was cancelled while the file's archive was being
    /// unpacked, and the rest of it was left.
    cut_short: bool,
}

#[derive(Default)]
struct Notes {
    count: u64,
    examples: Vec<String>,
}

impl Collected {
    /// Records that something could not be examined.
    fn note(&mut self, reason: PartialReason, detail: impl Into<String>) {
        let notes = self.notes.entry(reason).or_default();
        notes.count += 1;
        if notes.examples.len() < EXAMPLES_PER_REASON {
            notes.examples.push(detail.into());
        }
    }

    /// Keeps a finding, or, when the list is full, keeps it only in place of
    /// a weaker one. The verdict depends on the strongest finding, so the
    /// strongest findings must never be the ones dropped.
    fn find(&mut self, finding: Finding) {
        if self.findings.len() < MAX_FINDINGS_PER_FILE {
            self.findings.push(finding);
            return;
        }
        self.findings_omitted += 1;
        let weakest = self
            .findings
            .iter_mut()
            .min_by_key(|kept| kept.confidence)
            .filter(|kept| kept.confidence < finding.confidence);
        if let Some(weakest) = weakest {
            *weakest = finding;
        }
    }

    /// One entry per reason, with a few examples and a count of the rest.
    fn partial(notes: BTreeMap<PartialReason, Notes>) -> Vec<Partial> {
        notes
            .into_iter()
            .map(|(reason, notes)| {
                let mut detail = notes.examples.join("; ");
                let more = notes.count - notes.examples.len() as u64;
                if more > 0 {
                    detail.push_str(&format!("; and {more} more"));
                }
                Partial { reason, detail }
            })
            .collect()
    }
}

/// The file that a session has at hand, for what is asked about the
/// file itself and not about its bytes.
#[derive(Clone, Copy)]
struct AtHand<'a> {
    /// The file as it was read, still open.
    open: &'a std::fs::File,
    /// Whether the session opened it by its path. If not, it was handed
    /// over open, and its path is only what it is called.
    by_its_path: bool,
}

/// One thread's working state for a [`Scanner`]: a session for every
/// detector, and buffers that are reused from file to file.
///
/// Create one with [`Scanner::session`] to check many buffers or files from
/// the same thread without setting the detectors up again for each.
pub struct ScanSession<'s> {
    scanner: &'s Scanner,
    sessions: Vec<Box<dyn Session + 's>>,
    /// Content of the file being scanned.
    content: Vec<u8>,
    /// Scratch space for streaming reads.
    chunk: Vec<u8>,
    /// Unpacked archive members, one buffer per nesting level.
    members: Vec<Vec<u8>>,
    /// The flag of the scan that this session works for, if it works for
    /// one. A file that is being read when the flag goes up is left.
    cancel: Option<CancelToken>,
    /// The rights that files are opened with, if they are not the
    /// program's own.
    rights: Option<&'s dyn Rights>,
    /// Whether the path of a file that was handed over open may be
    /// gone by: only in a scan on what is open that reads with the
    /// rights of whoever asked for it.
    handed_by_name: bool,
    /// The folders that the scan leaves out, if it leaves any out.
    leave_out: Option<LeaveOut<'s>>,
    /// Whether the file at hand was left because of that flag.
    abandoned: bool,
}

impl<'s> ScanSession<'s> {
    pub(crate) fn new(scanner: &'s Scanner) -> Self {
        Self {
            scanner,
            sessions: scanner
                .detectors
                .iter()
                .map(|detector| detector.session())
                .collect(),
            content: Vec::new(),
            chunk: vec![0u8; STREAM_CHUNK_BYTES],
            members: Vec::new(),
            cancel: None,
            rights: None,
            handed_by_name: false,
            leave_out: None,
            abandoned: false,
        }
    }

    /// A session for a worker of a scan that `cancel` stops, that opens
    /// its files with `rights`, if there are any, and that leaves out
    /// what lies in the folders of `leave_out`, if there are any.
    pub(crate) fn for_scan(
        scanner: &'s Scanner,
        cancel: &CancelToken,
        rights: Option<&'s dyn Rights>,
        leave_out: Option<LeaveOut<'s>>,
    ) -> Self {
        Self {
            cancel: Some(cancel.clone()),
            rights,
            leave_out,
            ..Self::new(scanner)
        }
    }

    /// A session for a worker of a scan on what is open: as
    /// [`for_scan`](Self::for_scan), and told whose scan it is. A file
    /// that is handed to such a session open has a path that it is
    /// shown under, and whether anything may go by that path is what
    /// `whose` says.
    pub(crate) fn on_what_is_open(
        scanner: &'s Scanner,
        cancel: &CancelToken,
        whose: Whose<'s>,
        leave_out: Option<LeaveOut<'s>>,
    ) -> Self {
        Self {
            handed_by_name: whose.goes_by_names(),
            ..Self::for_scan(scanner, cancel, whose.rights(), leave_out)
        }
    }

    /// Whether the scan that this session works for was cancelled.
    fn stopped(&self) -> bool {
        self.cancel.as_ref().is_some_and(CancelToken::is_cancelled)
    }

    /// Checks a buffer that is already in memory.
    pub fn scan_bytes(&mut self, bytes: &[u8]) -> FileResult {
        let sha256 = crate::sha256(bytes);
        self.inspect(Path::new(""), None, bytes.len() as u64, sha256, Some(bytes))
    }

    /// Reads one file once, hashing it on the way, and checks it.
    ///
    /// # Errors
    ///
    /// Returns why the file could not be read, in the form the report uses
    /// for skipped files.
    pub fn scan_file(&mut self, path: &Path) -> Result<FileResult, (SkipReason, String)> {
        match self.scan_file_unless_cancelled(path)? {
            Looked::Scanned(result, _) => Ok(*result),
            // Only a session that works for a scan has a flag that can go
            // up, or folders to leave out, and a scan does not come this
            // way.
            Looked::Abandoned => Err((
                SkipReason::ReadError,
                "the scan was cancelled while the file was being read".to_owned(),
            )),
            Looked::LeftOut => Err((
                SkipReason::ReadError,
                "the file lies in a folder that the scan leaves out".to_owned(),
            )),
        }
    }

    /// Reads a file that is already open, once, hashing it on the way,
    /// and checks it: for a client that opens a file by other means
    /// than its path, such as by its name from an open folder
    /// ([`Tree`](crate::Tree)). `shown` is the path that the detectors
    /// are told of, and nothing is opened by it here.
    ///
    /// Before the first byte is read, what is open is asked what it is.
    /// The answers of a listing may be older than the opening: a file
    /// can have become one whose content a cloud service would have to
    /// fetch, and reading it would fetch it. Such a file is not read.
    ///
    /// # Errors
    ///
    /// As [`scan_file`](Self::scan_file), in the form that the report
    /// uses for skipped files: also if what is open is no file, or its
    /// content is not on this disk.
    pub fn scan_open(
        &mut self,
        shown: &Path,
        file: std::fs::File,
    ) -> Result<FileResult, (SkipReason, String)> {
        match self.scan_open_unless_cancelled(shown, file)? {
            Looked::Scanned(result, _) => Ok(*result),
            // Only a session that works for a scan has a flag that can
            // go up, or folders to leave out, and the worker of a scan
            // asks for more than this says.
            Looked::Abandoned => Err((
                SkipReason::ReadError,
                "the scan was cancelled while the file was being read".to_owned(),
            )),
            Looked::LeftOut => Err((
                SkipReason::ReadError,
                "the file lies in a folder that the scan leaves out".to_owned(),
            )),
        }
    }

    /// [`scan_open`](Self::scan_open) for the worker of a scan that
    /// walks on what is open: with everything that
    /// [`scan_file_unless_cancelled`](Self::scan_file_unless_cancelled)
    /// does with a file once it is open. A file is left if the scan was
    /// cancelled before it was done, and left out, unread, if it lies
    /// in a folder that the scan leaves out.
    pub(crate) fn scan_open_unless_cancelled(
        &mut self,
        shown: &Path,
        file: std::fs::File,
    ) -> Result<Looked, (SkipReason, String)> {
        self.abandoned = false;
        let about = file
            .metadata()
            .map_err(|error| (file::classify_io_error(&error), error.to_string()))?;
        if !about.is_file() {
            return Err((SkipReason::SpecialFile, "not a regular file".to_owned()));
        }
        if let Some(reason) = file::reason_not_to_read(&about) {
            return Err((reason, "content is not stored on this disk".to_owned()));
        }
        self.looked_at(shown, file, false)
    }

    /// What every scan does with a file once it is open, and has been
    /// asked what it is where that is asked: the question where it is,
    /// and the read.
    ///
    /// `by_its_path` is whether the session opened the file by `path`
    /// itself. A file that it was handed open was come to by other
    /// means, and `path` is then only what it is called.
    fn looked_at(
        &mut self,
        path: &Path,
        file: std::fs::File,
        by_its_path: bool,
    ) -> Result<Looked, (SkipReason, String)> {
        // Where the file is, is asked of what is open, with the
        // program's own rights, and before a byte of it is read: what
        // is read below is read through the handle that was asked.
        let unanswered = match self.leave_out.map(|leave_out| leave_out.file(&file)) {
            None | Some(Answer::Elsewhere) => None,
            Some(Answer::LeftOut) => return Ok(Looked::LeftOut),
            Some(Answer::MoreNames) => Some(Unanswered::MoreNames),
            Some(Answer::NotTold(why)) => Some(Unanswered::NotTold(why)),
        };
        Ok(match self.read_and_check(path, file, by_its_path)? {
            Some(result) => Looked::Scanned(Box::new(result), unanswered),
            None => Looked::Abandoned,
        })
    }

    /// [`scan_file`](Self::scan_file) for the worker of a scan.
    ///
    /// The file is left if the scan was cancelled before it was done: a
    /// large file is not read to its end and an archive is not unpacked
    /// to its last member for a scan that nobody waits for. Such a file
    /// is neither scanned nor skipped; the report of a cancelled scan
    /// says that it did not get to everything.
    ///
    /// What is not cut short is one pass of the detectors over one file
    /// or one member of an archive, which the limits on their sizes bound.
    ///
    /// And the file is left out, unread, if the scan has folders to
    /// leave out and the file lies in one: see
    /// [`places`](crate::places).
    pub(crate) fn scan_file_unless_cancelled(
        &mut self,
        path: &Path,
    ) -> Result<Looked, (SkipReason, String)> {
        self.abandoned = false;
        // The one moment at which the rights of the scan count for this
        // file: what is open is read from with no further question.
        let file = rights::with(self.rights, || file::open_for_scan(path))
            .map_err(|error| {
                (
                    SkipReason::InternalError,
                    format!(
                        "not opened: the rights that the scan was to read with could not be taken on: {error}"
                    ),
                )
            })?
            .map_err(|error| (file::classify_io_error(&error), error.to_string()))?;
        // With the program's own rights again from here on.
        self.looked_at(path, file, true)
    }

    /// Reads a file that is open, once, and checks it. `None` if the
    /// scan was cancelled before the file was done.
    fn read_and_check(
        &mut self,
        path: &Path,
        mut file: std::fs::File,
        by_its_path: bool,
    ) -> Result<Option<FileResult>, (SkipReason, String)> {
        let cancel = self.cancel.clone();
        let stopped = || cancel.as_ref().is_some_and(CancelToken::is_cancelled);
        let failed = |error: io::Error| (file::classify_io_error(&error), error.to_string());
        let mut hasher = sha2::Sha256::new();

        if !self.scanner.needs_content {
            let hashed =
                hash_stream(&mut file, &mut hasher, &mut self.chunk, &stopped).map_err(failed)?;
            let Some(size) = hashed else {
                return Ok(None);
            };
            let at_hand = AtHand {
                open: &file,
                by_its_path,
            };
            return Ok(Some(self.inspect(
                path,
                Some(at_hand),
                size,
                hasher.finalize().into(),
                None,
            )));
        }

        let limit = self.scanner.options.max_content_bytes;
        let mut content = std::mem::take(&mut self.content);
        content.clear();
        // Reading one byte past the limit tells us whether the file fits
        // without trusting the size the directory listing reported.
        let read = (&mut file)
            .take(limit.saturating_add(1))
            .read_to_end(&mut content);
        if let Err(error) = read {
            self.content = content;
            return Err(failed(error));
        }
        hasher.update(&content);

        if content.len() as u64 <= limit {
            let size = content.len() as u64;
            let at_hand = AtHand {
                open: &file,
                by_its_path,
            };
            let result = self.inspect(
                path,
                Some(at_hand),
                size,
                hasher.finalize().into(),
                Some(&content),
            );
            if content.capacity() <= RETAINED_BUFFER_BYTES {
                self.content = content;
            }
            return Ok((!self.abandoned).then_some(result));
        }

        // Too large to keep: let go of the buffer and finish the hash in a
        // streaming fashion.
        let already_read = content.len() as u64;
        drop(content);
        let hashed =
            hash_stream(&mut file, &mut hasher, &mut self.chunk, &stopped).map_err(failed)?;
        let Some(rest) = hashed else {
            return Ok(None);
        };
        let at_hand = AtHand {
            open: &file,
            by_its_path,
        };
        Ok(Some(self.inspect(
            path,
            Some(at_hand),
            already_read + rest,
            hasher.finalize().into(),
            None,
        )))
    }

    /// Runs the detectors over a file and, if it is an archive, over what
    /// is packed inside it.
    ///
    /// `at_hand` is the file itself, where there is one: bytes that
    /// were handed over in memory have none.
    fn inspect(
        &mut self,
        path: &Path,
        at_hand: Option<AtHand<'_>>,
        size: u64,
        sha256: Sha256,
        content: Option<&[u8]>,
    ) -> FileResult {
        let scanner = self.scanner;
        let mut collected = Collected::default();

        if content.is_none() && scanner.needs_content {
            collected.note(
                PartialReason::TooLarge,
                format!(
                    "larger than the content limit of {} bytes, so it was checked by hash only",
                    scanner.options.max_content_bytes
                ),
            );
        }
        let view = FileView::new(path, &[], size, &sha256, content);
        self.run_detectors(&view, None, at_hand, &mut collected);

        let archives = &scanner.options.archives;
        if let Some(content) = content
            && archives.enabled
            && archives.max_depth > 0
            && let Some(hint) = archive::zip_hint(content)
        {
            let mut budget = Budget::new(archives);
            let mut chain = Vec::new();
            self.unpack(path, content, hint, &mut chain, &mut budget, &mut collected);
        }
        self.abandoned = collected.cut_short;

        FileResult {
            size,
            sha256,
            verdict: scanner.policy.decide(&collected.findings),
            findings: collected.findings,
            findings_omitted: collected.findings_omitted,
            partial: Collected::partial(collected.notes),
            trust: collected.trust,
            unpacked: collected.unpacked,
            members_scanned: collected.members_scanned,
            member_bytes: collected.member_bytes,
        }
    }

    /// Hands one file or archive member to every detector.
    fn run_detectors(
        &mut self,
        view: &FileView<'_>,
        member: Option<&Member>,
        at_hand: Option<AtHand<'_>>,
        collected: &mut Collected,
    ) {
        // Everything the layers say about this one file or member. The
        // policy settles what counts while it is still together: a second
        // sign is a sign about the same bytes, not about a neighbour in the
        // same archive.
        let mut found = Vec::new();
        let detectors = self.scanner.detectors.iter();
        for (detector, session) in detectors.zip(&mut self.sessions) {
            if detector.needs_content() && view.content().is_none() {
                continue;
            }
            match session.inspect(view) {
                Ok(findings) => found.extend(findings),
                Err(error) => {
                    let reason = match error {
                        DetectorError::Failed(_) => PartialReason::DetectorError,
                        DetectorError::TimedOut(_) => PartialReason::Timeout,
                    };
                    let place = match member {
                        Some(member) => format!(" on {}", archive::display_chain(&member.path)),
                        None => String::new(),
                    };
                    collected.note(reason, format!("{}{place}: {error}", detector.id()));
                }
            }
        }
        let trust = self.ask_about_trust(view, &found, at_hand);
        self.scanner
            .policy
            .settle_with_trust(&mut found, trust.as_ref());
        if trust.is_some() {
            collected.trust = trust;
        }
        for mut finding in found {
            finding.member = member.cloned();
            collected.find(finding);
        }
    }

    /// Asks who signed the file, if there is somebody to ask, a file to ask
    /// about, and a reason to ask.
    ///
    /// A member of an archive is never asked about. Its bytes are not a
    /// file, and a signature on the archive around it does not cover it for
    /// certain: the structure that holds a signature has room for data the
    /// signature does not cover, and an archive can sit there.
    ///
    /// The check is handed the file as it was read, still open, and
    /// never opens it by its path. What it may do by a name besides
    /// follows from how the scan came to the file, and from whose scan
    /// it is. A file that the session opened by its path is the scan's
    /// to go to by that path, with the rights that it has. A file that
    /// was handed over open was come to by other means than its path.
    /// A scan for somebody whose rights it reads with may go by that
    /// path all the same, as they could. Any other goes by no name.
    fn ask_about_trust(
        &self,
        view: &FileView<'_>,
        found: &[Finding],
        at_hand: Option<AtHand<'_>>,
    ) -> Option<TrustAnswer> {
        let check = self.scanner.trust.as_ref()?;
        // Bytes that were handed over in memory, and what is packed
        // inside an archive, are no file that is open: nobody is asked
        // about them.
        let at_hand = at_hand?;
        if !self.scanner.policy.asks_about_trust(found) {
            return None;
        }
        let by_name = match (self.rights, at_hand.by_its_path || self.handed_by_name) {
            (Some(rights), _) => ByName::As(view.path(), rights),
            (None, true) => ByName::AsItself(view.path()),
            (None, false) => ByName::Never,
        };
        Some(check.check(at_hand.open, view.sha256(), by_name))
    }

    /// Unpacks a zip archive in memory and checks every member, going into
    /// archives inside it as far as the limits allow.
    ///
    /// `chain` holds the names of the enclosing archive members, and is the
    /// same again when this returns.
    fn unpack(
        &mut self,
        path: &Path,
        bytes: &[u8],
        hint: ZipHint,
        chain: &mut Vec<String>,
        budget: &mut Budget,
        collected: &mut Collected,
    ) {
        let scanner = self.scanner;
        let options = &scanner.options.archives;
        let place = |chain: &[String]| match chain {
            [] => String::new(),
            chain => format!("{}: ", archive::display_chain(chain)),
        };

        let mut zip = match ZipIterable::try_new(Cursor::new(bytes), Config::default()) {
            Ok(zip) => zip,
            Err(error) => {
                if hint == ZipHint::Declared {
                    collected.note(
                        archive::failure_reason(&error),
                        format!("{}not a readable zip archive ({error})", place(chain)),
                    );
                }
                return;
            }
        };
        let entries = match zip.files() {
            Ok(entries) => entries,
            Err(error) => {
                collected.note(
                    archive::failure_reason(&error),
                    format!(
                        "{}the list of members cannot be read ({error})",
                        place(chain)
                    ),
                );
                return;
            }
        };
        collected.unpacked = true;

        let depth = chain.len();
        let mut body = Cursor::new(bytes);
        let mut buffer = self.members.pop().unwrap_or_default();
        let read_options = ZipReadOptions::new().ignore_crc32(true);

        for entry in entries {
            if budget.spent {
                break;
            }
            if self.stopped() {
                // Nobody waits for the rest. The file is left as a whole:
                // half an archive is no result.
                collected.cut_short = true;
                break;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    // The directory is broken from here on; the iterator ends
                    // itself after an error.
                    collected.note(
                        archive::failure_reason(&error),
                        format!("{}the list of members is damaged ({error})", place(chain)),
                    );
                    continue;
                }
            };
            if budget.members == 0 {
                collected.note(
                    PartialReason::ArchiveLimit,
                    format!(
                        "{}more than {} archive members, so the rest was not unpacked",
                        place(chain),
                        options.max_members
                    ),
                );
                budget.spent = true;
                break;
            }
            budget.members -= 1;
            if !entry.is_file() {
                // Folders have no content, and a link inside an archive is
                // only the text of its target.
                continue;
            }

            let name = match entry.name() {
                Ok(name) => archive::display_name(&name),
                Err(_) => archive::display_name(&String::from_utf8_lossy(entry.name_raw())),
            };
            chain.push(name);

            if entry.encrypted() {
                collected.note(
                    PartialReason::EncryptedArchive,
                    format!("{} is password-protected", archive::display_chain(chain)),
                );
                chain.pop();
                continue;
            }

            let method = entry.compression();
            if !zip::SUPPORTED_COMPRESSION_METHODS.contains(&method) {
                collected.note(
                    PartialReason::UnsupportedCompression,
                    format!(
                        "{} is packed with a method that cannot be unpacked ({method})",
                        archive::display_chain(chain)
                    ),
                );
                chain.pop();
                continue;
            }

            let (allowed, cap) = archive::allowance(options, budget, entry.compressed_size());
            let mut reader = match entry.with_reader(&mut body, read_options.clone()) {
                Ok(reader) => reader,
                Err(error) => {
                    collected.note(
                        archive::failure_reason(&error),
                        format!(
                            "{} cannot be unpacked ({error})",
                            archive::display_chain(chain)
                        ),
                    );
                    chain.pop();
                    continue;
                }
            };
            buffer.clear();
            let read = (&mut reader)
                .take(allowed.saturating_add(1))
                .read_to_end(&mut buffer);
            drop(reader);

            if buffer.len() as u64 > allowed {
                // The member is larger than it may be. It was not unpacked in
                // full, so there is nothing trustworthy to check.
                budget.bytes = budget.bytes.saturating_sub(allowed);
                let what = match cap {
                    Cap::Member => format!(
                        "unpacks to more than {} bytes, the limit for one member",
                        options.max_member_bytes
                    ),
                    Cap::Ratio => format!(
                        "unpacks to more than {} times its packed size",
                        options.max_ratio
                    ),
                    Cap::Total => format!(
                        "would take the unpacked total past {} bytes, the limit for one file",
                        options.max_total_bytes
                    ),
                };
                collected.note(
                    PartialReason::ArchiveLimit,
                    format!("{} {what}", archive::display_chain(chain)),
                );
                chain.pop();
                if cap == Cap::Total {
                    budget.spent = true;
                    break;
                }
                continue;
            }
            if let Err(error) = read {
                if buffer.is_empty() {
                    collected.note(
                        PartialReason::DamagedArchive,
                        format!(
                            "{} is damaged and cannot be unpacked ({error})",
                            archive::display_chain(chain)
                        ),
                    );
                    chain.pop();
                    continue;
                }
                // A damaged member is still checked as far as it unpacked: a
                // deliberately broken tail must not be a way past the scanner.
                collected.note(
                    PartialReason::DamagedArchive,
                    format!(
                        "{} is damaged and was checked only as far as it unpacks ({error})",
                        archive::display_chain(chain)
                    ),
                );
            }

            let size = buffer.len() as u64;
            budget.bytes = budget.bytes.saturating_sub(size);
            collected.members_scanned += 1;
            collected.member_bytes += size;

            let sha256 = crate::sha256(&buffer);
            let member = Member {
                path: chain.clone(),
                size,
                sha256: warden_sigdb::hex::encode(&sha256),
            };
            let view = FileView::new(path, chain, size, &sha256, Some(&buffer));
            self.run_detectors(&view, Some(&member), None, collected);

            if let Some(hint) = archive::zip_hint(&buffer) {
                // `depth` counts the archives around this member's archive.
                if depth as u64 + 1 < u64::from(options.max_depth) {
                    self.unpack(path, &buffer, hint, chain, budget, collected);
                } else if hint == ZipHint::Declared {
                    collected.note(
                        PartialReason::ArchiveLimit,
                        format!(
                            "{} is an archive nested more than {} deep, so it was not unpacked",
                            archive::display_chain(chain),
                            options.max_depth
                        ),
                    );
                }
            }
            chain.pop();
        }

        if buffer.capacity() <= RETAINED_BUFFER_BYTES {
            self.members.push(buffer);
        }
    }
}

/// Feeds the rest of `reader` into `hasher`. Returns the number of bytes
/// read, or `None` if `stopped` said so before the end was reached. It is
/// asked before every piece that is read.
pub(crate) fn hash_stream(
    reader: &mut impl Read,
    hasher: &mut sha2::Sha256,
    chunk: &mut [u8],
    stopped: &dyn Fn() -> bool,
) -> io::Result<Option<u64>> {
    let mut total = 0u64;
    loop {
        if stopped() {
            return Ok(None);
        }
        match reader.read(chunk) {
            Ok(0) => return Ok(Some(total)),
            Ok(read) => {
                hasher.update(&chunk[..read]);
                total += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Confidence, ThreatCategory};

    fn finding(name: &str, confidence: Confidence) -> Finding {
        Finding::new(
            "test",
            name,
            ThreatCategory::Malware,
            confidence,
            Vec::new(),
        )
    }

    #[test]
    fn hashing_goes_to_the_end_unless_it_is_told_to_stop() {
        let mut chunk = vec![0u8; 1024];

        let mut hasher = sha2::Sha256::new();
        let bytes = [7u8; 5000];
        let read = hash_stream(&mut &bytes[..], &mut hasher, &mut chunk, &|| false).unwrap();
        assert_eq!(read, Some(5000));
        let digest: Sha256 = hasher.finalize().into();
        assert_eq!(digest, crate::sha256(&bytes));

        // A reader without an end, and a stop at the fourth time of asking.
        let asked = std::cell::Cell::new(0);
        let mut hasher = sha2::Sha256::new();
        let read = hash_stream(&mut io::repeat(0), &mut hasher, &mut chunk, &|| {
            asked.set(asked.get() + 1);
            asked.get() > 3
        })
        .unwrap();
        assert_eq!(read, None);
        assert_eq!(asked.get(), 4);
    }

    #[test]
    fn a_full_list_keeps_the_strongest_findings() {
        let mut collected = Collected::default();
        for index in 0..MAX_FINDINGS_PER_FILE {
            collected.find(finding(&format!("weak-{index}"), Confidence::Low));
        }
        collected.find(finding("strong", Confidence::High));
        collected.find(finding("another weak one", Confidence::Low));

        assert_eq!(collected.findings.len(), MAX_FINDINGS_PER_FILE);
        assert_eq!(collected.findings_omitted, 2);
        assert!(
            collected
                .findings
                .iter()
                .any(|kept| kept.name == "strong" && kept.confidence == Confidence::High)
        );
        assert!(
            !collected
                .findings
                .iter()
                .any(|kept| kept.name == "another weak one")
        );
    }

    #[test]
    fn notes_keep_a_few_examples_and_count_the_rest() {
        let mut collected = Collected::default();
        for index in 0..5 {
            collected.note(PartialReason::EncryptedArchive, format!("member {index}"));
        }
        collected.note(PartialReason::TooLarge, "too big");

        let partial = Collected::partial(collected.notes);
        assert_eq!(partial.len(), 2);
        assert_eq!(partial[0].reason, PartialReason::TooLarge);
        assert_eq!(partial[0].detail, "too big");
        assert_eq!(partial[1].reason, PartialReason::EncryptedArchive);
        assert_eq!(
            partial[1].detail,
            "member 0; member 1; member 2; and 2 more"
        );
    }
}
