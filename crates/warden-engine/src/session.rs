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
use crate::rights::Whose;
use crate::scanner::Scanner;
use crate::trust::{ByName, TrustAnswer};

/// Read size for files that are hashed without being buffered.
pub(crate) const STREAM_CHUNK_BYTES: usize = 256 * 1024;

/// How much of the part of a file that is kept for the detectors is
/// read in one piece. Each piece is a step of the scan for whoever
/// watches over it, and a scan that was told to stop leaves a file
/// between two.
pub(crate) const CONTENT_PIECE_BYTES: u64 = 4 * 1024 * 1024;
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
    /// Whose scan this session works for, if it is a scan on what is
    /// open. Only such a scan is handed rights, and only in such a scan
    /// is a file handed to a session whose path may be gone by.
    whose: Option<Whose<'s>>,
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
            whose: None,
            leave_out: None,
            abandoned: false,
        }
    }

    /// A session for a worker of a scan by paths that `cancel` stops.
    /// Such a scan opens its files by their paths, with the program's
    /// own rights, and leaves no folder out by where it is.
    pub(crate) fn for_scan(scanner: &'s Scanner, cancel: &CancelToken) -> Self {
        Self {
            cancel: Some(cancel.clone()),
            ..Self::new(scanner)
        }
    }

    /// A session for a worker of a scan on what is open that `cancel`
    /// stops and that leaves out what lies in the folders of
    /// `leave_out`, if there are any. Its files are handed to it open.
    /// Each has a path that it is shown under, and whether anything may
    /// go by that path, and with whose rights, is what `whose` says.
    pub(crate) fn on_what_is_open(
        scanner: &'s Scanner,
        cancel: &CancelToken,
        whose: Whose<'s>,
        leave_out: Option<LeaveOut<'s>>,
    ) -> Self {
        Self {
            cancel: Some(cancel.clone()),
            whose: Some(whose),
            leave_out,
            ..Self::new(scanner)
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

    /// [`scan_file`](Self::scan_file) for the worker of a scan by paths.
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
    /// No file is left out here: a scan by paths has no folders to
    /// leave out. Only a scan on what is open has, and its worker comes
    /// by [`scan_open_unless_cancelled`](Self::scan_open_unless_cancelled).
    pub(crate) fn scan_file_unless_cancelled(
        &mut self,
        path: &Path,
    ) -> Result<Looked, (SkipReason, String)> {
        self.abandoned = false;
        let file = file::open_for_scan(path)
            .map_err(|error| (file::classify_io_error(&error), error.to_string()))?;
        self.looked_at(path, file, true)
    }

    /// Reads a file that is open, once, and checks it. `None` if the
    /// scan was cancelled before the file was done.
    ///
    /// No more than [`max_file_bytes`](crate::ScanOptions::max_file_bytes)
    /// are read from it. A file that the system says is larger is left
    /// before its first byte, and one from which more comes is left
    /// where that shows.
    fn read_and_check(
        &mut self,
        path: &Path,
        mut file: std::fs::File,
        by_its_path: bool,
    ) -> Result<Option<FileResult>, (SkipReason, String)> {
        let cancel = self.cancel.clone();
        let stopped = || cancel.as_ref().is_some_and(CancelToken::is_cancelled);
        // A piece that was read is a step of the scan, for whoever
        // watches over it: a large file is many, and one that does not
        // come is none.
        let step = || {
            if let Some(cancel) = &cancel {
                cancel.step();
            }
        };
        let failed = |error: io::Error| (file::classify_io_error(&error), error.to_string());
        let at_most = self.scanner.options.max_file_bytes;
        let too_large = |said: Option<u64>| {
            (
                SkipReason::TooLargeToRead,
                match said {
                    Some(bytes) => format!(
                        "it has {bytes} bytes, and a scan reads no file of more than {at_most}"
                    ),
                    None => format!(
                        "more than {at_most} bytes came from it, which is as many as a scan \
                         reads of one file: it grew while it was read, or its size is not \
                         what the system says"
                    ),
                },
            )
        };
        // What the system says of the open file, before a byte of it is
        // read: a file of terabytes that holds nothing is not begun.
        // What it does not say is found out by reading.
        if let Ok(about) = file.metadata()
            && about.len() > at_most
        {
            return Err(too_large(Some(about.len())));
        }
        let mut hasher = sha2::Sha256::new();

        if !self.scanner.needs_content {
            let hashed = hash_stream(
                &mut file,
                &mut hasher,
                &mut self.chunk,
                at_most,
                &stopped,
                &step,
            )
            .map_err(failed)?;
            let size = match hashed {
                Hashed::ToItsEnd(size) => size,
                Hashed::Stopped => return Ok(None),
                Hashed::TooLong => return Err(too_large(None)),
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

        // Kept in memory up to the limit for content, and never more
        // than is read of a file at all.
        let limit = self.scanner.options.max_content_bytes.min(at_most);
        let mut content = std::mem::take(&mut self.content);
        content.clear();
        // Reading one byte past the limit tells us whether the file fits
        // without trusting the size the directory listing reported. It
        // is read a piece at a time: each piece is a step of the scan,
        // and a scan that was told to stop leaves the file between two.
        let read = read_in_pieces(
            &mut (&mut file).take(limit.saturating_add(1)),
            &mut content,
            CONTENT_PIECE_BYTES,
            &stopped,
            &step,
        );
        match read {
            Err(error) => {
                self.content = content;
                return Err(failed(error));
            }
            // Told to stop in the middle of it. The file is neither
            // scanned nor skipped, like one that the scan never came to.
            Ok(false) => {
                if content.capacity() <= RETAINED_BUFFER_BYTES {
                    self.content = content;
                }
                return Ok(None);
            }
            Ok(true) => {}
        }
        if content.len() as u64 > at_most {
            return Err(too_large(None));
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
        let hashed = hash_stream(
            &mut file,
            &mut hasher,
            &mut self.chunk,
            at_most - already_read,
            &stopped,
            &step,
        )
        .map_err(failed)?;
        let rest = match hashed {
            Hashed::ToItsEnd(rest) => rest,
            Hashed::Stopped => return Ok(None),
            Hashed::TooLong => return Err(too_large(None)),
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
    /// follows from whose scan it is. In a scan on what is open that
    /// is said outright: such a scan goes by a file's path with the
    /// rights that it was handed, or with the program's own where
    /// those are the rights of whoever asked for it, or not at all.
    /// Outside of one, a file that the session opened by its path is
    /// gone to by that path, with the program's own rights, which is
    /// how it was come to. And a file that was handed open to a session
    /// of no scan was come to by other means: nothing goes by its path.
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
        let by_name = match self.whose {
            Some(Whose::Theirs(rights)) => ByName::As(view.path(), rights),
            Some(Whose::OwnAndTheirs) => ByName::AsItself(view.path()),
            Some(Whose::Own) => ByName::Never,
            None if at_hand.by_its_path => ByName::AsItself(view.path()),
            None => ByName::Never,
        };
        Some(check.check_while(at_hand.open, view.sha256(), by_name, &|| self.stopped()))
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
            // A member of an archive is a step of the scan.
            if let Some(cancel) = &self.cancel {
                cancel.step();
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

/// What became of hashing a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hashed {
    /// It was read to its end, which came after this many bytes.
    ToItsEnd(u64),
    /// Whoever asked said to stop before the end was reached.
    Stopped,
    /// More bytes came than were to be read.
    TooLong,
}

/// Reads `reader` to its end into `content`, `piece` bytes at a time.
/// `step` is told of every piece that was read, the last one and an
/// empty one included, and `stopped` is asked after every piece that
/// was not the last. Returns whether the end was reached: `false` is a
/// reading that was told to stop, with what it had read in `content`.
pub(crate) fn read_in_pieces(
    reader: &mut impl Read,
    content: &mut Vec<u8>,
    piece: u64,
    stopped: &dyn Fn() -> bool,
    step: &dyn Fn(),
) -> io::Result<bool> {
    let piece = piece.max(1);
    loop {
        let read = reader.by_ref().take(piece).read_to_end(content)? as u64;
        step();
        // A piece that came short was the last one.
        if read < piece {
            return Ok(true);
        }
        if stopped() {
            return Ok(false);
        }
    }
}

/// Feeds the rest of `reader` into `hasher`, which is to be no more
/// than `at_most` bytes. `stopped` is asked before every piece that is
/// read, and `step` is told of every piece that was.
pub(crate) fn hash_stream(
    reader: &mut impl Read,
    hasher: &mut sha2::Sha256,
    chunk: &mut [u8],
    at_most: u64,
    stopped: &dyn Fn() -> bool,
    step: &dyn Fn(),
) -> io::Result<Hashed> {
    let mut total = 0u64;
    loop {
        if stopped() {
            return Ok(Hashed::Stopped);
        }
        match reader.read(chunk) {
            Ok(0) => return Ok(Hashed::ToItsEnd(total)),
            Ok(read) => {
                total += read as u64;
                // Said before the piece is hashed: what goes over is
                // not what the hash would be of.
                if total > at_most {
                    return Ok(Hashed::TooLong);
                }
                hasher.update(&chunk[..read]);
                step();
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
        let steps = std::cell::Cell::new(0);
        let step = || steps.set(steps.get() + 1);
        let read = hash_stream(
            &mut &bytes[..],
            &mut hasher,
            &mut chunk,
            u64::MAX,
            &|| false,
            &step,
        )
        .unwrap();
        assert_eq!(read, Hashed::ToItsEnd(5000));
        let digest: Sha256 = hasher.finalize().into();
        assert_eq!(digest, crate::sha256(&bytes));
        // A step for each piece that was read: four whole ones and the
        // rest.
        assert_eq!(steps.get(), 5);

        // A reader without an end, and a stop at the fourth time of asking.
        let asked = std::cell::Cell::new(0);
        let mut hasher = sha2::Sha256::new();
        let read = hash_stream(
            &mut io::repeat(0),
            &mut hasher,
            &mut chunk,
            u64::MAX,
            &|| {
                asked.set(asked.get() + 1);
                asked.get() > 3
            },
            &|| {},
        )
        .unwrap();
        assert_eq!(read, Hashed::Stopped);
        assert_eq!(asked.get(), 4);
    }

    #[test]
    fn content_is_read_a_piece_at_a_time_and_left_between_two_when_told_to_stop() {
        let bytes: Vec<u8> = (0..2500_u32)
            .map(|number| u8::try_from(number % 251).unwrap())
            .collect();
        let steps = std::cell::Cell::new(0_u32);
        let read = |from: &[u8], piece: u64, stop_after: u32| {
            steps.set(0);
            let mut content = vec![9_u8; 3];
            let mut reader = from;
            let to_its_end = read_in_pieces(
                &mut reader,
                &mut content,
                piece,
                &|| steps.get() >= stop_after,
                &|| steps.set(steps.get() + 1),
            )
            .unwrap();
            // What was in the buffer before stays in front of it.
            assert_eq!(content[..3], [9, 9, 9]);
            (to_its_end, content.split_off(3), steps.get())
        };
        let never = u32::MAX;
        // Two whole pieces and a short one: three steps, and the bytes
        // as they are.
        assert_eq!(read(&bytes, 1000, never), (true, bytes.clone(), 3));
        // Whole pieces only: the empty piece after them says that this
        // was the end.
        assert_eq!(
            read(&bytes[..2000], 1000, never),
            (true, bytes[..2000].to_vec(), 3)
        );
        // Less than a piece, and nothing at all: one step each.
        assert_eq!(
            read(&bytes[..999], 1000, never),
            (true, bytes[..999].to_vec(), 1)
        );
        assert_eq!(read(&[], 1000, never), (true, Vec::new(), 1));
        // Told to stop: left after the piece at hand, and no later.
        assert_eq!(read(&bytes, 1000, 1), (false, bytes[..1000].to_vec(), 1));
        assert_eq!(read(&bytes, 1000, 2), (false, bytes[..2000].to_vec(), 2));
        // Nobody is asked after the last piece: what was read to its
        // end is read.
        assert_eq!(
            read(&bytes[..999], 1000, 0),
            (true, bytes[..999].to_vec(), 1)
        );
        assert_eq!(read(&bytes, 1000, 3), (true, bytes.clone(), 3));
        // A piece of no bytes is read as one of one byte, and comes to
        // an end.
        assert_eq!(read(&bytes[..3], 0, never), (true, bytes[..3].to_vec(), 4));
    }

    /// A scan that is told to stop while it reads what it keeps of a
    /// file leaves the file: half of a file is not checked as if it
    /// were the file.
    #[test]
    fn a_file_whose_content_is_being_read_when_its_scan_is_told_to_stop_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let file_of = |name: &str, bytes: u64| {
            let path = dir.path().join(name);
            // Never written: it has its length, and reads as zeros.
            std::fs::File::create(&path)
                .unwrap()
                .set_len(bytes)
                .unwrap();
            path
        };
        // Archives are unpacked, so the content of every file is kept.
        let scanner = Scanner::builder().build();
        // The scan is told to stop before the files are begun. Nobody
        // is asked after the last piece of a file, so a file of less
        // than a piece is read and checked all the same.
        let cancel = CancelToken::new();
        cancel.cancel();
        let mut session = ScanSession::for_scan(&scanner, &cancel);
        let small = file_of("small.bin", CONTENT_PIECE_BYTES - 1);
        match session.scan_file_unless_cancelled(&small) {
            Ok(Looked::Scanned(result, _)) => assert_eq!(result.size, CONTENT_PIECE_BYTES - 1),
            _ => panic!("a file of less than a piece was not read to its end"),
        }
        // A file of more than a piece is left after its first piece,
        // and not checked by the piece that was read.
        let large = file_of("large.bin", CONTENT_PIECE_BYTES + 1);
        let steps = cancel.steps();
        assert!(matches!(
            session.scan_file_unless_cancelled(&large),
            Ok(Looked::Abandoned)
        ));
        assert_eq!(cancel.steps() - steps, 1, "one piece, and no more");
    }

    #[test]
    fn hashing_stops_where_more_comes_than_was_to_be_read() {
        let mut chunk = vec![0u8; 1024];
        let bytes = [7u8; 5000];
        let mut hashed = |at_most: u64| {
            let mut hasher = sha2::Sha256::new();
            hash_stream(
                &mut &bytes[..],
                &mut hasher,
                &mut chunk,
                at_most,
                &|| false,
                &|| {},
            )
            .unwrap()
        };
        // As many as there are is not too many, and one fewer is.
        assert_eq!(hashed(5000), Hashed::ToItsEnd(5000));
        assert_eq!(hashed(4999), Hashed::TooLong);
        assert_eq!(hashed(0), Hashed::TooLong);
        // A reader without an end is left as soon as that shows: with
        // the piece that goes over, and no later.
        let read = std::cell::Cell::new(0u64);
        let mut endless = io::repeat(0);
        let mut counted = io::Read::by_ref(&mut endless).take(u64::MAX);
        let mut hasher = sha2::Sha256::new();
        let outcome = hash_stream(
            &mut counted,
            &mut hasher,
            &mut chunk,
            3000,
            &|| false,
            &|| read.set(read.get() + 1),
        )
        .unwrap();
        assert_eq!(outcome, Hashed::TooLong);
        // Two pieces fit, and the third went over.
        assert_eq!(read.get(), 2);
        assert_eq!(u64::MAX - counted.limit(), 3 * 1024);
        // An empty stream has its end at once.
        let mut hasher = sha2::Sha256::new();
        assert_eq!(
            hash_stream(
                &mut io::empty(),
                &mut hasher,
                &mut chunk,
                0,
                &|| false,
                &|| {}
            )
            .unwrap(),
            Hashed::ToItsEnd(0)
        );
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
