//! What the tests of the service share.
//!
//! Nothing here is malware. A "threat" is a few harmless bytes whose hash
//! a throwaway signature database names, so that a scan has something to
//! find without a file on the disk that a resident antivirus would take
//! away.

#![allow(clippy::unwrap_used, dead_code)]

#[cfg(windows)]
pub mod second;

use std::fs;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use warden_engine::{
    ByName, Confidence, Detector, DetectorError, FileView, Finding, HashDetector, Rights,
    ScanOptions, Scanner, Session, Sha256, ThreatCategory, TrustAnswer, TrustCheck, TrustCheckInfo,
};
use warden_ipc::{Client, Identity, Timeouts, memory};
use warden_service::places::{
    Listed, Listing, Named, NotOpened, NotStarted, Place, Places, Started, System, Tree, Unopened,
};
use warden_service::{Config, Known, Own, Server, Withheld};
use warden_sigdb::{Category, SigDb, SigDbBuilder};

/// Deterministic, harmless file content.
pub fn fixture(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(1);
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

/// The harmless bytes that the test database calls a threat. Each number
/// gives another file, and the database names them all.
pub fn threat(number: u32) -> Vec<u8> {
    fixture(1_000_000 + number, 48)
}

/// How many different threats the database names.
pub const THREATS: u32 = 4_000;

/// A signature database that names every [`threat`], as bytes.
///
/// It says that it was made at one fixed moment. A database says when it
/// was made, a scan's report passes that on, and two that were made a
/// second apart would make two reports differ that a test compares.
pub fn database_bytes() -> Vec<u8> {
    let mut builder = SigDbBuilder::new().with_created_unix_secs(1_700_000_000);
    for number in 0..THREATS {
        builder
            .add(
                warden_engine::sha256(&threat(number)),
                "Test.Service",
                Category::Malware,
            )
            .unwrap();
    }
    builder.build().unwrap().0
}

fn hash_detector() -> HashDetector {
    HashDetector::with_database(Arc::new(SigDb::from_bytes(database_bytes()).unwrap()))
}

/// A scanner that knows the threats and nothing else.
pub fn scanner() -> Scanner {
    Scanner::builder().detector(hash_detector()).build()
}

/// A detector that finds nothing and takes its time over every file, so
/// that a scan lasts long enough to be cancelled.
pub struct Slow(pub Duration);

impl Detector for Slow {
    fn id(&self) -> &'static str {
        "slow"
    }

    fn session(&self) -> Box<dyn Session + '_> {
        Box::new(self)
    }
}

impl Session for &Slow {
    fn inspect(&mut self, _file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        thread::sleep(self.0);
        Ok(Vec::new())
    }
}

/// A detector that finds nothing, and that does something of the
/// test's when a reader of a scan sets itself up: once, and before
/// that reader takes its first file. A scan by paths has no other
/// place at which a test can step in before an opening. Not once a
/// file is open: on Windows a folder with an open file in it is not
/// moved, and moving a folder is what the test is there to do.
pub struct BeforeItsFirstFile {
    does: Box<dyn Fn() + Send + Sync>,
    done: std::sync::atomic::AtomicBool,
}

impl Detector for BeforeItsFirstFile {
    fn id(&self) -> &'static str {
        "before-its-first-file"
    }

    fn session(&self) -> Box<dyn Session + '_> {
        if !self.done.swap(true, Ordering::SeqCst) {
            (self.does)();
        }
        Box::new(FindsNothing)
    }
}

struct FindsNothing;

impl Session for FindsNothing {
    fn inspect(&mut self, _file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        Ok(Vec::new())
    }
}

/// A detector that finds nothing and has something done before every
/// file that it is shown, with the path that the file is shown under:
/// where a test lets a scan go on file by file.
pub struct BeforeEveryFile {
    does: Box<dyn Fn(&Path) + Send + Sync>,
}

impl Detector for BeforeEveryFile {
    fn id(&self) -> &'static str {
        "before-every-file"
    }

    fn session(&self) -> Box<dyn Session + '_> {
        Box::new(self)
    }
}

impl Session for &BeforeEveryFile {
    fn inspect(&mut self, file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        (self.does)(file.path());
        Ok(Vec::new())
    }
}

/// A scanner that knows the threats, with one reader, and with `does`
/// done before every file that the reader checks, with the path that
/// the file is shown under.
pub fn scanner_that_steps_in_before_every_file(
    does: impl Fn(&Path) + Send + Sync + 'static,
) -> Scanner {
    Scanner::builder()
        .detector(hash_detector())
        .detector(BeforeEveryFile {
            does: Box::new(does),
        })
        .options(ScanOptions {
            threads: 1,
            ..ScanOptions::default()
        })
        .build()
}

/// A scanner that knows the threats, with one reader, and with `does`
/// done before that reader takes its first file.
pub fn scanner_that_steps_in_before_its_first_file(
    does: impl Fn() + Send + Sync + 'static,
) -> Scanner {
    Scanner::builder()
        .detector(hash_detector())
        .detector(BeforeItsFirstFile {
            does: Box::new(does),
            done: std::sync::atomic::AtomicBool::new(false),
        })
        .options(ScanOptions {
            threads: 1,
            ..ScanOptions::default()
        })
        .build()
}

/// A scanner with one worker that takes `per_file` over every file.
pub fn slow_scanner(per_file: Duration) -> Scanner {
    Scanner::builder()
        .detector(hash_detector())
        .detector(Slow(per_file))
        .options(ScanOptions {
            threads: 1,
            ..ScanOptions::default()
        })
        .build()
}

/// Fills `dir` with `clean` harmless files and `threats` files that the
/// database names.
pub fn tree(dir: &Path, clean: u32, threats: u32) {
    assert!(threats <= THREATS);
    fs::create_dir_all(dir.join("clean")).unwrap();
    fs::create_dir_all(dir.join("found")).unwrap();
    for number in 0..clean {
        fs::write(
            dir.join("clean").join(format!("{number:05}.bin")),
            fixture(number, 64),
        )
        .unwrap();
    }
    for number in 0..threats {
        fs::write(
            dir.join("found").join(format!("{number:05}.bin")),
            threat(number),
        )
        .unwrap();
    }
}

/// A path as a request names it.
pub fn text(path: &Path) -> String {
    path.to_str().unwrap().to_owned()
}

/// A folder for a test, and its path. The folder is there for as long as
/// the first of the two is kept.
pub fn folder() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    (dir, path)
}

/// Something that keeps a file from being opened for a reason that is
/// no refusal, until it is dropped: what another program does that
/// holds a file for a moment.
///
/// On Windows it is the file itself, opened so that nobody else may
/// open it. Elsewhere there is no such opening, and a folder where the
/// file is to be does the same to whoever wants to open the file. On
/// Windows a folder there would be a refusal.
pub struct Held {
    #[cfg(windows)]
    _file: fs::File,
    #[cfg(not(windows))]
    folder: PathBuf,
}

impl Held {
    /// Holds the file at `path`, which need not be there.
    pub fn at(path: &Path) -> Self {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            Self {
                _file: fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .share_mode(0)
                    .open(path)
                    .unwrap(),
            }
        }
        #[cfg(not(windows))]
        {
            fs::create_dir(path).unwrap();
            Self {
                folder: path.to_path_buf(),
            }
        }
    }
}

#[cfg(not(windows))]
impl Drop for Held {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.folder);
    }
}

/// A service with `scanner` that says nothing of what it does.
pub fn server(scanner: Scanner, config: Config) -> Arc<Server> {
    Arc::new(Server::new(scanner, config, Box::new(|_| {})))
}

/// A service with `scanner` that writes what it does into the list that
/// is returned with it.
pub fn server_with_log(
    scanner: Scanner,
    config: Config,
) -> (Arc<Server>, Arc<std::sync::Mutex<Vec<String>>>) {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let server = Arc::new(Server::new(
        scanner,
        config,
        Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
    ));
    (server, lines)
}

/// A service with `scanner` that keeps its state in `folder`, and
/// writes what it does into the list that is returned with it.
pub fn server_keeping(
    scanner: Scanner,
    config: Config,
    folder: &Path,
) -> (Arc<Server>, Arc<std::sync::Mutex<Vec<String>>>) {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let server = Arc::new(
        Server::new(
            scanner,
            config,
            Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
        )
        .keeping_state_in(folder),
    );
    (server, lines)
}

/// A service with `scanner` that keeps its state in `folder` as one
/// does that runs with more rights than its callers: every file is
/// shown to `vet` before it is used. What the service does goes into
/// the list that is returned with it.
pub fn server_keeping_closed(
    scanner: Scanner,
    config: Config,
    folder: &Path,
    vet: &warden_service::state::KeptVetting,
) -> (Arc<Server>, Arc<std::sync::Mutex<Vec<String>>>) {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let server = Arc::new(
        Server::new(
            scanner,
            config,
            Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
        )
        .keeping_closed_state_in(folder, Arc::clone(vet)),
    );
    (server, lines)
}

/// A zip archive with these members, as bytes.
pub fn zip_of(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in members {
        writer.start_file(*name, options).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// One conversation with `server` in memory: the service's side runs on a
/// thread of its own, and the caller's end is returned before `hello`.
pub fn connection(server: &Arc<Server>) -> (memory::Stream, JoinHandle<()>) {
    let (near, far) = memory::pair();
    let server = Arc::clone(server);
    (near, thread::spawn(move || server.handle(far)))
}

/// One conversation with `server` in memory, after `hello`.
pub fn caller(server: &Arc<Server>) -> (Client<memory::Stream>, JoinHandle<()>) {
    let (near, service) = connection(server);
    (Client::connect(near, "test").unwrap(), service)
}

/// A user without an administrator's rights, by a name that the test
/// makes up.
pub fn user(name: &str) -> Identity {
    Identity {
        user: name.to_owned(),
        administrator: false,
    }
}

/// A caller with an administrator's rights, by a name that the test
/// makes up.
pub fn administrator(name: &str) -> Identity {
    Identity {
        user: name.to_owned(),
        administrator: true,
    }
}

thread_local! {
    /// Whether this thread has the stand-in rights on.
    static RIGHTS_ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the calling thread has a [`Counted`] on.
pub fn rights_are_on() -> bool {
    RIGHTS_ON.get()
}

/// Rights that change nothing about what a thread may open, and keep
/// count: how often they were taken on and laid down. They can be told
/// after how many times they stop letting themselves be taken on.
pub struct Counted {
    left: AtomicUsize,
    taken: AtomicUsize,
    laid_down: AtomicUsize,
}

impl Counted {
    /// Rights that can be taken on as often as anybody likes.
    pub fn new() -> Arc<Self> {
        Self::that_last(usize::MAX)
    }

    /// Rights that can be taken on `times` times, and refuse after.
    pub fn that_last(times: usize) -> Arc<Self> {
        Arc::new(Self {
            left: AtomicUsize::new(times),
            taken: AtomicUsize::new(0),
            laid_down: AtomicUsize::new(0),
        })
    }

    /// How often they were taken on. Every time has to have been
    /// followed by laying them down.
    pub fn taken(&self) -> usize {
        let taken = self.taken.load(Ordering::SeqCst);
        assert_eq!(self.laid_down.load(Ordering::SeqCst), taken);
        taken
    }
}

impl Rights for Counted {
    fn take_on(&self) -> io::Result<()> {
        self.left
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .map_err(|_| io::Error::other("the stand-in refuses"))?;
        assert!(!RIGHTS_ON.replace(true), "taken on twice on one thread");
        self.taken.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn lay_down(&self) {
        assert!(RIGHTS_ON.replace(false), "laid down without being on");
        self.laid_down.fetch_add(1, Ordering::SeqCst);
    }
}

/// A detector that finds nothing and insists on being run with the
/// service's own rights.
pub struct AsItself;

impl Detector for AsItself {
    fn id(&self) -> &'static str {
        "as-itself"
    }

    fn session(&self) -> Box<dyn Session + '_> {
        assert!(!rights_are_on(), "a detector was set up with the rights on");
        Box::new(self)
    }
}

impl Session for &AsItself {
    fn inspect(&mut self, _file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        assert!(!rights_are_on(), "a detector ran with the rights on");
        Ok(Vec::new())
    }
}

/// A scanner that knows the threats, and whose detectors check that
/// they run with the service's own rights.
pub fn scanner_that_checks_its_rights() -> Scanner {
    Scanner::builder()
        .detector(hash_detector())
        .detector(AsItself)
        .build()
}

/// What a connection of a test says when the service asks for its
/// caller's rights.
#[derive(Clone)]
pub enum Lends {
    /// Rights that are the service's own: nothing to take on.
    Own,
    /// These.
    These(Arc<dyn Rights>),
    /// None: the caller only let itself be looked at.
    Nothing,
    /// None: the system did not hand them over.
    Fails,
}

/// The service's end of a connection in memory whose caller is somebody
/// in particular. The service asks its connection who is calling, and
/// this one says what the test told it to.
pub struct From {
    stream: memory::Stream,
    who: Identity,
    lends: Lends,
}

impl Read for From {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buffer)
    }
}

impl Write for From {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Timeouts for From {
    fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(limit)
    }

    fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(limit)
    }
}

impl Known for From {
    fn who(&mut self) -> io::Result<Identity> {
        Ok(self.who.clone())
    }

    fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld> {
        match &self.lends {
            Lends::Own => Ok(Arc::new(Own)),
            Lends::These(rights) => Ok(Arc::clone(rights)),
            Lends::Nothing => Err(Withheld::ByTheCaller),
            Lends::Fails => Err(Withheld::BySystem(io::Error::other(
                "the stand-in for the system refuses",
            ))),
        }
    }
}

/// The service's end of a connection in memory whose caller is somebody
/// in particular, with a look at every piece that the service writes
/// before it goes: `before` is shown the piece, and if it answers with
/// an error, that is what becomes of the write. A test sees with it
/// what was so at the moment the service said something, and can have
/// the caller be gone at that moment.
pub struct Watched<F> {
    inner: From,
    before: F,
}

impl<F> Read for Watched<F> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl<F: FnMut(&[u8]) -> io::Result<()>> Write for Watched<F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (self.before)(bytes)?;
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<F> Timeouts for Watched<F> {
    fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(limit)
    }

    fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(limit)
    }
}

impl<F> Known for Watched<F> {
    fn who(&mut self) -> io::Result<Identity> {
        self.inner.who()
    }

    fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld> {
        self.inner.rights()
    }
}

/// One conversation with `server` in memory, with a caller that the
/// service takes for `who`, and with `before` shown every piece that
/// the service writes: the caller's end before `hello`, and the
/// service's thread.
pub fn connection_watched<F>(
    server: &Arc<Server>,
    who: Identity,
    before: F,
) -> (memory::Stream, JoinHandle<()>)
where
    F: FnMut(&[u8]) -> io::Result<()> + Send + 'static,
{
    let (near, far) = memory::pair();
    let server = Arc::clone(server);
    let stream = Watched {
        inner: From {
            stream: far,
            who,
            lends: Lends::Own,
        },
        before,
    };
    (near, thread::spawn(move || server.handle(stream)))
}

/// The service's end of a connection in memory that does not say who
/// is at its other end.
pub struct Nameless(memory::Stream);

impl Read for Nameless {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Nameless {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Timeouts for Nameless {
    fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(limit)
    }

    fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(limit)
    }
}

impl Known for Nameless {
    fn who(&mut self) -> io::Result<Identity> {
        Err(io::Error::other("the stand-in does not say"))
    }

    fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld> {
        Err(Withheld::BySystem(io::Error::other(
            "the stand-in does not say",
        )))
    }
}

/// One conversation with `server` in memory whose connection does not
/// say who the caller is: the caller's end before `hello`, and the
/// service's thread.
pub fn connection_of_nobody(server: &Arc<Server>) -> (memory::Stream, JoinHandle<()>) {
    let (near, far) = memory::pair();
    let server = Arc::clone(server);
    (near, thread::spawn(move || server.handle(Nameless(far))))
}

/// The service's end of a connection in memory whose caller runs below
/// the level of an ordinary program, as the system would say it on
/// Windows.
pub struct TooLow(memory::Stream);

impl Read for TooLow {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for TooLow {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Timeouts for TooLow {
    fn set_read_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(limit)
    }

    fn set_write_timeout(&mut self, limit: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(limit)
    }
}

impl Known for TooLow {
    fn who(&mut self) -> io::Result<Identity> {
        Err(warden_service::BelowOrdinary.into())
    }

    fn rights(&mut self) -> Result<Arc<dyn Rights>, Withheld> {
        Err(Withheld::BySystem(warden_service::BelowOrdinary.into()))
    }
}

/// One conversation with `server` in memory with such a caller: the
/// caller's end before `hello`, and the service's thread.
pub fn connection_from_below(server: &Arc<Server>) -> (memory::Stream, JoinHandle<()>) {
    let (near, far) = memory::pair();
    let server = Arc::clone(server);
    (near, thread::spawn(move || server.handle(TooLow(far))))
}

/// One conversation with `server` in memory, with a caller that the
/// service takes for `who`: the caller's end before `hello`, and the
/// service's thread.
pub fn connection_from(server: &Arc<Server>, who: Identity) -> (memory::Stream, JoinHandle<()>) {
    connection_lending(server, who, Lends::Own)
}

/// The same, with a say in what the connection answers when the service
/// asks for its caller's rights.
pub fn connection_lending(
    server: &Arc<Server>,
    who: Identity,
    lends: Lends,
) -> (memory::Stream, JoinHandle<()>) {
    let (near, far) = memory::pair();
    let server = Arc::clone(server);
    let stream = From {
        stream: far,
        who,
        lends,
    };
    (near, thread::spawn(move || server.handle(stream)))
}

/// One conversation with `server` in memory, after `hello`, with a
/// caller that the service takes for `who` and whose connection lends
/// what the test says.
pub fn caller_lending(
    server: &Arc<Server>,
    who: Identity,
    lends: Lends,
) -> (Client<memory::Stream>, JoinHandle<()>) {
    let (near, service) = connection_lending(server, who, lends);
    (Client::connect(near, "test").unwrap(), service)
}

/// One conversation with `server` in memory, after `hello`, with a
/// caller that the service takes for `who`.
pub fn caller_from(
    server: &Arc<Server>,
    who: Identity,
) -> (Client<memory::Stream>, JoinHandle<()>) {
    let (near, service) = connection_from(server, who);
    (Client::connect(near, "test").unwrap(), service)
}

/// What a file holds that the detector below finds, and what makes that
/// detector fail as a detector with a fault in it does.
pub const PUBLISHED: &[u8] = b"WARDEN-TEST-MATCHES-A-PUBLISHED-RULE";
pub const FAULT: &[u8] = b"WARDEN-TEST-MAKES-THE-DETECTOR-FAIL";

/// A detector whose finding gives way to who signed the file, as the
/// match of a published rule does.
pub struct GivesWay;

impl Detector for GivesWay {
    fn id(&self) -> &'static str {
        "gives-way"
    }

    fn needs_content(&self) -> bool {
        true
    }

    fn session(&self) -> Box<dyn Session + '_> {
        Box::new(self)
    }
}

impl Session for &GivesWay {
    fn inspect(&mut self, file: &FileView<'_>) -> Result<Vec<Finding>, DetectorError> {
        let holds = |marker: &[u8]| {
            file.content()
                .is_some_and(|content| content.windows(marker.len()).any(|part| part == marker))
        };
        assert!(!holds(FAULT), "a fault in a detector, made on purpose");
        if !holds(PUBLISHED) {
            return Ok(Vec::new());
        }
        Ok(vec![
            Finding::new(
                "gives-way",
                "Test.Published",
                ThreatCategory::Malware,
                Confidence::High,
                vec!["contains a marker".to_owned()],
            )
            .yielding_to_trust(),
        ])
    }
}

/// What checks who signed a file, as a stand-in that vouches for
/// nothing and notes what it was handed: the file, which it reads, and
/// what it may do by a name.
#[derive(Default, Clone)]
pub struct NotesWhatItIsHanded {
    pub handed: Arc<std::sync::Mutex<Vec<Handed>>>,
}

impl NotesWhatItIsHanded {
    /// What it was told about names, each time that it was asked, in
    /// the order in which it was asked.
    pub fn by_name(&self) -> Vec<String> {
        self.handed
            .lock()
            .unwrap()
            .iter()
            .map(|handed| handed.by_name.clone())
            .collect()
    }
}

/// One time that the check was asked: what it was told about names,
/// which is one of the three kinds that [`ByName`] has, with the path
/// where there is one; and what it read through the file that it was
/// handed.
pub struct Handed {
    pub by_name: String,
    pub content: Vec<u8>,
}

impl TrustCheck for NotesWhatItIsHanded {
    fn describe(&self) -> TrustCheckInfo {
        TrustCheckInfo {
            available: true,
            trust_list: "00".repeat(32),
            publishers: 0,
            network: warden_engine::NetworkUse::Never,
        }
    }

    fn check(&self, mut open: &fs::File, sha256: &Sha256, by_name: ByName<'_>) -> TrustAnswer {
        // Called with the program's own rights, and handed the scan's.
        assert!(!rights_are_on(), "the check was called with the rights on");
        // The file is the one that was scanned, still open.
        let mut content = Vec::new();
        open.seek(io::SeekFrom::Start(0)).unwrap();
        open.read_to_end(&mut content).unwrap();
        assert_eq!(warden_engine::sha256(&content), *sha256);
        // The path in the form for people. A scan works with the form in
        // which every name is taken as it is written, which on Windows
        // is another one.
        let for_people = |path: &Path| warden_path::shown(path).into_owned();
        self.handed.lock().unwrap().push(Handed {
            by_name: match by_name {
                ByName::AsItself(path) => format!("AsItself({:?})", for_people(path)),
                ByName::As(path, _) => format!("As({:?})", for_people(path)),
                ByName::Never => "Never".to_owned(),
            },
            content,
        });
        TrustAnswer::NotTrusted {
            reason: "no_signature".into(),
            detail: "no signature was found".to_owned(),
        }
    }
}

/// What checks who signed a file, as a stand-in that says of itself
/// whom it asks over the network, vouches for every file or for none,
/// and counts how often it was asked. Nothing is asked of anybody: what
/// it says of itself is what a test needs to tell two checks apart.
///
/// A test can hold it. Each question then waits until the test lets it
/// go, so that the test can do something while a scan is in the middle
/// of asking.
#[derive(Clone)]
pub struct Says {
    network: warden_engine::NetworkUse,
    vouches: bool,
    available: bool,
    asked: Arc<AtomicUsize>,
    held: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}

impl Says {
    /// A check that says `network` of itself, and vouches for every
    /// file if `vouches` and for none otherwise.
    pub fn new(network: warden_engine::NetworkUse, vouches: bool) -> Self {
        Self {
            network,
            vouches,
            available: true,
            asked: Arc::default(),
            held: Arc::default(),
        }
    }

    /// The same check on a system where signatures cannot be checked.
    pub fn nowhere(mut self) -> Self {
        self.available = false;
        self
    }

    /// How often it was asked about a file.
    pub fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    /// Whether it can check anything, and whom it says it asks: what a
    /// test labels a case with.
    pub fn describe_for_a_test(&self) -> (bool, warden_engine::NetworkUse) {
        (self.available, self.network)
    }

    /// From here on a question waits.
    pub fn hold(&self) {
        *self.held.0.lock().unwrap() = true;
    }

    /// The questions that wait go on, and none waits after them.
    pub fn let_go(&self) {
        *self.held.0.lock().unwrap() = false;
        self.held.1.notify_all();
    }
}

impl TrustCheck for Says {
    fn describe(&self) -> TrustCheckInfo {
        TrustCheckInfo {
            available: self.available,
            trust_list: "00".repeat(32),
            publishers: 1,
            network: self.network,
        }
    }

    fn check(&self, _: &fs::File, _: &Sha256, _: ByName<'_>) -> TrustAnswer {
        // Never with a caller's rights on, as every check.
        assert!(!rights_are_on(), "the check was called with the rights on");
        self.asked.fetch_add(1, Ordering::SeqCst);
        let mut held = self.held.0.lock().unwrap();
        while *held {
            held = self.held.1.wait(held).unwrap();
        }
        if self.vouches {
            TrustAnswer::Trusted {
                publisher: "Example".to_owned(),
                route: "embedded".into(),
                detail: "signed for Example, found in the file itself".to_owned(),
            }
        } else {
            TrustAnswer::NotTrusted {
                reason: "revocation_unknown".into(),
                detail: "signed for Example, which is on the trust list, but it could not be \
                         found out whether a certificate of the chain was revoked"
                    .to_owned(),
            }
        }
    }
}

/// The computer's own answers about folders, with some that a test
/// makes up in their place: what a real folder cannot be made to say
/// on demand, and what differs with who runs the tests.
///
/// Where a file is, how many names it has, which folder is at a place
/// and what its number is are the computer's own, unless a test says
/// that there is no answer. Who else can write into a folder is always
/// the test's to say, by the folder's name, and nobody unless it says
/// so: the real answer depends on which user the tests run as.
///
/// The mark of a folder is the stand-in's own, kept by the folder's
/// number: a folder has none until it is given one, as on Windows, and
/// on every system that the tests run on. So the stand-in can say how
/// many marks were made, and no test writes one to a real folder.
pub struct Asked {
    real: Arc<dyn System>,
    writers: std::sync::Mutex<Vec<(String, String)>>,
    without_a_number: std::sync::Mutex<Vec<String>>,
    without_a_place: std::sync::Mutex<Vec<String>>,
    not_opened: std::sync::Mutex<Vec<String>>,
    owners: std::sync::Mutex<Vec<(String, String)>>,
    /// The marks that were made, by the number of the folder: the last
    /// that was said of a folder holds, and `None` is a folder whose
    /// mark was taken off.
    marks: std::sync::Mutex<Vec<(String, Option<String>)>>,
    made: std::sync::atomic::AtomicU64,
    without_marks: std::sync::Mutex<Vec<String>>,
    never_marked: std::sync::Mutex<Vec<String>>,
    /// Folders at whose place nothing is found, for so many looks.
    not_found: std::sync::Mutex<Vec<(String, u32)>>,
    /// Folders whose drive has another medium in it, and those of
    /// which the system does not say which volume is there.
    other_media: std::sync::Mutex<Vec<String>>,
    volumes_not_told: std::sync::Mutex<Vec<String>>,
    /// Folders, by their numbers, that lose their mark once they were
    /// asked for it so many more times.
    fading: std::sync::Mutex<Vec<(String, u64)>>,
    volumes_gone: std::sync::Mutex<Vec<String>>,
    writers_not_told: std::sync::Mutex<Vec<String>>,
    refused: std::sync::atomic::AtomicU64,
    not_listed: std::sync::Mutex<Vec<String>>,
    elsewhere: std::sync::Mutex<Vec<(String, PathBuf)>>,
    named: std::sync::Mutex<Vec<(Named, Place)>>,
    taken_out: std::sync::atomic::AtomicBool,
    /// How often a folder was opened by its place.
    opened: std::sync::atomic::AtomicU64,
    /// Names that are found under another spelling: as a place has
    /// them, and as they are written on the disk.
    found_as: std::sync::Mutex<Vec<(String, String)>>,
    /// What a scan was to start at, as the service wrote the path, and
    /// whether the thread had a caller's rights on when it asked.
    starts: std::sync::Mutex<Vec<(PathBuf, bool)>>,
    /// Names at which a scan that starts there finds a program holding
    /// what is there.
    held_starts: std::sync::Mutex<Vec<String>>,
    /// What a test does whenever the service asks for a start, with
    /// how many it has asked for by then.
    at_a_start: std::sync::Mutex<Option<AtAStart>>,
    /// What a test has done before the service is answered: before it
    /// is told which drives there are, under the name "drives", and
    /// before a folder is opened to be listed, under that folder's
    /// name.
    before: std::sync::Mutex<Vec<(String, Waits)>>,
    /// Whether this system has drives that "everything" could mean.
    drives: std::sync::atomic::AtomicBool,
    /// Names of folders that are not opened to be listed at their
    /// place.
    not_to_be_listed: std::sync::Mutex<Vec<String>>,
    /// Names of folders at whose place another folder is found when
    /// the place is opened to be listed: the folder at this path.
    listed_elsewhere: std::sync::Mutex<Vec<(String, PathBuf)>>,
    /// Files, by their names, of which the system says that they are
    /// at another place than the one that they are at.
    said_to_be_at: std::sync::Mutex<Vec<(String, Place)>>,
    /// Names that are not opened as a file from an open folder: for
    /// each, whether another program holds it, and otherwise the
    /// system refuses.
    not_opened_as_files: std::sync::Mutex<Vec<(String, bool)>>,
    /// What the system says when it refuses one of them, if a test
    /// has words for it.
    refusal: std::sync::Mutex<Option<String>>,
    /// Every name that was asked for as a file in an open folder, with
    /// the name of that folder: kept once a test asks for it.
    asked_for: std::sync::Mutex<Option<Vec<(String, String)>>>,
    /// Names of files and folders whose content is said to be kept
    /// elsewhere than on this disk, and of those of which the system
    /// does not say.
    kept_elsewhere: std::sync::Mutex<Vec<(String, bool)>>,
    /// Folders, by their names, that another program holds when they
    /// are opened to be listed at their place: for so many more tries.
    held_to_be_listed: std::sync::Mutex<Vec<(String, u32)>>,
    /// When each folder was opened to be listed at its place, or tried
    /// to be, by its name.
    listed_at: std::sync::Mutex<Vec<(String, std::time::Instant)>>,
    /// The drives that "everything" means, if a test has said which.
    the_drives: std::sync::Mutex<Option<Vec<Place>>>,
}

/// What a test has done before an answer: see
/// [`Asked::waits_before_it_names_the_drives`].
type Waits = Arc<dyn Fn() + Send + Sync>;

/// What a test does at a start: see [`Asked::at_each_start`].
type AtAStart = Box<dyn Fn(usize) + Send + Sync>;

impl Asked {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            real: warden_service::places::of_this_computer(),
            writers: std::sync::Mutex::new(Vec::new()),
            without_a_number: std::sync::Mutex::new(Vec::new()),
            without_a_place: std::sync::Mutex::new(Vec::new()),
            not_opened: std::sync::Mutex::new(Vec::new()),
            owners: std::sync::Mutex::new(Vec::new()),
            marks: std::sync::Mutex::new(Vec::new()),
            made: std::sync::atomic::AtomicU64::new(0),
            without_marks: std::sync::Mutex::new(Vec::new()),
            never_marked: std::sync::Mutex::new(Vec::new()),
            not_found: std::sync::Mutex::new(Vec::new()),
            other_media: std::sync::Mutex::new(Vec::new()),
            volumes_not_told: std::sync::Mutex::new(Vec::new()),
            fading: std::sync::Mutex::new(Vec::new()),
            volumes_gone: std::sync::Mutex::new(Vec::new()),
            writers_not_told: std::sync::Mutex::new(Vec::new()),
            refused: std::sync::atomic::AtomicU64::new(0),
            not_listed: std::sync::Mutex::new(Vec::new()),
            elsewhere: std::sync::Mutex::new(Vec::new()),
            named: std::sync::Mutex::new(Vec::new()),
            taken_out: std::sync::atomic::AtomicBool::new(false),
            opened: std::sync::atomic::AtomicU64::new(0),
            found_as: std::sync::Mutex::new(Vec::new()),
            starts: std::sync::Mutex::new(Vec::new()),
            held_starts: std::sync::Mutex::new(Vec::new()),
            at_a_start: std::sync::Mutex::new(None),
            before: std::sync::Mutex::new(Vec::new()),
            drives: std::sync::atomic::AtomicBool::new(false),
            not_to_be_listed: std::sync::Mutex::new(Vec::new()),
            listed_elsewhere: std::sync::Mutex::new(Vec::new()),
            said_to_be_at: std::sync::Mutex::new(Vec::new()),
            not_opened_as_files: std::sync::Mutex::new(Vec::new()),
            refusal: std::sync::Mutex::new(None),
            asked_for: std::sync::Mutex::new(None),
            kept_elsewhere: std::sync::Mutex::new(Vec::new()),
            held_to_be_listed: std::sync::Mutex::new(Vec::new()),
            listed_at: std::sync::Mutex::new(Vec::new()),
            the_drives: std::sync::Mutex::new(None),
        })
    }

    /// Says that another program holds the folder called `name` when
    /// it is opened to be listed at its place, for the next `tries`
    /// tries: what a scan on a schedule meets at a place that somebody
    /// holds.
    pub fn is_held_to_be_listed_for(&self, name: &str, tries: u32) {
        self.held_to_be_listed
            .lock()
            .unwrap()
            .push((name.to_owned(), tries));
    }

    /// When the folder called `name` was opened to be listed at its
    /// place, or tried to be: every try.
    pub fn tried_to_list(&self, name: &str) -> Vec<std::time::Instant> {
        self.listed_at
            .lock()
            .unwrap()
            .iter()
            .filter(|(listed, _)| listed == name)
            .map(|(_, when)| *when)
            .collect()
    }

    /// Says which drives "everything" means from now on: the tops of
    /// these places, which a test makes out of folders.
    pub fn has_the_drives(&self, drives: Vec<Place>) {
        self.drives.store(true, std::sync::atomic::Ordering::SeqCst);
        *self.the_drives.lock().unwrap() = Some(drives);
    }

    /// Says that the content of what is called `name`, a file or a
    /// folder, is kept elsewhere than on this disk.
    pub fn is_kept_elsewhere(&self, name: &str) {
        self.kept_elsewhere
            .lock()
            .unwrap()
            .push((name.to_owned(), true));
    }

    /// Says that the system does not tell whether the content of what
    /// is called `name` is on this disk.
    pub fn does_not_say_where_its_content_is(&self, name: &str) {
        self.kept_elsewhere
            .lock()
            .unwrap()
            .push((name.to_owned(), false));
    }

    /// Says that a file called `name` is at `place`, whatever place it
    /// is at: what the system says of a file whose folder was moved
    /// since, or what a system would say that is wrong.
    pub fn says_that_it_is_at(&self, name: &str, place: Place) {
        self.said_to_be_at
            .lock()
            .unwrap()
            .push((name.to_owned(), place));
    }

    /// Says that the system refuses to open what is called `name` as a
    /// file from an open folder.
    pub fn is_refused_as_a_file(&self, name: &str) {
        self.not_opened_as_files
            .lock()
            .unwrap()
            .push((name.to_owned(), false));
    }

    /// Says that the system refuses to open what is called `name` as a
    /// file from an open folder, and says `words` when it does: what a
    /// system says is not the program's to choose.
    pub fn is_refused_as_a_file_with(&self, name: &str, words: &str) {
        self.is_refused_as_a_file(name);
        *self.refusal.lock().unwrap() = Some(words.to_owned());
    }

    /// Says that what is called `name` is opened as a file from an open
    /// folder again, whatever was said of it before.
    pub fn is_opened_as_a_file_again(&self, name: &str) {
        self.not_opened_as_files
            .lock()
            .unwrap()
            .retain(|(shut, _)| shut != name);
    }

    /// Says that another program holds what is called `name` back when
    /// it is opened as a file from an open folder.
    pub fn is_held_as_a_file(&self, name: &str) {
        self.not_opened_as_files
            .lock()
            .unwrap()
            .push((name.to_owned(), true));
    }

    /// Every name that was asked for as a file in an open folder since
    /// the call before this one, with the name of the folder that it
    /// was asked for in, in the order of the asking. The first call
    /// begins the keeping and returns nothing.
    pub fn asked_for_as_files(&self) -> Vec<(String, String)> {
        self.asked_for
            .lock()
            .unwrap()
            .replace(Vec::new())
            .unwrap_or_default()
    }

    /// Says that whoever opens the place of a folder called `name` to
    /// list it finds the folder at `path` there: what a folder is that
    /// was swapped for another after its place was told.
    pub fn is_another_folder_when_it_is_listed(&self, name: &str, path: &Path) {
        self.listed_elsewhere
            .lock()
            .unwrap()
            .push((name.to_owned(), path.to_path_buf()));
    }

    /// Says that this system has drives that the service can find by
    /// itself, as Windows has.
    pub fn has_drives_from_now_on(&self) {
        self.drives.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Says that a folder called `name` is not opened to be listed at
    /// its place: what a scan of the service would start at.
    pub fn is_not_opened_to_be_listed(&self, name: &str) {
        self.not_to_be_listed.lock().unwrap().push(name.to_owned());
    }

    /// Has `does` done before the service is told which drives this
    /// computer has: a question that waits, for as long as `does`
    /// does.
    pub fn waits_before_it_names_the_drives(&self, does: impl Fn() + Send + Sync + 'static) {
        self.before
            .lock()
            .unwrap()
            .push(("drives".to_owned(), Arc::new(does)));
    }

    /// Has `does` done before a folder called `name` is opened to be
    /// listed at its place: an opening that waits, for as long as
    /// `does` does.
    pub fn waits_where_it_is_opened_to_be_listed(
        &self,
        name: &str,
        does: impl Fn() + Send + Sync + 'static,
    ) {
        self.before
            .lock()
            .unwrap()
            .push((name.to_owned(), Arc::new(does)));
    }

    /// Has `does` done before a folder called `name` is opened at its
    /// place, as a look at the list of folders to leave out opens one:
    /// an opening that waits, for as long as `does` does.
    pub fn waits_where_it_is_opened(&self, name: &str, does: impl Fn() + Send + Sync + 'static) {
        self.before
            .lock()
            .unwrap()
            .push((format!("opened: {name}"), Arc::new(does)));
    }

    /// What a test has done before the answer to `what`, done now.
    /// Nothing of the stand-in is held while it is.
    fn does_before(&self, what: &str) {
        let does: Vec<Waits> = self
            .before
            .lock()
            .unwrap()
            .iter()
            .filter(|(before, _)| before == what)
            .map(|(_, does)| Arc::clone(does))
            .collect();
        for does in does {
            does();
        }
    }

    /// Has `does` done whenever the service asks for a start, before
    /// the answer, with the number of that question: 1 for the first.
    pub fn at_each_start(&self, does: impl Fn(usize) + Send + Sync + 'static) {
        *self.at_a_start.lock().unwrap() = Some(Box::new(does));
    }

    /// The paths that the service opened for scans to start at, each
    /// as the service wrote it and with whether the thread had the
    /// stand-in rights of a caller on at that moment.
    pub fn starts(&self) -> Vec<(PathBuf, bool)> {
        self.starts.lock().unwrap().clone()
    }

    /// A scan that starts at a path whose last name is `name` finds
    /// that another program holds what is there.
    pub fn is_held_where_a_scan_starts(&self, name: &str) {
        self.held_starts.lock().unwrap().push(name.to_owned());
    }

    /// How often the service has asked for the folder at a place, of
    /// whatever folder and with whatever answer.
    pub fn opened(&self) -> u64 {
        self.opened.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The computer's own answers, for a question that a test asks
    /// itself.
    pub fn real(&self) -> &dyn System {
        &*self.real
    }

    /// Where the folder at `path` really is.
    pub fn place_at(&self, path: &Path) -> Place {
        self.real
            .place_of(&warden_service::places::open_to_ask(path).unwrap())
            .unwrap()
    }

    /// Says that `who` can write into every folder called `name`:
    /// `who` is the sentence that the system would give.
    pub fn can_write(&self, name: &str, who: &str) {
        self.writers
            .lock()
            .unwrap()
            .push((name.to_owned(), who.to_owned()));
    }

    /// Says that a folder called `name` has no number that stays with
    /// it.
    pub fn has_no_number(&self, name: &str) {
        self.without_a_number.lock().unwrap().push(name.to_owned());
    }

    /// Says that the system does not tell where what is called `name`
    /// is.
    pub fn has_no_place(&self, name: &str) {
        self.without_a_place.lock().unwrap().push(name.to_owned());
    }

    /// Says that the service itself cannot open a folder called `name`
    /// by its place.
    pub fn cannot_be_opened(&self, name: &str) {
        self.not_opened.lock().unwrap().push(name.to_owned());
    }

    /// Says that a folder called `name` can be opened again.
    pub fn can_be_opened_again(&self, name: &str) {
        self.not_opened.lock().unwrap().retain(|shut| shut != name);
    }

    /// Says that every folder called `name` belongs to `owner` from
    /// here on, and `None` that the system does not say whose it is.
    /// What a test cannot make for real: a folder that changed hands,
    /// and a new folder that was given the number of one that is gone.
    pub fn is_owned_by(&self, name: &str, owner: Option<&str>) {
        self.owners
            .lock()
            .unwrap()
            .push((name.to_owned(), owner.unwrap_or_default().to_owned()));
    }

    /// Says that the folder at `path` carries `mark` from here on, and
    /// `None` that it carries none: what somebody who may write to a
    /// folder can do to it, and what a folder has that was made to
    /// look like another.
    pub fn is_marked(&self, path: &Path, mark: Option<&str>) {
        let number = self
            .real
            .number_of(&warden_service::places::open_to_ask(path).unwrap())
            .unwrap();
        self.marks
            .lock()
            .unwrap()
            .push((number, mark.map(str::to_owned)));
    }

    /// The mark that the folder at `path` carries, if it has one.
    pub fn mark_at(&self, path: &Path) -> Option<String> {
        self.mark_of(&warden_service::places::open_to_ask(path).unwrap(), false)
            .unwrap()
    }

    /// How many marks the service had made: one for every folder that
    /// had none when it was taken into the list.
    pub fn marks_made(&self) -> u64 {
        self.made.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Says that the folder at `path` still carries its mark the next
    /// `looks` times that it is asked for it, and none from then on:
    /// what it is to a scan when somebody takes the mark off, or swaps
    /// the folder for another, while the scan runs.
    pub fn loses_its_mark_after(&self, path: &Path, looks: u64) {
        let number = self
            .real
            .number_of(&warden_service::places::open_to_ask(path).unwrap())
            .unwrap();
        self.fading.lock().unwrap().push((number, looks));
    }

    /// Says that the system does not tell who can write into a folder
    /// called `name`.
    pub fn does_not_say_who_can_write(&self, name: &str) {
        self.writers_not_told.lock().unwrap().push(name.to_owned());
    }

    /// Says that a folder called `name` is given no mark when one is
    /// asked for, without a word about why.
    pub fn is_given_no_mark(&self, name: &str) {
        self.never_marked.lock().unwrap().push(name.to_owned());
    }

    /// Says that the file system of every folder called `name` keeps no
    /// mark for a folder.
    pub fn keeps_no_mark(&self, name: &str) {
        self.without_marks.lock().unwrap().push(name.to_owned());
    }

    /// Says that the drive of every folder called `name` is not there:
    /// taken out.
    pub fn is_on_a_drive_that_is_gone(&self, name: &str) {
        self.volumes_gone.lock().unwrap().push(name.to_owned());
    }

    /// Says that nothing is found at the place of a folder called
    /// `name` for the next `looks` looks, and what is there after
    /// that: what a look finds while another medium is in the drive
    /// for a moment.
    pub fn is_not_found_for(&self, name: &str, looks: u32) {
        self.not_found
            .lock()
            .unwrap()
            .push((name.to_owned(), looks));
    }

    /// Says that the drive of every folder called `name` has another
    /// medium in it than the one that the folder is on, as a card
    /// reader has with another card: the volume is there under its
    /// name, and it is not the volume of the folder. What is at the
    /// folder's place then is the test's to arrange.
    pub fn has_another_medium_in_its_drive(&self, name: &str) {
        self.other_media.lock().unwrap().push(name.to_owned());
    }

    /// Says that the medium of every folder called `name` is in its
    /// drive again.
    pub fn its_medium_is_back(&self, name: &str) {
        self.other_media
            .lock()
            .unwrap()
            .retain(|other| other != name);
    }

    /// Says that the system does not tell which volume is at the place
    /// of a folder called `name`.
    pub fn does_not_say_which_volume_is_there(&self, name: &str) {
        self.volumes_not_told.lock().unwrap().push(name.to_owned());
    }

    /// Says that the system tells again which volume is at the place of
    /// a folder called `name`.
    pub fn says_which_volume_is_there_again(&self, name: &str) {
        self.volumes_not_told
            .lock()
            .unwrap()
            .retain(|not_told| not_told != name);
    }

    /// Says that the drive of every folder called `name` is back.
    pub fn its_drive_is_back(&self, name: &str) {
        self.volumes_gone
            .lock()
            .unwrap()
            .retain(|gone| gone != name);
    }

    /// How often the service was refused a folder that it tried to
    /// open, because a test said that it cannot be opened.
    pub fn refused_to_open(&self) -> u64 {
        self.refused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Says that what is in a folder called `name` cannot be listed.
    pub fn cannot_be_listed(&self, name: &str) {
        self.not_listed.lock().unwrap().push(name.to_owned());
    }

    /// Says that the place of a folder called `name` leads to the
    /// folder at `path` by the time the service opens it: what was
    /// there a moment ago has been swapped for another.
    pub fn leads_elsewhere(&self, name: &str, path: &Path) {
        self.elsewhere
            .lock()
            .unwrap()
            .push((name.to_owned(), path.to_path_buf()));
    }

    /// Says that `place` is the folder that has this name.
    pub fn is_named(&self, which: Named, place: Place) {
        self.named.lock().unwrap().push((which, place));
    }

    /// Says that what a place calls `name` is found under
    /// `on_the_disk`, which is how the name is written there now: what
    /// a system does that takes two spellings of a name for the same.
    /// Where something is, the computer says by itself, as it is
    /// written.
    pub fn is_found_as(&self, name: &str, on_the_disk: &str) {
        self.found_as
            .lock()
            .unwrap()
            .push((name.to_owned(), on_the_disk.to_owned()));
    }

    /// `place` with every name as it is written on the disk.
    fn on_the_disk(&self, place: &Place) -> Place {
        let found = self.found_as.lock().unwrap();
        let mut place = place.clone();
        for name in &mut place.names {
            if let Some((_, on_the_disk)) = found.iter().find(|(asked, _)| asked == name) {
                name.clone_from(on_the_disk);
            }
        }
        place
    }

    /// Says that every drive can be taken out.
    pub fn drives_can_be_taken_out(&self) {
        self.taken_out
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The last name of the place of what is open, as the computer
    /// says it.
    fn name_of(&self, open: &fs::File) -> io::Result<String> {
        Ok(self
            .real
            .place_of(open)?
            .names
            .last()
            .cloned()
            .unwrap_or_default())
    }
}

impl Places for Asked {
    fn place_of(&self, open: &fs::File) -> io::Result<Place> {
        let place = self.real.place_of(open)?;
        let hidden = self.without_a_place.lock().unwrap();
        if place.names.last().is_some_and(|name| hidden.contains(name)) {
            return Err(io::Error::other("the stand-in does not say"));
        }
        let elsewhere = self.said_to_be_at.lock().unwrap();
        if let Some((_, said)) = elsewhere
            .iter()
            .find(|(name, _)| place.names.last() == Some(name))
        {
            return Ok(said.clone());
        }
        Ok(place)
    }

    fn names_of(&self, open: &fs::File) -> io::Result<u64> {
        self.real.names_of(open)
    }
}

impl Tree for Asked {
    fn folder(&self, folder: &fs::File, name: &std::ffi::OsStr) -> Result<fs::File, Unopened> {
        self.real.folder(folder, name)
    }

    fn listing(&self) -> Box<dyn Listing> {
        self.real.listing()
    }

    fn file(&self, folder: &fs::File, name: &std::ffi::OsStr) -> Result<fs::File, Unopened> {
        let written = name.to_string_lossy().into_owned();
        if let Some(asked_for) = &mut *self.asked_for.lock().unwrap() {
            let in_the_folder = self
                .real
                .place_of(folder)
                .ok()
                .and_then(|place| place.names.last().cloned())
                .unwrap_or_default();
            asked_for.push((in_the_folder, written.clone()));
        }
        let not_opened = self.not_opened_as_files.lock().unwrap();
        match not_opened.iter().find(|(shut, _)| *shut == written) {
            Some((_, true)) => return Err(Unopened::Held),
            Some((_, false)) => {
                let words = self.refusal.lock().unwrap().clone();
                return Err(Unopened::Failed(io::Error::other(
                    words.unwrap_or_else(|| "the stand-in does not open it".to_owned()),
                )));
            }
            None => {}
        }
        drop(not_opened);
        self.real.file(folder, name)
    }
}

impl System for Asked {
    fn open(&self, place: &Place) -> Result<fs::File, NotOpened> {
        self.opened
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let place = &self.on_the_disk(place);
        let name = place.names.last().cloned().unwrap_or_default();
        self.does_before(&format!("opened: {name}"));
        if self.volumes_gone.lock().unwrap().contains(&name) {
            return Err(NotOpened::NoVolume);
        }
        {
            let mut not_found = self.not_found.lock().unwrap();
            if let Some(at) = not_found.iter().position(|(folder, _)| *folder == name) {
                not_found[at].1 -= 1;
                if not_found[at].1 == 0 {
                    not_found.remove(at);
                }
                return Err(NotOpened::NotThere);
            }
        }
        if self.not_opened.lock().unwrap().contains(&name) {
            self.refused
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Err(NotOpened::Failed(io::Error::other(
                "the stand-in does not open it",
            )));
        }
        let elsewhere = self.elsewhere.lock().unwrap();
        if let Some((_, path)) = elsewhere.iter().find(|(folder, _)| *folder == name) {
            return self.real.open(&self.place_at(path));
        }
        self.real.open(place)
    }

    fn open_to_list(&self, place: &Place) -> Result<fs::File, NotOpened> {
        let place = &self.on_the_disk(place);
        let name = place.names.last().cloned().unwrap_or_default();
        self.listed_at
            .lock()
            .unwrap()
            .push((name.clone(), std::time::Instant::now()));
        self.does_before(&name);
        {
            let mut held = self.held_to_be_listed.lock().unwrap();
            if let Some(at) = held.iter().position(|(folder, _)| *folder == name) {
                held[at].1 -= 1;
                if held[at].1 == 0 {
                    held.remove(at);
                }
                return Err(warden_service::places::held());
            }
        }
        if self.not_to_be_listed.lock().unwrap().contains(&name) {
            return Err(NotOpened::Failed(io::Error::other(
                "the stand-in does not open it to be listed",
            )));
        }
        let elsewhere = self.listed_elsewhere.lock().unwrap();
        if let Some((_, path)) = elsewhere.iter().find(|(folder, _)| *folder == name) {
            return self.real.open_to_list(&self.place_at(path));
        }
        self.real.open_to_list(place)
    }

    fn open_the_way(&self, place: &Place) -> Result<Vec<fs::File>, NotOpened> {
        self.real.open_the_way(place)
    }

    fn content_is_elsewhere(&self, open: &fs::File) -> io::Result<bool> {
        let name = self
            .real
            .place_of(open)
            .ok()
            .and_then(|place| place.names.last().cloned())
            .unwrap_or_default();
        let said = self.kept_elsewhere.lock().unwrap();
        match said.iter().find(|(kept, _)| *kept == name) {
            Some((_, true)) => Ok(true),
            Some((_, false)) => Err(io::Error::other("the stand-in does not say")),
            None => self.real.content_is_elsewhere(open),
        }
    }

    fn has_drives(&self) -> bool {
        self.drives.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn drives(&self) -> io::Result<Vec<Place>> {
        self.does_before("drives");
        match &*self.the_drives.lock().unwrap() {
            Some(drives) => Ok(drives.clone()),
            None if self.has_drives() => Err(io::Error::other(
                "the stand-in does not say which drives there are",
            )),
            None => self.real.drives(),
        }
    }

    fn start(&self, path: &Path) -> Result<Started, NotStarted> {
        let asked_so_far = {
            let mut starts = self.starts.lock().unwrap();
            starts.push((path.to_path_buf(), rights_are_on()));
            starts.len()
        };
        if let Some(does) = &*self.at_a_start.lock().unwrap() {
            does(asked_so_far);
        }
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if self.held_starts.lock().unwrap().contains(&name) {
            return Err(NotStarted::Held);
        }
        self.real.start(path)
    }

    fn is_the_volume_of(&self, place: &Place, number: &str) -> io::Result<bool> {
        let place = &self.on_the_disk(place);
        let name = place.names.last().cloned().unwrap_or_default();
        if self.volumes_not_told.lock().unwrap().contains(&name) {
            return Err(io::Error::other("the stand-in does not say"));
        }
        if self.other_media.lock().unwrap().contains(&name) {
            return Ok(false);
        }
        self.real.is_the_volume_of(place, number)
    }

    fn number_of(&self, open: &fs::File) -> io::Result<String> {
        let name = self.name_of(open)?;
        if self.without_a_number.lock().unwrap().contains(&name) {
            return Err(io::Error::other(
                "its file system (the stand-in's) gives a folder no number that stays with it",
            ));
        }
        self.real.number_of(open)
    }

    fn owner_of(&self, open: &fs::File) -> io::Result<String> {
        let name = self.name_of(open)?;
        // The last that a test said of a folder of this name holds.
        let owners = self.owners.lock().unwrap();
        match owners.iter().rev().find(|(folder, _)| *folder == name) {
            Some((_, owner)) if owner.is_empty() => {
                Err(io::Error::other("the stand-in does not say whose it is"))
            }
            Some((_, owner)) => Ok(owner.clone()),
            None => self.real.owner_of(open),
        }
    }

    fn mark_of(&self, open: &fs::File, make: bool) -> io::Result<Option<String>> {
        let name = self.name_of(open)?;
        if self.without_marks.lock().unwrap().contains(&name) {
            return Err(io::Error::other(
                "its file system (the stand-in's) keeps no mark for a folder",
            ));
        }
        // By the folder's own number: a folder that was renamed keeps
        // its mark, and a new one of its name has none.
        let number = self.real.number_of(open)?;
        let mut marks = self.marks.lock().unwrap();
        if !make {
            let mut fading = self.fading.lock().unwrap();
            if let Some(at) = fading.iter().position(|(of, _)| *of == number) {
                if fading[at].1 == 0 {
                    fading.remove(at);
                    marks.push((number.clone(), None));
                } else {
                    fading[at].1 -= 1;
                }
            }
        }
        let carried = marks
            .iter()
            .rev()
            .find(|(of, _)| *of == number)
            .and_then(|(_, mark)| mark.clone());
        if carried.is_some() || !make || self.never_marked.lock().unwrap().contains(&name) {
            return Ok(carried);
        }
        let made = self.made.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let mark = format!("made {made}");
        marks.push((number, Some(mark.clone())));
        Ok(Some(mark))
    }

    fn others_who_can_write(&self, open: &fs::File) -> io::Result<Vec<String>> {
        let name = self.name_of(open)?;
        if self.writers_not_told.lock().unwrap().contains(&name) {
            return Err(io::Error::other("the stand-in does not say who can write"));
        }
        Ok(self
            .writers
            .lock()
            .unwrap()
            .iter()
            .filter(|(folder, _)| *folder == name)
            .map(|(_, who)| who.clone())
            .collect())
    }

    fn folders_in(&self, place: &Place) -> io::Result<Listed> {
        let place = &self.on_the_disk(place);
        let name = place.names.last().cloned().unwrap_or_default();
        if self.not_listed.lock().unwrap().contains(&name) {
            return Err(io::Error::other("the stand-in does not list it"));
        }
        self.real.folders_in(place)
    }

    fn can_be_taken_out(&self, _place: &Place) -> bool {
        self.taken_out.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn named(&self) -> Vec<(Named, Place)> {
        self.named.lock().unwrap().clone()
    }

    fn written(&self, place: &Place) -> String {
        self.real.written(place)
    }
}

/// A service with `scanner` that keeps its state in `folder` and asks
/// `system` about folders, and writes what it does into the list that
/// is returned with it. It has looked at its list once, as the
/// programs do when they take callers: here before the first caller,
/// so that a test knows where it stands.
pub fn server_asking(
    scanner: Scanner,
    config: Config,
    folder: &Path,
    system: Arc<dyn System>,
) -> (Arc<Server>, Arc<std::sync::Mutex<Vec<String>>>) {
    let (server, lines) = server_that_has_not_looked(scanner, config, folder, system);
    server.look_at_the_list();
    (server, lines)
}

/// A clock that a test turns: it shows what the test said last, for as
/// long as the test says nothing else.
pub struct Turned {
    shows: std::sync::Mutex<Option<warden_service::clock::Reading>>,
    /// The count of time that no setting of the clock moves, and what
    /// the clock showed last in UTC.
    steady: std::sync::Mutex<(Duration, Option<time::OffsetDateTime>)>,
    /// Why the clock's local time is the time in UTC, if a test said
    /// that it is: it stays so however the clock is turned.
    not_local: std::sync::Mutex<Option<warden_service::clock::NotLocal>>,
}

/// The date and the time of day of `local`, as a point in time on a
/// computer whose zone is UTC.
fn in_utc(local: warden_service::schedules::Moment) -> time::OffsetDateTime {
    time::PrimitiveDateTime::new(
        local.date(),
        time::Time::from_hms(local.at().hour(), local.at().minute(), 0).unwrap(),
    )
    .assume_utc()
}

impl Turned {
    /// A clock that shows `local`, written as a moment is:
    /// "2026-12-24 02:59".
    pub fn at(local: &str) -> Arc<Self> {
        let clock = Arc::new(Self {
            shows: std::sync::Mutex::new(None),
            steady: std::sync::Mutex::new((Duration::ZERO, None)),
            not_local: std::sync::Mutex::new(None),
        });
        clock.turn_to(local);
        clock
    }

    /// Time passes until the clock shows `local`. The time in UTC is
    /// the same date and time of day, as on a computer whose zone is
    /// UTC, and the count of time that no setting of a clock moves has
    /// gone on by as much. If `local` is earlier than what the clock
    /// showed, no time has passed, and somebody has set the clock
    /// back.
    pub fn turn_to(&self, local: &str) {
        let local: warden_service::schedules::Moment = local.parse().unwrap();
        let utc = in_utc(local);
        let steady = {
            let mut steady = self.steady.lock().unwrap();
            if let Some(before) = steady.1 {
                let passed = (utc - before).whole_seconds();
                steady.0 += Duration::from_secs(u64::try_from(passed).unwrap_or(0));
            }
            steady.1 = Some(utc);
            steady.0
        };
        *self.shows.lock().unwrap() = Some(warden_service::clock::Reading {
            local,
            utc,
            steady,
            not_local: *self.not_local.lock().unwrap(),
        });
    }

    /// Somebody sets the clock to `local`, and no time passes: the
    /// count of time that no setting of a clock moves stays where it
    /// is.
    pub fn is_set_to(&self, local: &str) {
        let local: warden_service::schedules::Moment = local.parse().unwrap();
        let utc = in_utc(local);
        let steady = {
            let mut steady = self.steady.lock().unwrap();
            steady.1 = Some(utc);
            steady.0
        };
        *self.shows.lock().unwrap() = Some(warden_service::clock::Reading {
            local,
            utc,
            steady,
            not_local: *self.not_local.lock().unwrap(),
        });
    }

    /// What the clock shows at this moment, as a moment is written.
    pub fn shown(&self) -> String {
        self.shows
            .lock()
            .unwrap()
            .map(|reading| reading.local.to_string())
            .unwrap_or_default()
    }

    /// Has the clock say from now on why its local time is the time in
    /// UTC, or that it is the computer's own again.
    pub fn says_of_its_local_time(&self, not_local: Option<warden_service::clock::NotLocal>) {
        *self.not_local.lock().unwrap() = not_local;
        if let Some(reading) = &mut *self.shows.lock().unwrap() {
            reading.not_local = not_local;
        }
    }

    /// Has the clock show no time that a schedule could go by.
    pub fn shows_nothing(&self) {
        *self.shows.lock().unwrap() = None;
    }
}

impl warden_service::clock::Clock for Turned {
    fn look(&self) -> Option<warden_service::clock::Reading> {
        *self.shows.lock().unwrap()
    }
}

/// [`server_asking`] that goes by `clock` in place of the computer's
/// own.
pub fn server_by_the_clock(
    scanner: Scanner,
    config: Config,
    folder: &Path,
    system: Arc<dyn System>,
    clock: Arc<dyn warden_service::clock::Clock>,
) -> (Arc<Server>, Arc<std::sync::Mutex<Vec<String>>>) {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let server = Arc::new(
        Server::new(
            scanner,
            config,
            Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
        )
        .asking(system)
        .by_the_clock(clock)
        .keeping_state_in(folder),
    );
    server.look_at_the_list();
    (server, lines)
}

/// [`server_by_the_clock`] for a service that keeps its state as one
/// does that runs with more rights than its callers: every file of the
/// state is shown to `vet` before it is used, and the service keeps
/// the look for the part that it reads again while it runs.
pub fn server_by_the_clock_keeping_closed(
    scanner: Scanner,
    config: Config,
    folder: &Path,
    system: Arc<dyn System>,
    clock: Arc<dyn warden_service::clock::Clock>,
    vet: &warden_service::state::KeptVetting,
) -> (Arc<Server>, Arc<std::sync::Mutex<Vec<String>>>) {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let server = Arc::new(
        Server::new(
            scanner,
            config,
            Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
        )
        .asking(system)
        .by_the_clock(clock)
        .keeping_closed_state_in(folder, Arc::clone(vet)),
    );
    server.look_at_the_list();
    (server, lines)
}

/// [`server_asking`] as it is before the look at its list: started,
/// and nothing more.
pub fn server_that_has_not_looked(
    scanner: Scanner,
    config: Config,
    folder: &Path,
    system: Arc<dyn System>,
) -> (Arc<Server>, Arc<std::sync::Mutex<Vec<String>>>) {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let server = Arc::new(
        Server::new(
            scanner,
            config,
            Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
        )
        .asking(system)
        .keeping_state_in(folder),
    );
    (server, lines)
}

/// Opens the pipe at `endpoint` once, by hand, to read from it and for
/// nothing else, and lets the other end see who is calling. A caller
/// cannot ask the service for anything this way: it can only take up
/// one of the pipe's ends.
#[cfg(windows)]
pub fn open_to_read(endpoint: &warden_ipc::Endpoint) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    // To read what the pipe sends. Windows adds what every open file
    // has: the right to wait for it and to read its attributes.
    const READ: u32 = 0x0001;
    // What the other end may do with the caller: see who it is.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    // Between two callers there is a moment in which a pipe has no end
    // free, and Windows says "busy" then.
    const ERROR_PIPE_BUSY: i32 = 231;
    let started = std::time::Instant::now();
    loop {
        let opened = fs::OpenOptions::new()
            .access_mode(READ)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(endpoint.pipe());
        match opened {
            Err(error)
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    && started.elapsed() < Duration::from_secs(5) =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

/// Reads from `pipe` until the other end is gone. Returns what was
/// read, as text, and how long that took, or nothing if the other end
/// was still there after `patience`.
///
/// What a service sends is a length in four bytes and then text, so the
/// words of a refusal are in what comes back.
#[cfg(windows)]
pub fn read_to_the_end(mut pipe: fs::File, patience: Duration) -> Option<(String, Duration)> {
    let started = std::time::Instant::now();
    let (done, ended) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut said = Vec::new();
        let mut buffer = [0_u8; 4096];
        loop {
            match pipe.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => said.extend_from_slice(&buffer[..read]),
            }
        }
        let _ = done.send((
            String::from_utf8_lossy(&said).into_owned(),
            started.elapsed(),
        ));
    });
    ended.recv_timeout(patience).ok()
}

/// An endpoint that no other test and no other run of the tests uses, and
/// the text that names it on a command line.
pub struct TestEndpoint {
    pub endpoint: warden_ipc::Endpoint,
    pub name: String,
    // On systems with sockets, the folder that the socket is in.
    _folder: Option<tempfile::TempDir>,
}

pub fn endpoint() -> TestEndpoint {
    #[cfg(windows)]
    {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        // The process, a count within it, and the time: a pipe's name is
        // known to the whole machine.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let name = format!(
            "warden-test-{}-{}-{nanos}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        TestEndpoint {
            endpoint: warden_ipc::Endpoint::new(&name).unwrap(),
            name,
            _folder: None,
        }
    }
    #[cfg(unix)]
    {
        let folder = tempfile::tempdir().unwrap();
        let name = text(&folder.path().join("s"));
        TestEndpoint {
            endpoint: warden_ipc::Endpoint::new(&name).unwrap(),
            name,
            _folder: Some(folder),
        }
    }
}

/// An endpoint of its own in the part of the pipe names that Windows
/// keeps for administrators and the system. Listening there takes an
/// administrator's rights.
#[cfg(windows)]
pub fn protected_endpoint() -> TestEndpoint {
    let ordinary = endpoint();
    TestEndpoint {
        endpoint: warden_ipc::Endpoint::protected(&ordinary.name).unwrap(),
        name: ordinary.name,
        _folder: None,
    }
}

/// A folder for a file whose reading is timed. If the tests were given a
/// folder that the resident antivirus leaves alone (`WARDEN_EICAR_DIR`,
/// see docs/TESTING.md), it is in there: an antivirus that reads a large
/// file before anybody else may is time that the test would count
/// against Warden.
pub fn quiet_folder() -> (tempfile::TempDir, PathBuf) {
    let left_alone = std::env::var_os("WARDEN_EICAR_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|base| fs::create_dir_all(base).is_ok());
    let dir = match left_alone {
        Some(base) => tempfile::Builder::new()
            .prefix("service-")
            .tempdir_in(base)
            .unwrap(),
        None => tempfile::tempdir().unwrap(),
    };
    let path = dir.path().to_path_buf();
    (dir, path)
}

/// Makes a file of `bytes` bytes that takes no time to make and, where
/// the system can do that, no room on the disk: it was never written, and
/// reads as zeros.
pub fn large_empty_file(path: &Path, bytes: u64) {
    let file = fs::File::create(path).unwrap();
    // On Windows a file that is made longer has its room set aside unless
    // it is marked as sparse first. If that does not work the file is
    // large for the moment the test takes, and no less a test.
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("fsutil")
            .args(["sparse", "setflag"])
            .arg(path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    file.set_len(bytes).unwrap();
    drop(file);
    // Whoever looks at a new file before others may read it does so now,
    // and not when the test has its watch running.
    let mut first = [0_u8; 4096];
    let _ = fs::File::open(path).and_then(|mut file| std::io::Read::read(&mut file, &mut first));
}
