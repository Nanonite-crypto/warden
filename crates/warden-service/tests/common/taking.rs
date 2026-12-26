//! What the tests of the service's quarantine share: a folder with the
//! service's state and files to take, a service for all users of a
//! computer on it, and the asking.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use warden_ipc::{Client, ClientError, ErrorCode, Past, Quarantined, Taken, memory};
use warden_service::quarantine::{self, Measures, Room};
use warden_service::{Config, Server};

use super::{folder, scanner, text};

/// A folder for a test: the service's state in it, and files to take.
pub struct Scene {
    _dir: tempfile::TempDir,
    /// Where it is, as the system writes it.
    pub root: PathBuf,
}

impl Scene {
    pub fn new() -> Self {
        let (dir, root) = folder();
        // As the system writes it: a place is compared with it.
        let root = root.canonicalize().unwrap();
        #[cfg(windows)]
        let root = PathBuf::from(
            root.to_str()
                .unwrap()
                .strip_prefix(r"\\?\")
                .unwrap()
                .to_owned(),
        );
        fs::create_dir(root.join("state")).unwrap();
        fs::create_dir(root.join("files")).unwrap();
        Self { _dir: dir, root }
    }

    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn store(&self) -> PathBuf {
        self.state().join(quarantine::FOLDER)
    }

    /// Writes a file to take, and returns where it is.
    pub fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.root.join("files").join(name);
        fs::write(&path, content).unwrap();
        path
    }

    /// The names in one folder of the store, sorted.
    pub fn in_the_store(&self, folder: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.store().join(folder))
            .unwrap()
            .map(|item| item.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// That the store holds nothing at all: no entry, no record, no
    /// note of something begun and nothing half-written.
    pub fn the_store_holds_nothing(&self) {
        for folder in ["items", "attached", "journal", "tmp"] {
            assert_eq!(self.in_the_store(folder), Vec::<String>::new(), "{folder}");
        }
    }

    /// The lines of a record in the folder of the state, as JSON.
    pub fn record(&self, file: &str) -> Vec<Value> {
        fs::read_to_string(self.state().join(file))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

/// The limits of a service for all users of a computer, as the tests
/// have them unless one says otherwise.
pub fn config() -> Config {
    Config::installed()
}

pub type Lines = Arc<Mutex<Vec<String>>>;

/// A disk that has the room that the test says.
pub struct Says(Mutex<Room>);

impl Says {
    /// A disk with so many bytes free, of so many.
    pub fn room(free: u64, total: u64) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Room { free, total })))
    }

    /// From now on it has so many bytes free.
    pub fn now_has(&self, free: u64) {
        self.0.lock().unwrap().free = free;
    }
}

impl Measures for Says {
    fn room_of(&self, _folder: &Path) -> std::io::Result<Room> {
        assert!(
            !super::rights_are_on(),
            "the store is asked with no caller's rights on"
        );
        Ok(*self.0.lock().unwrap())
    }
}

/// A service for all users of a computer that keeps its state in the
/// scene, with whatever `more` adds, and what it writes to its log.
///
/// The disk of its quarantine is a stand-in with room to spare, unless
/// `more` says otherwise: how much the disk of the machine has that
/// runs the tests is not what a test is about, and a machine whose
/// disk is nearly full would have every taking refused.
pub fn service(
    scene: &Scene,
    config: Config,
    more: impl FnOnce(Server) -> Server,
) -> (Arc<Server>, Lines) {
    let lines = Lines::default();
    let sink = Arc::clone(&lines);
    let server = Server::new(
        scanner(),
        config,
        Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
    )
    .keeping_state_in(&scene.state())
    .measuring_room_with(Says::room(1 << 39, 1 << 40));
    (Arc::new(more(server)), lines)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The code and the words of a refusal.
pub fn refused<T: std::fmt::Debug>(answer: Result<T, ClientError>) -> (ErrorCode, String) {
    match answer {
        Err(ClientError::Service { code, message }) => (code, message),
        other => panic!("not refused by the service: {other:?}"),
    }
}

/// How long a file is given to be let go: by a resident antivirus,
/// which looks at every new file for a moment, and on Windows by a
/// program that has just ended.
pub const PATIENCE: Duration = Duration::from_secs(40);

/// Asks for the file at `path` to be taken, and again for a while if
/// the answer is that another program holds the file at that moment.
/// The service does not wait for such a program, and says so; the test
/// is what waits, because what holds a file that was written a moment
/// ago is not what it is about.
pub fn asked(
    caller: &mut Client<memory::Stream>,
    path: &Path,
    past: Past,
    note: Option<String>,
) -> Result<Taken, ClientError> {
    let started = Instant::now();
    loop {
        match caller.quarantine_add(text(path), past, note.clone()) {
            Err(ClientError::Service { code, message })
                if code == ErrorCode::InUse
                    && (message.contains("holds it so that it cannot be opened")
                        || message.contains("holds a part of it so that it cannot be read"))
                    && started.elapsed() < PATIENCE =>
            {
                std::thread::sleep(Duration::from_millis(250));
            }
            answer => return answer,
        }
    }
}

/// Takes the file at `path` for `caller`, which has to go.
pub fn take(caller: &mut Client<memory::Stream>, path: &Path) -> Quarantined {
    let taken = asked(caller, path, Past::default(), None).unwrap();
    assert!(taken.names.is_empty(), "{:?}", taken.names);
    taken.entry
}

pub fn ids(entries: &[Quarantined]) -> Vec<&str> {
    entries.iter().map(|entry| entry.entry.as_str()).collect()
}

impl Scene {
    /// That the store holds `entries` entries and nothing half-done.
    pub fn the_store_holds_nothing_but(&self, entries: usize) {
        assert_eq!(self.in_the_store("items").len(), entries);
        assert_eq!(self.in_the_store("attached").len(), entries);
        assert_eq!(self.in_the_store("journal"), Vec::<String>::new());
        assert_eq!(self.in_the_store("tmp"), Vec::<String>::new());
    }
}
