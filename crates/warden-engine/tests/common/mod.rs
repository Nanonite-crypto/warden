//! A tree to walk, for the engine's tests of a scan on what is open.
//!
//! In such a scan the engine opens nothing by itself. It asks a
//! [`Tree`] for the folder or the file of one name in a folder that is
//! open, and a client hands it a tree that asks the system for exactly
//! that. The service's tree does, and is tested where it is, against
//! links and swaps and programs that hold a file.
//!
//! The tests that use this one are about the engine's own rules: when
//! the rights of a scan are on, what is left out and how it is counted,
//! what a check is handed. For those, any tree will do that gives the
//! right file for a name. This one does it the plainest way that runs on
//! every system: it remembers the path of every folder that it opened,
//! by which folder that is, and opens by that path and the name. So it
//! is no tree to scan with. What it opens is what a path leads to at
//! that moment, which is what a real tree is there to get away from.

#![allow(dead_code)]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use same_file::Handle;
use warden_engine::{Entry, Kind, Listing, Start, Tree, Unopened};

/// How deep the scans of these tests go at most. None of their trees
/// is as deep.
pub const DEEP_ENOUGH: usize = 64;

/// The paths of the folders that are open, by which folder each is.
type Known = Arc<Mutex<HashMap<Handle, PathBuf>>>;

/// The stand-in tree.
#[derive(Default)]
pub struct ByNames {
    known: Known,
}

/// Opens a folder so that it can be handed around as an open file.
fn open_folder(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // What Windows wants to be told before it opens a folder so.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        File::options()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

fn path_of(known: &Known, folder: &File) -> io::Result<PathBuf> {
    let which = Handle::from_file(folder.try_clone()?)?;
    known
        .lock()
        .unwrap()
        .get(&which)
        .cloned()
        .ok_or_else(|| io::Error::other("the stand-in tree did not open this folder"))
}

impl ByNames {
    pub fn new() -> Self {
        Self::default()
    }

    /// The folder at `path`, open, and known to this tree from now on.
    pub fn open(&self, path: &Path) -> io::Result<File> {
        let open = open_folder(path)?;
        let which = Handle::from_file(open.try_clone()?)?;
        self.known.lock().unwrap().insert(which, path.to_path_buf());
        Ok(open)
    }

    /// What is at `path`, open, as a start of a scan that is shown
    /// under that path: a folder, or a file. Opened by the path, as
    /// whoever hands a scan its starts opens them.
    pub fn start(&self, path: &Path) -> Start {
        if fs::metadata(path).unwrap().is_dir() {
            Start::Folder {
                open: self.open(path).unwrap(),
                shown: path.to_path_buf(),
            }
        } else {
            Start::File {
                open: File::open(path).unwrap(),
                shown: path.to_path_buf(),
            }
        }
    }

    /// A start for each of `paths`.
    pub fn starts(&self, paths: &[PathBuf]) -> Vec<Start> {
        paths.iter().map(|path| self.start(path)).collect()
    }

    /// What has the name in the open folder, looked at without going
    /// through it if it is a link.
    fn named(&self, folder: &File, name: &OsStr) -> Result<(PathBuf, fs::FileType), Unopened> {
        let path = path_of(&self.known, folder)
            .map_err(Unopened::Failed)?
            .join(name);
        match fs::symlink_metadata(&path) {
            Ok(there) => Ok((path, there.file_type())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(Unopened::NotThere),
            Err(error) => Err(Unopened::Failed(error)),
        }
    }
}

impl Tree for ByNames {
    fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        let (path, kind) = self.named(folder, name)?;
        if kind.is_symlink() {
            return Err(Unopened::Link);
        }
        if !kind.is_dir() {
            return Err(Unopened::Other("no folder"));
        }
        self.open(&path).map_err(Unopened::Failed)
    }

    fn listing(&self) -> Box<dyn Listing> {
        Box::new(Names {
            known: Arc::clone(&self.known),
            read: None,
            over: false,
        })
    }

    fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        let (path, kind) = self.named(folder, name)?;
        if kind.is_symlink() {
            return Err(Unopened::Link);
        }
        if !kind.is_file() {
            return Err(Unopened::Other("no file"));
        }
        File::open(path).map_err(Unopened::Failed)
    }
}

/// The listing of one folder, by the path that the tree knows it under.
struct Names {
    known: Known,
    read: Option<fs::ReadDir>,
    /// After an error a listing is over. A scan does not ask again,
    /// and whoever did would not be told the same error for ever.
    over: bool,
}

impl Names {
    fn failed(&mut self, error: io::Error) -> Option<io::Result<Entry>> {
        self.over = true;
        Some(Err(error))
    }
}

impl Listing for Names {
    fn next(&mut self, folder: &File) -> Option<io::Result<Entry>> {
        if self.over {
            return None;
        }
        if self.read.is_none() {
            match path_of(&self.known, folder).and_then(fs::read_dir) {
                Ok(read) => self.read = Some(read),
                Err(error) => return self.failed(error),
            }
        }
        let entry = match self.read.as_mut()?.next()? {
            Ok(entry) => entry,
            Err(error) => return self.failed(error),
        };
        let kind = match entry.file_type() {
            Ok(kind) if kind.is_symlink() => Kind::Link,
            Ok(kind) if kind.is_dir() => Kind::Folder,
            Ok(kind) if kind.is_file() => Kind::File,
            Ok(_) => Kind::Other,
            Err(error) => return self.failed(error),
        };
        Some(Ok(Entry {
            name: entry.file_name(),
            kind,
            not_on_this_disk: false,
        }))
    }
}
