//! The questions about folders, on systems other than Windows.
//!
//! Where a file is, is asked as the engine asks it, which has an answer
//! on Linux and none elsewhere. The rest is what every such system
//! says about an open file: the device it is on, its number there, who
//! owns it and who may write to it.
//!
//! Warden's service is installed on Windows. This is here so that the
//! service in a terminal does on Linux what it does there, and so that
//! most of what is decided from the answers is tested against a real
//! system on the way.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use warden_engine::places::OfTheSystem;

mod returning;
mod taking;
pub(super) use taking::room_of;

use super::{
    Entry, Kind, Listed, Listing, Named, NotOpened, NotStarted, Place, Places, Started, System,
    Tree, Unopened,
};

/// What a place's volume begins with, as the engine writes one on
/// these systems: the number of the device follows.
const DEVICE: &str = "device ";

/// The mark of every folder on these systems: see
/// [`System::mark_of`].
const IN_THE_NUMBER: &str = "in its number";

/// The system's own answers.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Unix;

/// The path that leads to `place`, from the root of everything.
fn path_of(place: &Place) -> io::Result<PathBuf> {
    if !place.volume.starts_with(DEVICE) {
        return Err(io::Error::other(
            "the place is on a volume that this system does not name like that",
        ));
    }
    let mut path = PathBuf::from("/");
    for name in &place.names {
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
            return Err(io::Error::other(
                "the place has a name in it that is no name of a file",
            ));
        }
        path.push(name);
    }
    Ok(path)
}

/// What has `name` in an open folder, as a path that the system
/// resolves from that folder and from nowhere else: through the link
/// that it keeps to every file that a program has open. Only the one
/// name is looked up, in the folder that is held.
fn in_it(folder: &File, name: impl AsRef<OsStr>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", folder.as_raw_fd())).join(name.as_ref())
}

/// What has `name` in an open folder, held and not opened, with what
/// kind of thing it is.
///
/// A link is not gone through: what is held is the link. And nothing
/// is opened to be asked what it is, which for a device or a pipe can
/// be an act already. What is not one name is refused before anything
/// is looked up: nothing that leads out of the folder, or further down
/// in it.
fn look(folder: &File, name: &OsStr) -> Result<(File, fs::FileType), Unopened> {
    let written = name.as_bytes();
    if written.is_empty() || written == b"." || written == b".." || written.contains(&b'/') {
        return Err(Unopened::Failed(io::Error::new(
            io::ErrorKind::InvalidInput,
            "what is to be opened in a folder is not one name",
        )));
    }
    let held = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(in_it(folder, name))
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => Unopened::NotThere,
            _ => Unopened::Failed(error),
        })?;
    let kind = held.metadata().map_err(Unopened::Failed)?.file_type();
    Ok((held, kind))
}

/// What something that is neither a file, a folder nor a link is
/// called, in a word or two that go after "there is".
fn what_else(kind: fs::FileType) -> &'static str {
    if kind.is_fifo() || kind.is_socket() {
        "a pipe"
    } else {
        "a device"
    }
}

/// The listing of an open folder: see [`Listing`]. The system reads
/// it through its own link to the folder that is open, so what is
/// listed is that folder, whatever a path to it leads to by now.
#[derive(Default)]
struct Entries {
    read: Option<fs::ReadDir>,
}

impl Listing for Entries {
    fn next(&mut self, folder: &File) -> Option<io::Result<Entry>> {
        let read = match &mut self.read {
            Some(read) => read,
            None => match fs::read_dir(format!("/proc/self/fd/{}", folder.as_raw_fd())) {
                Ok(read) => self.read.insert(read),
                Err(error) => return Some(Err(error)),
            },
        };
        loop {
            let entry = match read.next()? {
                Ok(entry) => entry,
                Err(error) => return Some(Err(error)),
            };
            // What the entry is, without going through a link. An
            // entry that does not say is one that went while the
            // folder was listed.
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            return Some(Ok(Entry {
                name: entry.file_name(),
                kind: if kind.is_symlink() {
                    Kind::Link
                } else if kind.is_dir() {
                    Kind::Folder
                } else if kind.is_file() {
                    Kind::File
                } else {
                    Kind::Other
                },
                not_on_this_disk: false,
            }));
        }
    }
}

impl Tree for Unix {
    fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        let (held, kind) = look(folder, name)?;
        if kind.is_symlink() {
            return Err(Unopened::Link);
        }
        if kind.is_file() {
            return Err(Unopened::Other("a file"));
        }
        if !kind.is_dir() {
            return Err(Unopened::Other(what_else(kind)));
        }
        // That very folder, to be listed: through the link that the
        // system keeps to what is held.
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(format!("/proc/self/fd/{}", held.as_raw_fd()))
            .map_err(Unopened::Failed)
    }

    fn listing(&self) -> Box<dyn Listing> {
        Box::new(Entries::default())
    }

    fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
        // First what has the name, itself, and not opened.
        let (held, kind) = look(folder, name)?;
        if kind.is_symlink() {
            return Err(Unopened::Link);
        }
        if kind.is_dir() {
            return Err(Unopened::Other("a folder"));
        }
        if !kind.is_file() {
            return Err(Unopened::Other(what_else(kind)));
        }
        // Then that very file to be read: through the link that the
        // system keeps to what is held, which leads to the file and not
        // to whatever has its name by now. Without waiting, if another
        // program has asked to be told first.
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(format!("/proc/self/fd/{}", held.as_raw_fd()))
            .map_err(|error| match error.kind() {
                io::ErrorKind::WouldBlock => Unopened::Held,
                _ => Unopened::Failed(error),
            })
    }
}

/// One look at what is at `place`: see [`System::open`].
///
/// The root of everything is opened, and every name below it from the
/// folder before it, as what it is: a link is not gone through. What
/// stops the way, and what that means:
///
/// | What is found | What it is |
/// |---|---|
/// | A name that is not there, or a file where a folder of the way was | Nothing is at the place, if the folder that it would be in is on the place's volume: an answer. Otherwise that volume is away |
/// | A link at a name on the way | No answer: see [`super::a_link_on_the_way`] |
/// | A link, or a file, at the last name | Something else is at the place: an answer |
/// | What is at the last name, on another volume | The place's volume is away, or another lies over it |
/// | The system refuses | No answer |
fn open_once(place: &Place) -> Result<File, NotOpened> {
    down(place, true, &mut |_| {})
}

/// The way down to `place`, as [`open_once`] has it, with every folder
/// that was passed handed to `passed` as it is left: the root of
/// everything first, each still held. What is at the place itself is
/// returned and not handed over: open to be listed with `to_list`, and
/// otherwise held as a folder on the way is.
fn down(place: &Place, to_list: bool, passed: &mut dyn FnMut(File)) -> Result<File, NotOpened> {
    // Checked as a whole first: one name means one name.
    path_of(place).map_err(NotOpened::Failed)?;
    let on_its_volume = |about: &fs::Metadata| format!("{DEVICE}{}", about.dev()) == place.volume;
    // Without reading, and without going through a link: a folder on
    // the way is only passed through.
    let on_the_way = libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY;
    let mut at = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open("/")
        .map_err(NotOpened::Failed)?;
    if place.names.is_empty() {
        let about = at.metadata().map_err(NotOpened::Failed)?;
        if !on_its_volume(&about) {
            return Err(NotOpened::NoVolume);
        }
        if !to_list {
            return Ok(at);
        }
        return File::open("/").map_err(NotOpened::Failed);
    }
    for (index, name) in place.names.iter().enumerate() {
        let last = index + 1 == place.names.len();
        let here = in_it(&at, name);
        // "Nothing is there" is an answer about the place only if the
        // folder that it would be in is on the place's volume.
        // Otherwise that volume is away.
        let nothing = |at: &File| match at.metadata() {
            Ok(above) if on_its_volume(&above) => NotOpened::NotThere,
            Ok(_) => NotOpened::NoVolume,
            Err(error) => NotOpened::Failed(error),
        };
        // What has the name, itself: a link is not gone through.
        let seen = match fs::symlink_metadata(&here) {
            Ok(seen) => seen,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(nothing(&at)),
            Err(error) => return Err(NotOpened::Failed(error)),
        };
        if last {
            // A path leads to whatever volume is there now. Only what
            // is on the volume that the place names says anything
            // about the folder that was named.
            if !on_its_volume(&seen) {
                return Err(NotOpened::NoVolume);
            }
            if seen.is_symlink() {
                return Err(NotOpened::NoFolder("a link"));
            }
            if !seen.is_dir() {
                return Err(NotOpened::NoFolder("a file"));
            }
        } else {
            if seen.is_symlink() {
                return Err(super::a_link_on_the_way(index + 1, place.names.len()));
            }
            // A file where a folder of the way was: the folder of the
            // place is not there.
            if !seen.is_dir() {
                return Err(nothing(&at));
            }
        }
        let next = OpenOptions::new()
            .read(true)
            .custom_flags(if last && to_list {
                // To be read, for its listing. Not through a link, and
                // without waiting for anything that it might have
                // become since the look.
                libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK
            } else {
                on_the_way
            })
            .open(&here)
            .map_err(NotOpened::Failed)?;
        // If what was opened is not what was looked at a moment ago,
        // something was put there between the two.
        let opened = next.metadata().map_err(NotOpened::Failed)?;
        if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
            return Err(NotOpened::Failed(io::Error::other(
                "what is on the way to the place changed while it was being opened",
            )));
        }
        passed(std::mem::replace(&mut at, next));
    }
    Ok(at)
}

impl Places for Unix {
    fn place_of(&self, open: &File) -> io::Result<Place> {
        OfTheSystem.place_of(open)
    }

    fn names_of(&self, open: &File) -> io::Result<u64> {
        OfTheSystem.names_of(open)
    }
}

impl Unix {
    /// [`System::start`], with something done between the look at the
    /// path and the opening. Nothing is done there by the service. A
    /// test puts something else at the path at that moment, which is
    /// what somebody who can write there can do.
    fn start_with(path: &Path, between: impl FnOnce()) -> Result<Started, NotStarted> {
        // First what is there, without opening it: for a device or a
        // pipe, opening it can be an act already. A link is gone
        // through, here and below: it is the caller's path.
        let there = fs::metadata(path).map_err(NotStarted::Failed)?.file_type();
        if !there.is_dir() && !there.is_file() {
            return Err(NotStarted::Other(what_else(there)));
        }
        between();
        // Then the opening, without waiting if another program has
        // asked to be told first. If a terminal is put there between
        // the look and the opening, it does not become the service's.
        let open = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .map_err(|error| match error.kind() {
                io::ErrorKind::WouldBlock => NotStarted::Held,
                _ => NotStarted::Failed(error),
            })?;
        // And what was opened is what decides: the path can lead
        // elsewhere between the look and the opening.
        let kind = open
            .metadata()
            .map_err(|error| NotStarted::does_not_say(&error))?
            .file_type();
        if kind.is_dir() {
            Ok(Started::Folder(open))
        } else if kind.is_file() {
            Ok(Started::File(open))
        } else {
            Err(NotStarted::Other(what_else(kind)))
        }
    }
}

impl System for Unix {
    fn open(&self, place: &Place) -> Result<File, NotOpened> {
        super::twice(|| open_once(place))
    }

    fn content_is_elsewhere(&self, _open: &File) -> io::Result<bool> {
        Ok(false)
    }

    fn open_the_way(&self, place: &Place) -> Result<Vec<File>, NotOpened> {
        let mut way = Vec::with_capacity(place.names.len() + 1);
        let last = down(place, false, &mut |folder| way.push(folder))?;
        way.push(last);
        Ok(way)
    }

    fn open_to_list(&self, place: &Place) -> Result<File, NotOpened> {
        // What is opened to be asked can be listed here as it is.
        self.open(place)
    }

    fn start(&self, path: &Path) -> Result<Started, NotStarted> {
        Self::start_with(path, || {})
    }

    fn is_the_volume_of(&self, place: &Place, number: &str) -> io::Result<bool> {
        // Here a volume is known by the number of its device, which a
        // place names and which every answer about the place is held
        // to already. Another medium that the system has under the
        // same device number is not told apart from the first.
        let device = place
            .volume
            .strip_prefix(DEVICE)
            .and_then(|device| device.parse::<u64>().ok())
            .ok_or_else(|| io::Error::other("the place names no device"))?;
        Ok(format!("{device:x}") == super::volume_part(number))
    }

    fn number_of(&self, open: &File) -> io::Result<String> {
        let about = open.metadata()?;
        // The number of a folder on its device is given to a new folder
        // once the old one is gone, at once on some file systems. With
        // the moment at which the folder was made, it is this folder's
        // alone.
        let made = about.created().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "its file system does not say when a folder was made, and without that \
                     a folder has no number that lasts: {error}"
                ),
            )
        })?;
        let made = made
            .duration_since(UNIX_EPOCH)
            .map(|since| since.as_nanos())
            .unwrap_or(0);
        Ok(format!("{:x}-{:x}-{made:x}", about.dev(), about.ino()))
    }

    fn owner_of(&self, open: &File) -> io::Result<String> {
        Ok(format!("uid {}", open.metadata()?.uid()))
    }

    fn mark_of(&self, _open: &File, _make: bool) -> io::Result<Option<String>> {
        // Here the number has what a mark is for: the moment at which
        // the folder was made, which no user can set. So every folder
        // has the same mark, and nothing is written to any of them.
        Ok(Some(IN_THE_NUMBER.to_owned()))
    }

    fn others_who_can_write(&self, open: &File) -> io::Result<Vec<String>> {
        let about = open.metadata()?;
        let mode = about.mode();
        let mut others = Vec::new();
        if about.uid() != 0 {
            others.push(format!(
                "it belongs to the user uid {}, who can put files into it and change who \
                 else may",
                about.uid()
            ));
        }
        if mode & 0o002 != 0 {
            others.push("every user of this computer can put files into it".to_owned());
        } else if mode & 0o020 != 0 && about.gid() != 0 {
            others.push(format!(
                "the users of the group gid {} can put files into it",
                about.gid()
            ));
        }
        Ok(others)
    }

    fn folders_in(&self, place: &Place) -> io::Result<Listed> {
        // Opened as every folder of the list is, through no link, and
        // listed through what was opened. Once, where a look at an
        // entry asks twice: nothing ends by this answer, and a folder
        // that is not found is a look below that did not get
        // everywhere.
        let open = open_once(place).map_err(|not_opened| match not_opened {
            NotOpened::Failed(error) => error,
            NotOpened::NotThere => io::Error::from(io::ErrorKind::NotFound),
            NotOpened::NoVolume => io::Error::other("the volume that it is on is not there"),
            NotOpened::NoFolder(what) => io::Error::other(format!("there is {what} at its place")),
        })?;
        let mut listed = Listed::default();
        for entry in fs::read_dir(format!("/proc/self/fd/{}", open.as_raw_fd()))? {
            let entry = entry?;
            // What the entry is, without following a link.
            if !entry.file_type()?.is_dir() {
                continue;
            }
            match entry.file_name().into_string() {
                Ok(name) => listed.folders.push(name),
                Err(_) => listed.without_a_place += 1,
            }
        }
        listed.folders.sort();
        Ok(listed)
    }

    fn can_be_taken_out(&self, _place: &Place) -> bool {
        // Not asked on these systems.
        false
    }

    fn named(&self) -> Vec<(Named, Place)> {
        Vec::new()
    }

    fn written(&self, place: &Place) -> String {
        format!("/{}", place.names.join("/"))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn folder() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let real = fs::canonicalize(dir.path()).unwrap();
        (dir, real)
    }

    fn place_at(path: &std::path::Path) -> Place {
        Unix.place_of(&File::open(path).unwrap()).unwrap()
    }

    /// A lease on a file: what a program on Linux takes that wants to
    /// be told before another program opens its file, and then has
    /// time to let go of it. An opening that waits is held up for that
    /// time, which by default is three quarters of a minute and is the
    /// holder's to use. Given up when it is dropped.
    #[cfg(target_os = "linux")]
    struct Lease(File);

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    impl Lease {
        /// Takes a lease for writing on the file at `path`, which is
        /// one of the caller's own: the system gives a lease to a
        /// file's owner.
        fn on(path: &std::path::Path) -> io::Result<Self> {
            // The holder is told by a signal, and that signal ends a
            // program which has not said what to do with it. These
            // tests do not wait to be told, so it is ignored.
            // SAFETY: sets how one signal is treated, to "ignored": no
            // code of this program runs when it comes.
            unsafe { libc::signal(libc::SIGIO, libc::SIG_IGN) };
            let file = OpenOptions::new().read(true).write(true).open(path)?;
            // Tried for a while. The system gives a lease only while
            // nobody else has the file open, and a file that this
            // process has just closed can still be open for a moment:
            // another test that starts a program at that moment makes
            // a copy of this process, which holds everything that was
            // open here until the program has taken its place.
            let mut refused = io::Error::other("never asked");
            for _ in 0..200 {
                // SAFETY: the descriptor is open for as long as `file`
                // lives, and what is asked for is given as a number.
                let taken =
                    unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_WRLCK) };
                if taken != -1 {
                    return Ok(Self(file));
                }
                refused = io::Error::last_os_error();
                if refused.kind() != io::ErrorKind::WouldBlock {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(refused)
        }

        /// Lets go of the file, as a holder does that was told.
        fn give_up(&self) {
            // SAFETY: as above.
            unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_SETLEASE, libc::F_UNLCK) };
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for Lease {
        fn drop(&mut self) {
            self.give_up();
        }
    }

    /// The answers of this system about what is in an open folder, with
    /// a holder that lets go of its file when it is told: when an
    /// opening found the file held.
    #[cfg(target_os = "linux")]
    struct ToldToLetGo<'a>(&'a Lease);

    #[cfg(target_os = "linux")]
    impl Tree for ToldToLetGo<'_> {
        fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
            Unix.folder(folder, name)
        }

        fn listing(&self) -> Box<dyn Listing> {
            Unix.listing()
        }

        fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened> {
            let opened = Unix.file(folder, name);
            if matches!(opened, Err(Unopened::Held)) {
                self.0.give_up();
            }
            opened
        }
    }

    /// What step 3 is about, as Linux does it. A program holds a lease
    /// on a file. The opening by name does not wait for it and says
    /// that the file is held; when the lease is gone, the file is
    /// opened. And a scan that walks on what is open tries such a file
    /// once more: it reads the file if the holder let go when it was
    /// told, and names it if not.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_under_a_lease_is_not_waited_for_and_a_scan_tries_it_once_more() {
        use std::io::Read;
        use std::time::{Duration, Instant};

        use warden_engine::{CancelToken, NoObserver, Scanner, SkipReason, Start};

        let (_keep, dir) = folder();
        let leased = dir.join("leased.bin");
        fs::write(&leased, "what is in the file").unwrap();
        let open = Unix.open_to_list(&place_at(&dir)).unwrap();
        let by_its_name = || Unix.file(&open, OsStr::new("leased.bin"));
        assert_eq!(by_name(by_its_name()), "opened");

        // Held: the opening comes back at once and says so, twice, and
        // nothing is read. An opening that waited would be here for
        // three quarters of a minute.
        let lease = Lease::on(&leased).unwrap();
        let began = Instant::now();
        assert_eq!(by_name(by_its_name()), "held");
        assert_eq!(by_name(by_its_name()), "held");
        assert!(began.elapsed() < Duration::from_secs(10), "it waited");
        // Let go of: opened, and read.
        lease.give_up();
        let mut content = String::new();
        by_its_name().unwrap().read_to_string(&mut content).unwrap();
        assert_eq!(content, "what is in the file");
        drop(lease);

        // A scan, with a holder that never lets go: the file is tried
        // twice, half a second apart, and named as held back.
        let scan = |tree: &dyn Tree| {
            Scanner::builder()
                .build()
                .scan_open_folders(
                    vec![Start::Folder {
                        open: Unix.open_to_list(&place_at(&dir)).unwrap(),
                        shown: dir.clone(),
                    }],
                    tree,
                    &mut NoObserver,
                    &CancelToken::new(),
                    None,
                    crate::places::DEEPEST,
                )
                .unwrap()
        };
        let lease = Lease::on(&leased).unwrap();
        let began = Instant::now();
        let report = scan(&Unix);
        let lasted = began.elapsed();
        assert_eq!(report.stats.files_scanned, 0);
        assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.skipped[0].reason, SkipReason::HeldBack);
        assert_eq!(report.skipped[0].path, leased);
        assert!(lasted >= Duration::from_millis(500), "{lasted:?}");
        assert!(
            lasted < Duration::from_secs(10),
            "the scan waited: {lasted:?}"
        );
        drop(lease);

        // And with a holder that lets go when it is told: the file is
        // read at the second try, and nothing is named.
        let lease = Lease::on(&leased).unwrap();
        let report = scan(&ToldToLetGo(&lease));
        assert_eq!(report.stats.files_scanned, 1);
        assert_eq!(report.stats.bytes_scanned, 19);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    }

    /// How the opening of a start went, in a word.
    fn started(start: Result<Started, NotStarted>) -> String {
        match start {
            Ok(Started::Folder(_)) => "a folder".to_owned(),
            Ok(Started::File(_)) => "a file".to_owned(),
            Err(NotStarted::Held) => "held".to_owned(),
            Err(NotStarted::Other(what)) => format!("there is {what}"),
            Err(NotStarted::Failed(error)) => format!("failed: {:?}", error.kind()),
        }
    }

    /// What a scan starts at is opened by the path that its caller
    /// named. A link is gone through, at the end of the path and on
    /// the way: it is the caller's path. What comes of it is a folder
    /// that can be listed or a file that can be read, and what is
    /// neither is not opened at all.
    #[test]
    fn a_start_is_opened_by_its_path_as_a_folder_or_a_file_and_as_nothing_else() {
        use std::io::Read;
        use std::sync::mpsc;
        use std::time::Duration;

        let (_keep, dir) = folder();
        let games = dir.join("games");
        fs::create_dir(&games).unwrap();
        fs::write(games.join("file.bin"), "what is in the file").unwrap();
        symlink(&games, dir.join("to the folder")).unwrap();
        symlink(games.join("file.bin"), dir.join("to the file")).unwrap();
        symlink(dir.join("gone"), dir.join("to nothing")).unwrap();
        let read = |start: Result<Started, NotStarted>| {
            let Ok(Started::File(mut open)) = start else {
                panic!("not a file: {}", started(start));
            };
            let mut content = String::new();
            open.read_to_string(&mut content).unwrap();
            content
        };
        let names_in = |start: Result<Started, NotStarted>| {
            let Ok(Started::Folder(open)) = start else {
                panic!("not a folder: {}", started(start));
            };
            listed(&open)
        };
        let the_one_file = [("file.bin".to_owned(), Kind::File)];

        // A folder, open to be listed, and a file, open to be read.
        assert_eq!(names_in(Unix.start(&games)), the_one_file);
        assert_eq!(
            read(Unix.start(&games.join("file.bin"))),
            "what is in the file"
        );
        // Links are gone through: at the end of the path, and on the
        // way.
        assert_eq!(
            names_in(Unix.start(&dir.join("to the folder"))),
            the_one_file
        );
        assert_eq!(
            read(Unix.start(&dir.join("to the file"))),
            "what is in the file"
        );
        assert_eq!(
            read(Unix.start(&dir.join("to the folder").join("file.bin"))),
            "what is in the file"
        );
        // Nothing there: under the name, behind a link, and below a
        // file.
        assert_eq!(started(Unix.start(&dir.join("gone"))), "failed: NotFound");
        assert_eq!(
            started(Unix.start(&dir.join("to nothing"))),
            "failed: NotFound"
        );
        assert_eq!(
            started(Unix.start(&games.join("file.bin").join("below"))),
            "failed: NotADirectory"
        );

        // A socket and a device are neither, and so is what a link to
        // one leads to.
        let _socket = std::os::unix::net::UnixListener::bind(dir.join("a socket")).unwrap();
        assert_eq!(
            started(Unix.start(&dir.join("a socket"))),
            "there is a pipe"
        );
        assert_eq!(
            started(Unix.start(std::path::Path::new("/dev/null"))),
            "there is a device"
        );
        symlink("/dev/null", dir.join("to a device")).unwrap();
        assert_eq!(
            started(Unix.start(&dir.join("to a device"))),
            "there is a device"
        );

        // A pipe is not opened to be asked what it is: for whatever
        // waits at its other end, an opening is an act already. Here a
        // program waits to write to the pipe, which it can from the
        // moment that anybody opens the pipe to read. It is still
        // waiting after the pipe was named as a start.
        let pipe = dir.join("a pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap();
        assert!(made.success());
        let (opened, was_opened) = mpsc::channel();
        let writer = {
            let pipe = pipe.clone();
            std::thread::spawn(move || {
                let open = OpenOptions::new().write(true).open(pipe);
                let _ = opened.send(());
                open.is_ok()
            })
        };
        // Time for the program to get as far as waiting.
        assert!(was_opened.recv_timeout(Duration::from_millis(200)).is_err());
        assert_eq!(started(Unix.start(&pipe)), "there is a pipe");
        assert!(
            was_opened.recv_timeout(Duration::from_millis(300)).is_err(),
            "the pipe was opened to be asked what it is"
        );
        // The test lets the program go: it opens the pipe itself.
        let reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&pipe)
            .unwrap();
        assert!(writer.join().unwrap());
        drop(reader);

        // A folder that is closed to whoever asks is refused, for
        // whoever the system refuses.
        fs::set_permissions(&games, fs::Permissions::from_mode(0o000)).unwrap();
        let refused = fs::read_dir(&games).is_err();
        let said = started(Unix.start(&games));
        fs::set_permissions(&games, fs::Permissions::from_mode(0o700)).unwrap();
        if refused {
            assert_eq!(said, "failed: PermissionDenied");
        } else {
            // Whoever runs this is refused nothing by access rights.
            assert_eq!(said, "a folder");
        }
    }

    /// What was opened says what a start is, and not the look at the
    /// path before the opening: the path can come to lead elsewhere
    /// between the two. Here the test puts something else there at
    /// that moment.
    #[test]
    fn what_a_start_is_is_asked_of_what_was_opened() {
        let (_keep, dir) = folder();
        let path = dir.join("it");

        // A file at the look, and a folder at the opening.
        fs::write(&path, "x").unwrap();
        let start = Unix::start_with(&path, || {
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
        });
        assert_eq!(started(start), "a folder");
        // A folder at the look, and a file at the opening.
        let start = Unix::start_with(&path, || {
            fs::remove_dir(&path).unwrap();
            fs::write(&path, "x").unwrap();
        });
        assert_eq!(started(start), "a file");
        // A file at the look, and a pipe at the opening: the look did
        // not see it, so it is opened, and what was opened is refused.
        let start = Unix::start_with(&path, || {
            fs::remove_file(&path).unwrap();
            let made = std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap();
            assert!(made.success());
        });
        assert_eq!(started(start), "there is a pipe");
        // A file at the look, and nothing at the opening.
        fs::remove_file(&path).unwrap();
        fs::write(&path, "x").unwrap();
        let start = Unix::start_with(&path, || fs::remove_file(&path).unwrap());
        assert_eq!(started(start), "failed: NotFound");
    }

    /// A start that a program holds with a lease is not waited for:
    /// the opening comes back at once and says that it is held, and
    /// when the holder has let go, the file is opened. An opening that
    /// waited would be here for three quarters of a minute.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_start_under_a_lease_is_not_waited_for() {
        use std::time::{Duration, Instant};

        let (_keep, dir) = folder();
        let leased = dir.join("leased.bin");
        fs::write(&leased, "what is in the file").unwrap();
        let lease = Lease::on(&leased).unwrap();
        let began = Instant::now();
        assert_eq!(started(Unix.start(&leased)), "held");
        assert_eq!(started(Unix.start(&leased)), "held");
        assert!(began.elapsed() < Duration::from_secs(10), "it waited");
        lease.give_up();
        assert_eq!(started(Unix.start(&leased)), "a file");
    }

    /// How an opening by name went, in a word.
    fn by_name(opened: Result<File, Unopened>) -> String {
        match opened {
            Ok(_) => "opened".to_owned(),
            Err(Unopened::NotThere) => "not there".to_owned(),
            Err(Unopened::Link) => "a link".to_owned(),
            Err(Unopened::Other(what)) => format!("there is {what}"),
            Err(Unopened::Held) => "held".to_owned(),
            Err(Unopened::Failed(error)) => format!("failed: {:?}", error.kind()),
        }
    }

    #[test]
    fn a_file_is_opened_by_its_name_from_its_open_folder_and_nothing_else_is() {
        use std::io::Read;

        let (_keep, dir) = folder();
        let games = dir.join("games");
        fs::create_dir(&games).unwrap();
        fs::write(games.join("file.bin"), "what was listed").unwrap();
        fs::write(dir.join("outside.bin"), "outside the folder").unwrap();
        let open = Unix.open(&place_at(&games)).unwrap();
        let file = |name: &str| Unix.file(&open, OsStr::new(name));
        let read = |mut file: File| {
            let mut content = String::new();
            file.read_to_string(&mut content).unwrap();
            content
        };

        // The file, to be read.
        assert_eq!(read(file("file.bin").unwrap()), "what was listed");
        // Nothing of that name.
        assert_eq!(by_name(file("no such file")), "not there");
        // A link, to a file, to a folder, and to nothing: it is not
        // gone through, whatever it leads to.
        symlink(games.join("file.bin"), games.join("to a file")).unwrap();
        symlink(&dir, games.join("to a folder")).unwrap();
        symlink(games.join("gone"), games.join("to nothing")).unwrap();
        for link in ["to a file", "to a folder", "to nothing"] {
            assert_eq!(by_name(file(link)), "a link", "{link}");
        }
        // A folder under the name.
        fs::create_dir(games.join("a folder")).unwrap();
        assert_eq!(by_name(file("a folder")), "there is a folder");
        // A pipe that waits for somebody to write to it, and a socket:
        // neither is opened, and nothing waits at the pipe.
        let made = std::process::Command::new("mkfifo")
            .arg(games.join("a pipe"))
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(by_name(file("a pipe")), "there is a pipe");
        let _socket = std::os::unix::net::UnixListener::bind(games.join("a socket")).unwrap();
        assert_eq!(by_name(file("a socket")), "there is a pipe");
        // What is not one name is not looked up at all: nothing that
        // leads out of the folder, or further down in it.
        fs::write(games.join("a folder").join("below.bin"), "x").unwrap();
        for not_a_name in [
            "",
            ".",
            "..",
            "../outside.bin",
            "a folder/below.bin",
            "/etc/hostname",
        ] {
            assert_eq!(
                by_name(file(not_a_name)),
                "failed: InvalidInput",
                "{not_a_name:?}"
            );
        }

        // The point of it. The folder is moved away after it was
        // opened, and another is put where it was, with a file of the
        // same name. The path now leads to that one. What is opened by
        // the name is the file in the folder that was listed.
        fs::rename(&games, dir.join("moved")).unwrap();
        fs::create_dir(&games).unwrap();
        fs::write(games.join("file.bin"), "what the path leads to now").unwrap();
        assert_eq!(read(file("file.bin").unwrap()), "what was listed");
        assert_eq!(
            fs::read_to_string(games.join("file.bin")).unwrap(),
            "what the path leads to now"
        );
        // And a link where the file was listed is a link.
        fs::remove_file(dir.join("moved").join("file.bin")).unwrap();
        symlink(dir.join("outside.bin"), dir.join("moved").join("file.bin")).unwrap();
        assert_eq!(by_name(file("file.bin")), "a link");

        // The folder that is held is removed, with all that is in it,
        // and put there anew. What is asked of the one that is held is
        // gone, and the file in the new one is not found through it.
        let (_keep_gone, gone) = folder();
        fs::write(gone.join("file.bin"), "x").unwrap();
        let held = Unix.open(&place_at(&gone)).unwrap();
        fs::remove_dir_all(&gone).unwrap();
        fs::create_dir(&gone).unwrap();
        fs::write(gone.join("file.bin"), "in the new folder").unwrap();
        assert_eq!(
            by_name(Unix.file(&held, OsStr::new("file.bin"))),
            "not there"
        );

        // A file that its owner may not read is refused, for whoever
        // the system refuses.
        fs::write(dir.join("moved").join("closed.bin"), "x").unwrap();
        fs::set_permissions(
            dir.join("moved").join("closed.bin"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        if File::open(dir.join("moved").join("closed.bin")).is_err() {
            assert_eq!(by_name(file("closed.bin")), "failed: PermissionDenied");
        } else {
            // Whoever runs this is refused nothing by access rights.
            assert_eq!(by_name(file("closed.bin")), "opened");
        }
    }

    /// Everything that a listing gives for an open folder, by name.
    fn listed(folder: &File) -> Vec<(String, Kind)> {
        let mut listing = Unix.listing();
        let mut entries = Vec::new();
        while let Some(entry) = listing.next(folder) {
            let entry = entry.unwrap();
            assert!(!entry.not_on_this_disk);
            entries.push((entry.name.to_string_lossy().into_owned(), entry.kind));
        }
        entries.sort_by(|one, other| one.0.cmp(&other.0));
        entries
    }

    #[test]
    fn a_folder_is_opened_by_its_name_and_listed_through_what_was_opened() {
        let (_keep, dir) = folder();
        let games = dir.join("games");
        fs::create_dir_all(games.join("a folder").join("deeper")).unwrap();
        fs::write(games.join("a folder").join("below.bin"), "x").unwrap();
        fs::write(games.join("file.bin"), "x").unwrap();
        symlink(games.join("file.bin"), games.join("to a file")).unwrap();
        symlink(&dir, games.join("to a folder")).unwrap();
        symlink(games.join("gone"), games.join("to nothing")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(games.join("a pipe"))
            .status()
            .unwrap();
        assert!(made.success());
        let open = Unix.open_to_list(&place_at(&games)).unwrap();

        // The listing: every name once, with what it is, and neither
        // the folder's name for itself nor for the folder above it. A
        // link is a link, whatever it leads to.
        assert_eq!(
            listed(&open),
            [
                ("a folder".to_owned(), Kind::Folder),
                ("a pipe".to_owned(), Kind::Other),
                ("file.bin".to_owned(), Kind::File),
                ("to a file".to_owned(), Kind::Link),
                ("to a folder".to_owned(), Kind::Link),
                ("to nothing".to_owned(), Kind::Link),
            ]
        );

        // A folder by its name, and what is not one.
        let folder = |name: &str| Unix.folder(&open, OsStr::new(name));
        let below = folder("a folder").unwrap();
        assert_eq!(
            listed(&below),
            [
                ("below.bin".to_owned(), Kind::File),
                ("deeper".to_owned(), Kind::Folder),
            ]
        );
        assert_eq!(by_name(folder("no such folder")), "not there");
        assert_eq!(by_name(folder("file.bin")), "there is a file");
        assert_eq!(by_name(folder("a pipe")), "there is a pipe");
        for link in ["to a file", "to a folder", "to nothing"] {
            assert_eq!(by_name(folder(link)), "a link", "{link}");
        }
        for not_a_name in ["", ".", "..", "../games", "a folder/deeper"] {
            assert_eq!(
                by_name(folder(not_a_name)),
                "failed: InvalidInput",
                "{not_a_name:?}"
            );
        }
        // And a file in it, by its name from what was opened.
        assert_eq!(
            by_name(Unix.file(&below, OsStr::new("below.bin"))),
            "opened"
        );

        // A listing keeps where it is while another folder is listed,
        // and a folder with many names gives each of them once.
        let many = dir.join("many");
        fs::create_dir_all(many.join("in the middle")).unwrap();
        for number in 0..3000 {
            fs::write(many.join(format!("file {number:04}.bin")), "").unwrap();
        }
        let open_many = Unix.open_to_list(&place_at(&many)).unwrap();
        let mut listing = Unix.listing();
        let mut names = Vec::new();
        while let Some(entry) = listing.next(&open_many) {
            let entry = entry.unwrap();
            if entry.kind == Kind::Folder {
                // Into it, and back.
                let inner = Unix.folder(&open_many, &entry.name).unwrap();
                assert_eq!(listed(&inner), []);
            }
            names.push(entry.name.to_string_lossy().into_owned());
        }
        names.sort();
        let mut expected: Vec<String> = (0..3000)
            .map(|number| format!("file {number:04}.bin"))
            .collect();
        expected.push("in the middle".to_owned());
        expected.sort();
        assert_eq!(names, expected);

        // The point of it. The folder is moved away after it was
        // opened, and another is put where it was. What is listed, and
        // what is opened by a name, is in the folder that was opened.
        fs::rename(&games, dir.join("moved")).unwrap();
        fs::create_dir_all(games.join("put there since")).unwrap();
        assert_eq!(listed(&open).len(), 6);
        assert_eq!(by_name(folder("put there since")), "not there");
        assert_eq!(by_name(folder("a folder")), "opened");
        // A link where a folder was listed is a link.
        fs::remove_dir_all(dir.join("moved").join("a folder")).unwrap();
        symlink(&dir, dir.join("moved").join("a folder")).unwrap();
        assert_eq!(by_name(folder("a folder")), "a link");
        // A folder that was removed while it is held has nothing in it.
        fs::remove_dir_all(dir.join("moved")).unwrap();
        assert_eq!(listed(&open), []);
        assert_eq!(by_name(folder("a folder")), "not there");
    }

    #[test]
    fn a_folder_is_opened_by_its_place_and_a_link_or_a_file_there_is_no_folder() {
        let (_keep, dir) = folder();
        fs::create_dir(dir.join("games")).unwrap();
        let place = place_at(&dir.join("games"));
        assert_eq!(Unix.written(&place), dir.join("games").to_string_lossy());

        let open = Unix.open(&place).unwrap();
        assert_eq!(Unix.place_of(&open).unwrap(), place);

        // Nothing there.
        fs::remove_dir(dir.join("games")).unwrap();
        assert!(matches!(Unix.open(&place), Err(NotOpened::NotThere)));
        // A file there.
        fs::write(dir.join("games"), "x").unwrap();
        assert!(matches!(
            Unix.open(&place),
            Err(NotOpened::NoFolder("a file"))
        ));
        // A link to a folder there: it is not followed.
        fs::remove_file(dir.join("games")).unwrap();
        fs::create_dir(dir.join("elsewhere")).unwrap();
        symlink(dir.join("elsewhere"), dir.join("games")).unwrap();
        assert!(matches!(
            Unix.open(&place),
            Err(NotOpened::NoFolder("a link"))
        ));
        // The same names on a volume that is not this one: that
        // volume is away, whether a folder, a link, a file or nothing
        // is at the path now. None of that is an answer about the
        // folder that was named.
        let on_another_volume = |path: &std::path::Path| Place {
            volume: "device 4294967295".to_owned(),
            names: place_at(&dir)
                .names
                .into_iter()
                .chain(
                    path.strip_prefix(&dir)
                        .unwrap()
                        .iter()
                        .map(|name| name.to_string_lossy().into_owned()),
                )
                .collect(),
        };
        fs::write(dir.join("a-file"), "x").unwrap();
        for at in [
            "elsewhere",
            "games",
            "a-file",
            "nothing",
            "nothing/below/it",
        ] {
            let opened = Unix.open(&on_another_volume(&dir.join(at)));
            assert!(
                matches!(opened, Err(NotOpened::NoVolume)),
                "{at}: {opened:?}"
            );
        }
        // On its own volume, nothing is there, also where the folders
        // above it are gone as well: the nearest one that is there is
        // on the volume.
        let gone = Place {
            volume: place.volume.clone(),
            names: on_another_volume(&dir.join("nothing/below/it")).names,
        };
        assert!(matches!(Unix.open(&gone), Err(NotOpened::NotThere)));
        for bad in [
            Place {
                volume: "C:".to_owned(),
                names: Vec::new(),
            },
            Place {
                volume: place.volume.clone(),
                names: vec!["..".to_owned()],
            },
            Place {
                volume: place.volume.clone(),
                names: vec!["a/b".to_owned()],
            },
        ] {
            assert!(
                matches!(Unix.open(&bad), Err(NotOpened::Failed(_))),
                "{bad:?}"
            );
        }
    }

    /// How a look at a place went, in a few words.
    fn how(place: &Place) -> String {
        match Unix.open(place) {
            Ok(_) => "opened".to_owned(),
            Err(NotOpened::NotThere) => "not there".to_owned(),
            Err(NotOpened::NoVolume) => "no volume".to_owned(),
            Err(NotOpened::NoFolder(what)) => format!("no folder: {what}"),
            Err(NotOpened::Failed(error)) => format!("no answer: {error}"),
        }
    }

    #[test]
    fn the_way_to_a_place_goes_through_no_link_and_each_stop_is_what_it_is() {
        let (_keep, dir) = folder();
        let (a, b) = (dir.join("a"), dir.join("a").join("b"));
        let games = b.join("games");
        fs::create_dir_all(games.join("saves")).unwrap();
        let place = place_at(&games);
        let names = place.names.len();
        assert_eq!(how(&place), "opened");
        // What is in it, read through what was opened.
        assert_eq!(Unix.folders_in(&place).unwrap().folders, ["saves"]);
        // And the root of everything is a place like any other.
        let root = Place {
            volume: place_at(std::path::Path::new("/")).volume,
            names: Vec::new(),
        };
        assert_eq!(how(&root), "opened");

        // Somewhere else, with folders of the same names in it, for
        // links to lead to: whoever goes through a link finds a folder
        // of the right name there, with another folder in it.
        let elsewhere = dir.join("elsewhere");
        fs::create_dir_all(elsewhere.join("b").join("games").join("behind a link")).unwrap();
        fs::create_dir_all(elsewhere.join("games").join("behind a link")).unwrap();
        let kept = dir.join("kept");
        let on_the_way = |name_from_the_top: usize| {
            format!(
                "no answer: there is a link on the way to it, at name {name_from_the_top} of \
                 {names} from the top, and the service does not go through a link to see what \
                 is behind it"
            )
        };

        // A link at the last name. Something else is at the place: an
        // answer.
        fs::rename(&games, &kept).unwrap();
        symlink(elsewhere.join("games"), &games).unwrap();
        assert_eq!(how(&place), "no folder: a link");
        assert!(Unix.folders_in(&place).is_err());
        fs::remove_file(&games).unwrap();
        fs::rename(&kept, &games).unwrap();
        assert_eq!(how(&place), "opened");

        // A link at the name above it. No answer: the folder may be
        // where it was, behind a name that somebody changed. And what
        // is behind the link is not listed, which a whole path opened
        // in one go would list.
        fs::rename(&b, &kept).unwrap();
        symlink(elsewhere.join("b"), &b).unwrap();
        assert_eq!(how(&place), on_the_way(names - 1));
        let listed = Unix.folders_in(&place);
        assert!(listed.is_err(), "{listed:?}");
        let through: Vec<_> = fs::read_dir(&games)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(through, ["behind a link"]);
        fs::remove_file(&b).unwrap();
        fs::rename(&kept, &b).unwrap();
        assert_eq!(how(&place), "opened");

        // And at the name above that.
        fs::rename(&a, &kept).unwrap();
        symlink(&elsewhere, &a).unwrap();
        assert_eq!(how(&place), on_the_way(names - 2));
        assert!(Unix.folders_in(&place).is_err());
        fs::remove_file(&a).unwrap();
        fs::rename(&kept, &a).unwrap();
        assert_eq!(how(&place), "opened");

        // A file at the last name: something else is at the place.
        fs::remove_dir_all(&games).unwrap();
        fs::write(&games, "x").unwrap();
        assert_eq!(how(&place), "no folder: a file");
        // A name that is not there: nothing is at the place. The last
        // name, a name on the way, and a file where a folder of the way
        // was.
        fs::remove_file(&games).unwrap();
        assert_eq!(how(&place), "not there");
        fs::remove_dir(&b).unwrap();
        assert_eq!(how(&place), "not there");
        fs::write(&b, "x").unwrap();
        assert_eq!(how(&place), "not there");
        // A link to a file where a folder of the way was is a link.
        fs::remove_file(&b).unwrap();
        symlink(dir.join("kept"), &b).unwrap();
        assert_eq!(how(&place), on_the_way(names - 1));
    }

    #[test]
    fn the_volume_at_a_place_is_the_one_that_a_folders_number_begins_with() {
        let (_keep, dir) = folder();
        fs::create_dir(dir.join("games")).unwrap();
        let place = place_at(&dir.join("games"));
        let number = Unix
            .number_of(&File::open(dir.join("games")).unwrap())
            .unwrap();
        assert!(Unix.is_the_volume_of(&place, &number).unwrap());
        // Also when the folder is gone: the question is about the
        // volume.
        fs::remove_dir(dir.join("games")).unwrap();
        assert!(Unix.is_the_volume_of(&place, &number).unwrap());
        // A number of another volume, with the rest as it was.
        let (volume, rest) = number.split_once('-').unwrap();
        let elsewhere = format!("{volume}0-{rest}");
        assert!(!Unix.is_the_volume_of(&place, &elsewhere).unwrap());
        // A place that names no device is no place of this system's.
        let nowhere = Place {
            volume: "somewhere".to_owned(),
            names: place.names.clone(),
        };
        assert!(Unix.is_the_volume_of(&nowhere, &number).is_err());
    }

    #[test]
    fn a_folders_number_stays_with_it_and_a_new_folder_of_its_name_has_another() {
        let (_keep, dir) = folder();
        fs::create_dir(dir.join("games")).unwrap();
        let number = Unix
            .number_of(&File::open(dir.join("games")).unwrap())
            .unwrap();
        // Asked again, renamed, moved, and with something put into it.
        assert_eq!(
            Unix.number_of(&File::open(dir.join("games")).unwrap())
                .unwrap(),
            number
        );
        fs::create_dir(dir.join("other")).unwrap();
        fs::rename(dir.join("games"), dir.join("other").join("Games")).unwrap();
        fs::write(dir.join("other").join("Games").join("file"), "x").unwrap();
        assert_eq!(
            Unix.number_of(&File::open(dir.join("other").join("Games")).unwrap())
                .unwrap(),
            number
        );
        // Removed, and a folder made under the name it had: on the file
        // systems that give the number of the old folder to the new
        // one, the moment at which it was made tells the two apart.
        fs::remove_dir_all(dir.join("other")).unwrap();
        fs::create_dir(dir.join("games")).unwrap();
        assert_ne!(
            Unix.number_of(&File::open(dir.join("games")).unwrap())
                .unwrap(),
            number
        );
        // And two folders that are there together have two numbers.
        fs::create_dir(dir.join("games2")).unwrap();
        assert_ne!(
            Unix.number_of(&File::open(dir.join("games")).unwrap())
                .unwrap(),
            Unix.number_of(&File::open(dir.join("games2")).unwrap())
                .unwrap()
        );
    }

    #[test]
    fn who_else_can_write_is_read_from_the_owner_and_the_rights() {
        let (_keep, dir) = folder();
        let games = dir.join("games");
        fs::create_dir(&games).unwrap();
        let own = fs::metadata(&games).unwrap().uid();
        let look = |mode: u32| {
            fs::set_permissions(&games, fs::Permissions::from_mode(mode)).unwrap();
            Unix.others_who_can_write(&File::open(&games).unwrap())
                .unwrap()
        };
        let owner: Vec<String> = if own == 0 {
            Vec::new()
        } else {
            vec![format!(
                "it belongs to the user uid {own}, who can put files into it and change who else may"
            )]
        };
        // Who owns it, as an entry of the list keeps it.
        assert_eq!(
            Unix.owner_of(&File::open(&games).unwrap()).unwrap(),
            format!("uid {own}")
        );
        // Closed to everybody but its owner.
        assert_eq!(look(0o755), owner);
        // Open to everybody, with and without the mark that keeps one
        // user from removing another's files.
        for mode in [0o777, 0o1777, 0o757] {
            let others = look(mode);
            assert_eq!(
                others.last().map(String::as_str),
                Some("every user of this computer can put files into it"),
                "{mode:o}"
            );
            assert_eq!(others.len(), owner.len() + 1);
        }
        // Open to a group, which is said unless it is the system's own.
        let group = fs::metadata(&games).unwrap().gid();
        let others = look(0o775);
        if group == 0 {
            assert_eq!(others, owner);
        } else {
            assert_eq!(
                others.last().unwrap(),
                &format!("the users of the group gid {group} can put files into it")
            );
        }
    }

    #[test]
    fn the_folders_in_a_folder_are_its_folders_and_no_links_or_files() {
        use std::os::unix::ffi::OsStrExt;

        let (_keep, dir) = folder();
        for name in ["b", "a", "c"] {
            fs::create_dir(dir.join(name)).unwrap();
        }
        fs::write(dir.join("a-file"), "x").unwrap();
        symlink(dir.join("a"), dir.join("a-link")).unwrap();
        fs::create_dir(dir.join(std::ffi::OsStr::from_bytes(&[0xff]))).unwrap();

        let listed = Unix.folders_in(&place_at(&dir)).unwrap();
        assert_eq!(listed.folders, ["a", "b", "c"]);
        assert_eq!(listed.without_a_place, 1);
        assert!(Unix.folders_in(&place_at(&dir).of("not-there")).is_err());
    }
}
