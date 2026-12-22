//! What the service keeps from one run to the next.
//!
//! Each part of the state is a small file of JSON in a folder that the
//! service is given: the installed service's own folder, which is closed
//! to the users of the computer, or the folder that a service in a
//! terminal was started with. A service without a folder keeps nothing.
//!
//! # A file is replaced as a whole
//!
//! A change is written to a new file beside the old one, written through
//! to the disk, and put in the old one's place in one step. So what is
//! under the part's name is the old file or the new one and never half
//! of each, whenever the program ends, and whenever the power goes on a
//! file system that replaces a name in one step, as NTFS and the common
//! ones of Linux do. The new file is always one that this program made:
//! a file that is in the way under its name is removed first, so that
//! what takes the part's place has the access rights that the folder
//! gives a new file, and not those of a file that somebody put there.
//!
//! # A file that cannot be used
//!
//! does not stop the service, and is not passed over in silence. A file
//! that is not there means the defaults. Three other cases are told
//! apart, because the right thing to do differs:
//!
//! - **It cannot be opened or read at this moment.** A backup holds it,
//!   or the disk fails. It is tried a few times. Then the defaults are
//!   used, the file is left where it is, and changes to this part are
//!   refused: a file that was only busy must not be written over.
//! - **It was read, and is not what it should be.** It is put aside under
//!   another name, never over a file that was put aside before, and the
//!   defaults are used.
//! - **It was written by a newer program.** It is left alone, the
//!   defaults are used, and changes are refused.
//!
//! In each case [`Part::notes`] says so for as long as it is so, for
//! `status` and for the log. For a file that was put aside, that is until
//! somebody who may has set this part of the state again, and it is told
//! from the file put aside still being there: a note in memory would be
//! gone with the next start, and the service would then say nothing
//! about a file that is simply missing.
//!
//! # A file that somebody else could have written
//!
//! The installed service's folder is closed to the users of the
//! computer. That says who may put a file into the folder, and not who
//! may write to a file that is in it: a file has access rights of its
//! own, and one that an administrator moved there brought them along.
//! So a service that runs with more rights than its callers has every
//! file of its state looked at before it reads it or adds to it, by
//! whoever knows what "closed" means on the system: see [`Vetting`]. A
//! file that does not pass is put aside like one that is not what it
//! should be, and for the same reason: what it holds is not known to
//! be what somebody who may set it.
//!
//! A file there that the service itself is refused, the look at it or
//! the opening, is not a file that the service made either, and it is
//! not a file that is only busy. It is tried a few times, as a busy one
//! is, and then the service tries to put it aside. Whether it can is
//! the system's to say, and on Windows it usually says no: a file whose
//! access rights give the system nothing can be neither looked at nor
//! moved by a service that has kept none of the system's privileges for
//! that, whatever its rights on the folder are. CI's Windows showed
//! that. The part then stands as one whose file cannot be read: the
//! defaults, changes refused, and a note with the whole reason, at
//! every start, until an administrator removes the file. Nobody else
//! can have put it there.
//!
//! # When a layout changes
//!
//! A file says the number of its layout. A program that adds a field
//! raises the number and says in [`Stored::from_older`] how a file of a
//! number before it is read; one that meets a higher number than its
//! own leaves the file alone, and one that meets a lower number that it
//! has no way to read puts the file aside. A field that a program does
//! not know, in a file of a layout that it does know, makes the file
//! one that is not what it should be: half of what somebody set is not
//! what they set.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use warden_engine::text::printable;

use crate::log::FileLog;

/// The largest file of state that is read. One that is larger is not
/// what the service wrote.
const MAX_BYTES: u64 = 1024 * 1024;

/// How often a file that cannot be opened or read is tried.
const TRIES: u32 = 5;

/// How long is waited between two tries.
pub const PAUSE: Duration = Duration::from_millis(200);

/// How many files that were put aside and have been seen are kept for
/// one part. Older ones are removed.
const SEEN_KEPT: usize = 3;

/// How many characters of what is wrong with a file go into a sentence
/// about it.
const REASON_CHARS: usize = 300;

/// What marks a file that was put aside, after the part's own name.
const BROKEN: &str = ".broken-";

/// What is added to the name of a file that was put aside once the part
/// has been set again.
const SEEN: &str = ".seen";

/// The look at a file of the state before it is used, where the folder
/// of the state is one that the users of the computer are kept out of:
/// whether nobody but the service's own side can change the file. The
/// inner error says why not, in words that go into a sentence after
/// "it is not closed to the users of this computer:". The outer one is
/// for a file that could not be opened or asked.
pub type Vetting<'a> = dyn Fn(&Path) -> io::Result<Result<(), String>> + Sync + 'a;

/// One part of the state, as it is laid out in its file.
pub trait Stored: Serialize + DeserializeOwned + Default + Clone {
    /// The file's name in the folder of the state.
    const FILE: &'static str;
    /// What the part is called in a sentence: "the settings".
    const CALLED: &'static str;
    /// The number of this layout. A file says which layout it has, and
    /// one with a higher number was written by a newer program.
    const LAYOUT: u32;

    /// Brings the fields of a file of the older layout `layout` to the
    /// current one, and says whether it could. What an older program
    /// wrote has to be read by the one that comes after it: a setting
    /// that an update loses is a setting that somebody set and that
    /// does not hold. A part that has had one layout so far knows no
    /// older one, which is what this says unless it is written anew.
    fn from_older(_layout: u32, _fields: &mut serde_json::Map<String, Value>) -> bool {
        false
    }
}

/// The settings are kept as they travel: the file has what a caller is
/// told, and its layout's number.
impl Stored for warden_ipc::Settings {
    const FILE: &'static str = "settings.json";
    const CALLED: &'static str = "the settings";
    const LAYOUT: u32 = 1;
}

/// How a part of the state stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// As it should be: its file was read, or there is none and the
    /// defaults hold.
    Sound,
    /// The service was given no folder, so this part is the defaults and
    /// stays the defaults.
    NotKept,
    /// The file is there and could not be opened or read, with the
    /// reason. The defaults hold for this run, and the part cannot be
    /// changed.
    Unreadable(String),
    /// The file was written by a newer program, in this layout. The
    /// defaults hold, and the part cannot be changed.
    Newer(u32),
}

/// One part of the state: what it is now, where it is kept, and how it
/// stands.
#[derive(Debug)]
pub struct Part<T> {
    folder: Option<PathBuf>,
    value: T,
    standing: Standing,
    /// The files of this part that were put aside and that nobody has
    /// seen to yet, by name.
    put_aside: Vec<String>,
    /// The file that this reading of the part put aside, with what was
    /// wrong with it.
    just_put_aside: Option<(String, String)>,
    /// How long is waited between two tries, of a file that is held.
    pause: Duration,
}

/// What a change of a part came to, beyond that it was made.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Done {
    /// The files of the part that had been put aside and that count as
    /// seen to since this change, by the names they had until now.
    pub seen_to: Vec<String>,
    /// Why the change, which was made and holds, may not outlast the
    /// power going at this moment: the folder could not be written
    /// through to the disk.
    pub not_through: Option<String>,
}

/// Why a part of the state was not changed.
#[derive(Debug, thiserror::Error)]
pub enum NotChanged {
    /// The service keeps no state.
    #[error("this service was started without a folder for its state, so {0} cannot be changed")]
    NotKept(&'static str),
    /// The part's file could not be read when the service started.
    #[error(
        "{called} could not be read when the service started ({reason}), and are not changed \
         before they were read: the file may hold what somebody set"
    )]
    Unreadable {
        /// What the part is called.
        called: &'static str,
        /// Why it could not be read.
        reason: String,
    },
    /// The part's file was written by a newer program.
    #[error(
        "{called} were written by a newer Warden (layout {found}, and this one reads {known}), \
         and this one does not write over them"
    )]
    Newer {
        /// What the part is called.
        called: &'static str,
        /// The layout that the file has.
        found: u32,
        /// The layout that this program reads.
        known: u32,
    },
    /// The new file could not be written or put in place.
    #[error("{called} could not be written: {source}")]
    Write {
        /// What the part is called.
        called: &'static str,
        /// What the system said.
        source: io::Error,
    },
}

/// What reading a file came to.
enum Read_<T> {
    Missing,
    Value(T),
    /// Read, and not what it should be, with what is wrong with it.
    Broken(String),
    Newer(u32),
    /// Not opened or not read to its end.
    Unreadable(io::Error),
    /// In a folder that users are kept out of: the service itself was
    /// refused the file, or the look at it.
    Denied(io::Error),
}

impl<T: Stored> Part<T> {
    /// The part of a service that keeps no state: the defaults.
    #[must_use]
    pub fn not_kept() -> Self {
        Self {
            folder: None,
            value: T::default(),
            standing: Standing::NotKept,
            put_aside: Vec::new(),
            just_put_aside: None,
            pause: PAUSE,
        }
    }

    /// Reads the part from its file in `folder`, as the top of this file
    /// describes. Never fails: what cannot be used is in
    /// [`standing`](Self::standing) and [`notes`](Self::notes).
    #[must_use]
    pub fn load(folder: &Path) -> Self {
        Self::load_with(folder, PAUSE, None)
    }

    /// [`load`](Self::load) from a folder that the users of the
    /// computer are kept out of: the file is used only if `vet` finds
    /// that none of them could have changed it.
    #[must_use]
    pub fn load_vetted(folder: &Path, vet: &Vetting<'_>) -> Self {
        Self::load_with(folder, PAUSE, Some(vet))
    }

    /// [`load`](Self::load) with a say in how long to wait between two
    /// tries to open the file, and with the look at the file if there
    /// is to be one.
    #[must_use]
    pub fn load_with(folder: &Path, pause: Duration, vet: Option<&Vetting<'_>>) -> Self {
        let path = folder.join(T::FILE);
        // A new file that never got its name is what the end of the
        // program left in the middle of a change. The change did not
        // happen: the file under the part's name is the one that counts.
        let _ = fs::remove_file(folder.join(format!("{}.new", T::FILE)));
        let mut tries = 0;
        let read = loop {
            tries += 1;
            match read::<T>(&path, vet) {
                Read_::Unreadable(_) | Read_::Denied(_) if tries < TRIES => thread::sleep(pause),
                other => break other,
            }
        };
        // In a folder that the users of the computer are kept out of, a
        // file that the service itself may not open is not one that the
        // service made. It goes the way of a file that is not what it
        // should be.
        let read = match read {
            Read_::Denied(error) => Read_::Broken(not_the_services(&error)),
            other => other,
        };
        let mut just_put_aside = None;
        let (value, standing) = match read {
            Read_::Missing => (T::default(), Standing::Sound),
            Read_::Value(value) => (value, Standing::Sound),
            Read_::Newer(layout) => (T::default(), Standing::Newer(layout)),
            Read_::Unreadable(error) | Read_::Denied(error) => {
                (T::default(), Standing::Unreadable(error.to_string()))
            }
            Read_::Broken(what) => match put_aside(&path) {
                Ok(name) => {
                    just_put_aside = Some((name, what));
                    (T::default(), Standing::Sound)
                }
                // Not moved, so it is still in the way of a new file,
                // and still what somebody may want to look at.
                Err(error) => (
                    T::default(),
                    Standing::Unreadable(format!(
                        "{what}, and the file could not be put aside: {error}"
                    )),
                ),
            },
        };
        Self {
            folder: Some(folder.to_path_buf()),
            value,
            standing,
            put_aside: files_put_aside(folder, T::FILE),
            just_put_aside,
            pause,
        }
    }

    /// What the part is now.
    #[must_use]
    pub fn get(&self) -> &T {
        &self.value
    }

    /// How the part stands.
    #[must_use]
    pub fn standing(&self) -> &Standing {
        &self.standing
    }

    /// The file that the reading of this part put aside, by its new
    /// name, with what was wrong with it: for the one who read the part
    /// to write down that the part became the defaults just now. None
    /// if the file was as it should be, and for a file that an earlier
    /// run put aside.
    #[must_use]
    pub fn just_put_aside(&self) -> Option<(&str, &str)> {
        self.just_put_aside
            .as_ref()
            .map(|(name, what)| (name.as_str(), what.as_str()))
    }

    /// What somebody who looks after the computer has to know about this
    /// part, a sentence for each thing: nothing, if all is as it should
    /// be.
    #[must_use]
    pub fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        match &self.standing {
            Standing::Sound | Standing::NotKept => {}
            Standing::Unreadable(reason) => notes.push(format!(
                "{} could not be read ({reason}): the defaults are in use, the file {} is left \
                 as it is, and nothing can be changed here until a start of the service has \
                 read it",
                T::CALLED,
                T::FILE
            )),
            Standing::Newer(layout) => notes.push(format!(
                "{} were written by a newer Warden (layout {layout}, and this one reads {}): \
                 the defaults are in use, and the file {} is left as it is",
                T::CALLED,
                T::LAYOUT,
                T::FILE
            )),
        }
        if !self.put_aside.is_empty() {
            notes.push(format!(
                "a file of {} that could not be used was put aside as {}: what it held is not \
                 in use, and this is said until an administrator has set {} again",
                T::CALLED,
                self.put_aside.join(", "),
                T::CALLED
            ));
        }
        notes
    }

    /// Makes `value` the part, on the disk first and then here. After
    /// this, files of the part that were put aside count as seen to,
    /// and what comes back names them.
    ///
    /// # Errors
    ///
    /// If the part cannot be changed as it stands, or the new file could
    /// not be written or put in place. The part is then what it was,
    /// here and on the disk.
    pub fn set(&mut self, value: T) -> Result<Done, NotChanged> {
        let folder = match (&self.folder, &self.standing) {
            (None, _) | (_, Standing::NotKept) => return Err(NotChanged::NotKept(T::CALLED)),
            (_, Standing::Unreadable(reason)) => {
                return Err(NotChanged::Unreadable {
                    called: T::CALLED,
                    reason: reason.clone(),
                });
            }
            (_, Standing::Newer(found)) => {
                return Err(NotChanged::Newer {
                    called: T::CALLED,
                    found: *found,
                    known: T::LAYOUT,
                });
            }
            (Some(folder), Standing::Sound) => folder.clone(),
        };
        let not_through =
            write_whole(&folder, &value, self.pause).map_err(|source| NotChanged::Write {
                called: T::CALLED,
                source,
            })?;
        self.value = value;
        // Somebody who may has set the part again: what was put aside
        // has been seen to. The files stay, under a name that says so,
        // and only the newest few of them.
        let mut seen_to = Vec::new();
        for name in std::mem::take(&mut self.put_aside) {
            if fs::rename(folder.join(&name), folder.join(format!("{name}{SEEN}"))).is_ok() {
                seen_to.push(name);
            }
        }
        forget_the_oldest_seen(&folder, T::FILE);
        self.put_aside = files_put_aside(&folder, T::FILE);
        Ok(Done {
            seen_to,
            not_through,
        })
    }
}

/// Reads and checks one file.
fn read<T: Stored>(path: &Path, vet: Option<&Vetting<'_>>) -> Read_<T> {
    // No file is the defaults, and nothing to look at.
    if let Err(error) = fs::symlink_metadata(path)
        && error.kind() == io::ErrorKind::NotFound
    {
        return Read_::Missing;
    }
    // Who could have written it comes before what it says, and before
    // the file is opened to be read: what is said about a file that is
    // not the service's is then why it is not.
    if let Some(vet) = vet {
        match vet(path) {
            Ok(Ok(())) => {}
            Ok(Err(why)) => return Read_::Broken(not_closed(&why)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Read_::Missing,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Read_::Denied(error);
            }
            Err(error) => return Read_::Unreadable(error),
        }
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Read_::Missing,
        Err(error) if vet.is_some() && error.kind() == io::ErrorKind::PermissionDenied => {
            return Read_::Denied(error);
        }
        Err(error) => return Read_::Unreadable(error),
    };
    let mut bytes = Vec::new();
    // One byte more than may be there, to tell a file of exactly the
    // limit from one that is larger.
    match (&mut file).take(MAX_BYTES + 1).read_to_end(&mut bytes) {
        Ok(_) => {}
        Err(error) => return Read_::Unreadable(error),
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Read_::Broken(format!("it is larger than {MAX_BYTES} bytes"));
    }
    let mut whole: Value = match serde_json::from_slice(&bytes) {
        Ok(whole) => whole,
        Err(error) => {
            return Read_::Broken(printable(&format!("it is not JSON: {error}"), REASON_CHARS));
        }
    };
    let Some(fields) = whole.as_object_mut() else {
        return Read_::Broken("it is not a JSON object".to_owned());
    };
    let layout = match fields.remove("layout").as_ref().and_then(Value::as_u64) {
        Some(layout) => u32::try_from(layout).unwrap_or(u32::MAX),
        None => return Read_::Broken("it does not say which layout it has".to_owned()),
    };
    if layout > T::LAYOUT {
        return Read_::Newer(layout);
    }
    if layout < T::LAYOUT && !T::from_older(layout, fields) {
        return Read_::Broken(format!(
            "it has the layout {layout}, which this program has no way to read"
        ));
    }
    match serde_json::from_value::<T>(whole) {
        Ok(value) => Read_::Value(value),
        // The error names what it met in the file, a field's name for
        // one, and a name can be as long as the file. What goes into a
        // sentence is a bounded piece of it, made safe to print.
        Err(error) => Read_::Broken(printable(
            &format!("it is not laid out as it should be: {error}"),
            REASON_CHARS,
        )),
    }
}

/// What is wrong with a file that did not pass the look at it.
fn not_closed(why: &str) -> String {
    printable(
        &format!("it is not closed to the users of this computer: {why}"),
        REASON_CHARS,
    )
}

/// Looks at the file at `path` with `vet`, if there is such a file, and
/// puts it aside if it does not pass: for a file of the state that is
/// not a [`Part`], before it is read or added to. What comes back is
/// the name that it was put aside under and what was wrong with it, or
/// nothing if the file may be used or is not there.
///
/// # Errors
///
/// If the file could not be asked, or did not pass and could not be put
/// aside. It is then still where it was, and not to be used.
pub fn put_aside_unless_closed(
    path: &Path,
    vet: &Vetting<'_>,
    pause: Duration,
) -> io::Result<Option<(String, String)>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let mut tries = 0;
    let looked = loop {
        tries += 1;
        match vet(path) {
            Err(error) if tries < TRIES && error.kind() != io::ErrorKind::NotFound => {
                thread::sleep(pause);
            }
            looked => break looked,
        }
    };
    let why = match looked {
        Ok(Ok(())) => return Ok(None),
        Ok(Err(why)) => not_closed(&why),
        // Gone between the two looks.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => not_the_services(&error),
        Err(error) => return Err(error),
    };
    match put_aside(path) {
        Ok(name) => Ok(Some((name, why))),
        // Not to be used, and still where it was: the error says both.
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("{why}, and the file could not be put aside: {error}"),
        )),
    }
}

/// Opens the file of lines at `path`, in a folder that the users of the
/// computer are kept out of if `vet` is given: the file and the one
/// before it are looked at first, and one that does not pass is put
/// aside. So is the file itself if it passed and the service is then
/// refused the opening: with an empty list of access rights nobody but
/// the owner can change a file, and nobody can write to it either.
/// What comes back is the open file, and for each file that was put
/// aside its new name and what was wrong with it.
///
/// # Errors
///
/// If the file can be neither made nor opened, or one of the two
/// could not be looked at or put aside. A file that the service is
/// refused altogether is such a one on Windows: see the top of this
/// file.
pub fn open_lines(
    path: &Path,
    limit: u64,
    data: bool,
    vet: Option<&Vetting<'_>>,
    pause: Duration,
) -> io::Result<(FileLog, Vec<(String, String)>)> {
    let open = |path: &Path| {
        if data {
            FileLog::open_for_data(path, limit)
        } else {
            FileLog::open(path, limit)
        }
    };
    let Some(vet) = vet else {
        return Ok((open(path)?, Vec::new()));
    };
    let mut aside = Vec::new();
    let mut before = path.as_os_str().to_owned();
    before.push(".1");
    for file in [path, Path::new(&before)] {
        aside.extend(put_aside_unless_closed(file, vet, pause)?);
    }
    match open(path) {
        Ok(lines) => Ok((lines, aside)),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let why = not_the_services(&error);
            let name = put_aside(path).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("{why}, and the file could not be put aside: {error}"),
                )
            })?;
            aside.push((name, why));
            Ok((open(path)?, aside))
        }
        Err(error) => Err(error),
    }
}

/// The file `name` in `folder` and every file of that name that was put
/// aside, for whoever removes them.
#[must_use]
pub fn with_those_put_aside(folder: &Path, name: &str) -> Vec<PathBuf> {
    let mut files = vec![folder.join(name)];
    files.extend(
        names_beginning(folder, &format!("{name}{BROKEN}"))
            .into_iter()
            .map(|name| folder.join(name)),
    );
    files
}

/// Writes `value` to a new file in `folder` and puts it in the place of
/// the part's file in one step. If that worked and the folder could
/// then not be written through to the disk, what comes back says why:
/// the change is made all the same.
fn write_whole<T: Stored>(folder: &Path, value: &T, pause: Duration) -> io::Result<Option<String>> {
    let mut whole = serde_json::to_value(value).map_err(io::Error::other)?;
    let fields = whole
        .as_object_mut()
        .ok_or_else(|| io::Error::other("a part of the state is a JSON object"))?;
    fields.insert("layout".to_owned(), Value::from(T::LAYOUT));
    let mut text = serde_json::to_vec_pretty(&whole).map_err(io::Error::other)?;
    text.push(b'\n');

    let path = folder.join(T::FILE);
    let new = folder.join(format!("{}.new", T::FILE));
    let written = (|| {
        // A file of its own making, and never one that was there: a
        // file that is there has the access rights that it was given,
        // and what is put in the part's place has to have those of the
        // folder.
        match fs::remove_file(&new) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&new)?;
        file.write_all(&text)?;
        // Through to the disk before the name changes hands: a file
        // that has its new name and not yet its content is the half
        // file that this is there to prevent.
        file.sync_all()?;
        drop(file);
        replace(&new, &path, pause)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written?;
    // From here on the change has happened: the part's name leads to
    // the new file. The folder holds the name, and where a folder can
    // be written through to the disk, it is. If that fails, the change
    // is not taken back and not reported as one that failed, which it
    // did not: it is reported as one that may not outlast the power
    // going now. On Windows the standard library's rename does not ask
    // for the change of the name to be written through, and there is
    // no folder to write through, so nothing is promised there about
    // that moment; the file is the old one or the new one either way.
    #[cfg(unix)]
    if let Err(error) = File::open(folder).and_then(|folder| folder.sync_all()) {
        return Ok(Some(error.to_string()));
    }
    Ok(None)
}

/// Puts the file at `new` in the place of the one at `path`, in one
/// step. On Windows another program can hold the new file for a moment,
/// one that looks at every file that is written, and the step is
/// refused while it does. So it is tried as often as a file that cannot
/// be read is.
fn replace(new: &Path, path: &Path, pause: Duration) -> io::Result<()> {
    let mut tries = 0;
    loop {
        tries += 1;
        match fs::rename(new, path) {
            Err(error) if tries < TRIES && is_held(&error) => thread::sleep(pause),
            done => return done,
        }
    }
}

/// Whether `error` is what Windows says about a file that another
/// program holds at this moment: access denied, a sharing violation or
/// a lock violation. Elsewhere a rename that is refused stays refused.
fn is_held(error: &io::Error) -> bool {
    cfg!(windows)
        && (error.kind() == io::ErrorKind::PermissionDenied
            || matches!(error.raw_os_error(), Some(32 | 33)))
}

/// What is wrong with a file that the service itself is refused, in a
/// folder that the users of the computer are kept out of.
fn not_the_services(error: &io::Error) -> String {
    printable(
        &format!(
            "the service itself may not open it ({error}), so it is not a file that the service \
             made"
        ),
        REASON_CHARS,
    )
}

/// Moves a file that is not what it should be out of the way, to a name
/// of its kind with a number after every number that is in use, and
/// returns that name. So it goes neither over a file that waits to be
/// seen to nor over one that was, and a higher number is a later file.
fn put_aside(path: &Path) -> io::Result<String> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let folder = path.parent().unwrap_or(Path::new("."));
    let last = names_beginning(folder, &format!("{name}{BROKEN}"))
        .last()
        .map_or(0, |name| number_of(name));
    let number = last
        .checked_add(1)
        .ok_or_else(|| io::Error::other("the numbers for files that are put aside have run out"))?;
    let aside = format!("{name}{BROKEN}{number}");
    fs::rename(path, folder.join(&aside))?;
    Ok(aside)
}

/// The names in `folder` that begin with `start`, sorted.
fn names_beginning(folder: &Path, start: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(start))
        .collect();
    names.sort_by_key(|name| number_of(name));
    names
}

/// The number in the name of a file that was put aside.
fn number_of(name: &str) -> u32 {
    name.split(BROKEN)
        .nth(1)
        .map(|rest| rest.trim_end_matches(SEEN))
        .and_then(|number| number.parse().ok())
        .unwrap_or(0)
}

/// Every file that the part `T` may have left in `folder`: its file, a
/// new one that the end of the program kept from being put in place,
/// and those that were put aside. For whoever removes the state.
#[must_use]
pub fn files_of<T: Stored>(folder: &Path) -> Vec<PathBuf> {
    let mut files = with_those_put_aside(folder, T::FILE);
    files.push(folder.join(format!("{}.new", T::FILE)));
    files
}

/// The files of the part `file` that were put aside and not yet seen to.
fn files_put_aside(folder: &Path, file: &str) -> Vec<String> {
    names_beginning(folder, &format!("{file}{BROKEN}"))
        .into_iter()
        .filter(|name| !name.ends_with(SEEN))
        .collect()
}

/// Removes all but the newest few of the files that were put aside and
/// seen to.
fn forget_the_oldest_seen(folder: &Path, file: &str) {
    let seen: Vec<String> = names_beginning(folder, &format!("{file}{BROKEN}"))
        .into_iter()
        .filter(|name| name.ends_with(SEEN))
        .collect();
    let too_many = seen.len().saturating_sub(SEEN_KEPT);
    for name in seen.into_iter().take(too_many) {
        let _ = fs::remove_file(folder.join(name));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        careful: bool,
        depth: u32,
    }

    impl Default for Sample {
        fn default() -> Self {
            Self {
                careful: true,
                depth: 3,
            }
        }
    }

    impl Stored for Sample {
        const FILE: &'static str = "sample.json";
        const CALLED: &'static str = "the samples";
        const LAYOUT: u32 = 2;

        /// The layout before this one had no `depth`: a file of it is
        /// read with the depth that the program had then.
        fn from_older(layout: u32, fields: &mut serde_json::Map<String, Value>) -> bool {
            if layout != 1 {
                return false;
            }
            fields.entry("depth").or_insert(Value::from(5));
            true
        }
    }

    fn load(folder: &Path) -> Part<Sample> {
        Part::load_with(folder, Duration::ZERO, None)
    }

    fn changed() -> Sample {
        Sample {
            careful: false,
            depth: 7,
        }
    }

    #[test]
    fn no_file_means_the_defaults_and_nothing_to_say() {
        let dir = tempfile::tempdir().unwrap();
        let part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(part.standing(), &Standing::Sound);
        assert!(part.notes().is_empty());
    }

    #[test]
    fn what_was_set_is_there_for_the_next_run() {
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        part.set(changed()).unwrap();
        assert_eq!(part.get(), &changed());
        // The file says its layout, and nothing is left beside it.
        let text = fs::read_to_string(dir.path().join("sample.json")).unwrap();
        let json: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["layout"], 2);
        assert_eq!(json["depth"], 7);
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["sample.json"]);

        let again = load(dir.path());
        assert_eq!(again.get(), &changed());
        assert!(again.notes().is_empty());
    }

    #[test]
    fn a_service_without_a_folder_keeps_the_defaults_and_says_why_it_changes_nothing() {
        let mut part = Part::<Sample>::not_kept();
        assert_eq!(part.get(), &Sample::default());
        assert!(part.notes().is_empty());
        let refused = part.set(changed()).unwrap_err();
        assert!(matches!(refused, NotChanged::NotKept(_)), "{refused}");
        assert!(refused.to_string().contains("without a folder"));
        assert_eq!(part.get(), &Sample::default());
    }

    #[test]
    fn a_file_that_is_not_what_it_should_be_is_put_aside_and_said_until_the_part_is_set_again() {
        for (broken, why) in [
            ("not json at all", "no JSON"),
            ("[1, 2, 3]", "no object"),
            (r#"{"careful": false, "depth": 1}"#, "no layout"),
            (
                r#"{"layout": 2, "careful": "yes", "depth": 1}"#,
                "a wrong type",
            ),
            (r#"{"layout": 2, "careful": true}"#, "a field missing"),
            (
                r#"{"layout": 2, "careful": true, "depth": 1, "more": 0}"#,
                "a field too many",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("sample.json"), broken).unwrap();
            let part = load(dir.path());
            assert_eq!(part.get(), &Sample::default(), "{why}");
            // It can be set again, so it stands as sound, and says what
            // happened.
            assert_eq!(part.standing(), &Standing::Sound, "{why}");
            let notes = part.notes();
            assert_eq!(notes.len(), 1, "{why}: {notes:?}");
            assert!(notes[0].contains("sample.json.broken-1"), "{notes:?}");
            // The file is where the note says, as it was.
            assert_eq!(
                fs::read_to_string(dir.path().join("sample.json.broken-1")).unwrap(),
                broken
            );
            assert!(!dir.path().join("sample.json").exists());

            // After a restart the file is simply missing. The note is
            // still there, because the file put aside is.
            let mut again = load(dir.path());
            assert_eq!(again.notes(), notes, "{why}");

            // Until somebody sets the part. Then it is said no more, and
            // the file is kept under a name that says it was seen to.
            again.set(changed()).unwrap();
            assert!(again.notes().is_empty(), "{why}");
            assert!(dir.path().join("sample.json.broken-1.seen").exists());
            assert!(load(dir.path()).notes().is_empty(), "{why}");
        }
    }

    #[test]
    fn a_second_broken_file_does_not_take_the_place_of_the_first_put_aside() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("sample.json"), "first").unwrap();
        drop(load(dir.path()));
        fs::write(dir.path().join("sample.json"), "second").unwrap();
        let mut part = load(dir.path());
        let notes = part.notes();
        assert!(
            notes[0].contains("sample.json.broken-1, sample.json.broken-2"),
            "{notes:?}"
        );
        let read = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(read("sample.json.broken-1"), "first");
        assert_eq!(read("sample.json.broken-2"), "second");

        // Seen to, and a third comes: it does not take a name that was
        // used, whether its file was seen to or not.
        part.set(changed()).unwrap();
        fs::write(dir.path().join("sample.json"), "third").unwrap();
        let part = load(dir.path());
        assert!(part.notes()[0].contains("sample.json.broken-3"));
        assert_eq!(read("sample.json.broken-1.seen"), "first");
        assert_eq!(read("sample.json.broken-3"), "third");
    }

    #[test]
    fn only_the_newest_few_files_that_were_seen_to_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        for round in 1..=6 {
            fs::write(dir.path().join("sample.json"), format!("broken {round}")).unwrap();
            let mut part = load(dir.path());
            part.set(changed()).unwrap();
        }
        let mut seen: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".seen"))
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [
                "sample.json.broken-4.seen",
                "sample.json.broken-5.seen",
                "sample.json.broken-6.seen"
            ]
        );
    }

    #[test]
    fn a_file_from_a_newer_program_is_left_alone_and_not_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let newer = r#"{"layout": 3, "careful": false, "depth": 9, "unheard_of": true}"#;
        fs::write(dir.path().join("sample.json"), newer).unwrap();
        let mut part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(part.standing(), &Standing::Newer(3));
        let notes = part.notes();
        assert!(notes[0].contains("newer Warden (layout 3"), "{notes:?}");

        let refused = part.set(changed()).unwrap_err();
        assert!(
            matches!(
                refused,
                NotChanged::Newer {
                    found: 3,
                    known: 2,
                    ..
                }
            ),
            "{refused}"
        );
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(
            fs::read_to_string(dir.path().join("sample.json")).unwrap(),
            newer
        );
    }

    #[test]
    fn a_file_that_cannot_be_read_is_left_where_it_is_and_the_part_is_not_changed() {
        // A folder where the file should be: it opens on some systems
        // and not on others, and reads on none. That stands in for a
        // file that a backup holds, or a disk that fails.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sample.json")).unwrap();
        let mut part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert!(
            matches!(part.standing(), Standing::Unreadable(_)),
            "{:?}",
            part.standing()
        );
        let notes = part.notes();
        assert!(notes[0].contains("could not be read"), "{notes:?}");
        assert!(notes[0].contains("left as it is"), "{notes:?}");

        let refused = part.set(changed()).unwrap_err();
        assert!(
            matches!(refused, NotChanged::Unreadable { .. }),
            "{refused}"
        );
        // Not put aside, and not written over.
        assert!(dir.path().join("sample.json").is_dir());
        assert!(!dir.path().join("sample.json.broken-1").exists());
    }

    /// A look that finds the file open to others, in Windows' words.
    fn open_to_others(_file: &Path) -> io::Result<Result<(), String>> {
        Ok(Err(
            "its access rights give S-1-5-32-545 the rights 0x1301bf".to_owned(),
        ))
    }

    #[test]
    fn a_file_that_somebody_else_could_have_written_is_put_aside_whatever_it_says() {
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        part.set(changed()).unwrap();
        let written = fs::read_to_string(dir.path().join("sample.json")).unwrap();

        // Looked at and passed, it is read.
        let passed = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&|_| Ok(Ok(()))));
        assert_eq!(passed.get(), &changed());
        assert!(passed.notes().is_empty());
        assert_eq!(passed.just_put_aside(), None);

        // Looked at and found open, it is not, well formed as it is.
        let part = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&open_to_others));
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(part.standing(), &Standing::Sound);
        assert_eq!(
            part.just_put_aside(),
            Some((
                "sample.json.broken-1",
                "it is not closed to the users of this computer: its access rights give \
                 S-1-5-32-545 the rights 0x1301bf"
            ))
        );
        assert!(part.notes()[0].contains("put aside as sample.json.broken-1"));
        assert_eq!(
            fs::read_to_string(dir.path().join("sample.json.broken-1")).unwrap(),
            written
        );
        // The next start finds no file, and says what the last one did
        // without having done it itself.
        let next = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&open_to_others));
        assert_eq!(next.just_put_aside(), None);
        assert_eq!(next.notes(), part.notes());
    }

    #[test]
    fn a_file_that_cannot_be_looked_at_is_left_where_it_is() {
        let dir = tempfile::tempdir().unwrap();
        load(dir.path()).set(changed()).unwrap();
        let tries = std::sync::atomic::AtomicU32::new(0);
        let fails = |_: &Path| -> io::Result<Result<(), String>> {
            tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(io::Error::other("held by another program"))
        };
        let mut part = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&fails));
        // Tried as often as a file that cannot be opened.
        assert_eq!(tries.load(std::sync::atomic::Ordering::SeqCst), TRIES);
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(
            part.standing(),
            &Standing::Unreadable("held by another program".to_owned())
        );
        assert!(matches!(
            part.set(Sample::default()),
            Err(NotChanged::Unreadable { .. })
        ));
        assert!(dir.path().join("sample.json").is_file());
        assert!(!dir.path().join("sample.json.broken-1").exists());
    }

    #[test]
    fn a_file_that_is_no_part_is_put_aside_by_the_same_look() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("record.jsonl");
        let passes = |_: &Path| -> io::Result<Result<(), String>> { Ok(Ok(())) };
        let fails = |_: &Path| -> io::Result<Result<(), String>> { Err(io::Error::other("no")) };

        // No file: nothing to look at, and the look is not asked.
        assert_eq!(
            put_aside_unless_closed(&file, &fails, Duration::ZERO).unwrap(),
            None
        );

        fs::write(&file, "a line\n").unwrap();
        assert_eq!(
            put_aside_unless_closed(&file, &passes, Duration::ZERO).unwrap(),
            None
        );
        assert!(file.is_file());
        // A look that fails is an error, and the file stays.
        assert!(put_aside_unless_closed(&file, &fails, Duration::ZERO).is_err());
        assert!(file.is_file());

        let (name, why) = put_aside_unless_closed(&file, &open_to_others, Duration::ZERO)
            .unwrap()
            .unwrap();
        assert_eq!(name, "record.jsonl.broken-1");
        assert!(why.starts_with("it is not closed to the users of this computer: "));
        assert!(!file.exists());
        // A second one gets the next number, and both are named for
        // whoever removes the state.
        fs::write(&file, "another\n").unwrap();
        let (name, _) = put_aside_unless_closed(&file, &open_to_others, Duration::ZERO)
            .unwrap()
            .unwrap();
        assert_eq!(name, "record.jsonl.broken-2");
        fs::write(&file, "the one in use\n").unwrap();
        assert_eq!(
            with_those_put_aside(dir.path(), "record.jsonl"),
            [
                file.clone(),
                dir.path().join("record.jsonl.broken-1"),
                dir.path().join("record.jsonl.broken-2"),
            ]
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("record.jsonl.broken-1")).unwrap(),
            "a line\n"
        );
    }

    /// A file that is in the way under the new file's name is not what
    /// ends up as the part: that one is made new, with the access
    /// rights that a new file gets and not those that the other had.
    #[cfg(unix)]
    #[test]
    fn the_file_that_takes_the_parts_place_is_made_new() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        let in_the_way = dir.path().join("sample.json.new");
        fs::write(&in_the_way, "in the way").unwrap();
        // Rights that no new file gets by itself.
        fs::set_permissions(&in_the_way, fs::Permissions::from_mode(0o604)).unwrap();

        part.set(changed()).unwrap();
        assert!(!in_the_way.exists());
        let mode = fs::metadata(dir.path().join("sample.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o777, 0o604, "{mode:o}");
        assert_eq!(load(dir.path()).get(), &changed());
    }

    #[test]
    fn a_file_of_the_layout_before_is_read_and_what_it_set_holds() {
        // What an update has to do: the file was written by the program
        // before this one, and what somebody set there is still set.
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.json"),
            r#"{"layout": 1, "careful": false}"#,
        )
        .unwrap();
        let mut part = load(dir.path());
        assert_eq!(
            part.get(),
            &Sample {
                careful: false,
                depth: 5
            }
        );
        assert_eq!(part.standing(), &Standing::Sound);
        assert!(part.notes().is_empty());
        // The file is left as it is until something is set, and is of
        // this program's layout from then on.
        let text = fs::read_to_string(dir.path().join("sample.json")).unwrap();
        assert_eq!(text, r#"{"layout": 1, "careful": false}"#);
        part.set(changed()).unwrap();
        let text = fs::read_to_string(dir.path().join("sample.json")).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["layout"], 2);

        // A layout that the program has no way to read is not guessed
        // at: the file is put aside, and the note says so.
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.json"),
            r#"{"layout": 0, "careful": false, "depth": 1}"#,
        )
        .unwrap();
        let part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert_eq!(
            part.just_put_aside(),
            Some((
                "sample.json.broken-1",
                "it has the layout 0, which this program has no way to read"
            ))
        );
    }

    #[test]
    fn a_file_that_the_service_is_refused_in_its_own_folder_is_put_aside_after_the_tries() {
        // In a folder that users are kept out of, the look at a file is
        // refused, as Windows refuses the system a file whose rights
        // leave the system out. That is not a file that is busy.
        let dir = tempfile::tempdir().unwrap();
        load(dir.path()).set(changed()).unwrap();
        let tries = std::sync::atomic::AtomicU32::new(0);
        let refused = |_: &Path| -> io::Result<Result<(), String>> {
            tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        let mut part = Part::<Sample>::load_with(dir.path(), Duration::ZERO, Some(&refused));
        assert_eq!(tries.load(std::sync::atomic::Ordering::SeqCst), TRIES);
        assert_eq!(part.get(), &Sample::default());
        // Put aside, so the part can be set again, and it says why.
        assert_eq!(part.standing(), &Standing::Sound);
        let (name, what) = part.just_put_aside().unwrap();
        assert_eq!(name, "sample.json.broken-1");
        assert!(
            what.starts_with("the service itself may not open it (")
                && what.ends_with("so it is not a file that the service made"),
            "{what}"
        );
        assert!(dir.path().join("sample.json.broken-1").is_file());
        let done = part.set(changed()).unwrap();
        assert_eq!(done.seen_to, ["sample.json.broken-1"]);
        assert_eq!(done.not_through, None);

        // Without a look, in a folder that is the user's own, a file
        // that cannot be opened is left where it is, as before.
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sample.json")).unwrap();
        let part = load(dir.path());
        assert!(matches!(part.standing(), Standing::Unreadable(_)));
    }

    #[test]
    fn a_file_of_lines_is_opened_after_the_look_and_what_does_not_pass_is_put_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.jsonl");
        fs::write(&path, "an old line\n").unwrap();
        fs::write(dir.path().join("record.jsonl.1"), "an older line\n").unwrap();

        // No look: opened as it is found.
        let (lines, aside) = open_lines(&path, 1024, true, None, Duration::ZERO).unwrap();
        assert_eq!(aside, []);
        assert_eq!(lines.lines().lines, ["an older line", "an old line"]);
        drop(lines);

        // A look that passes both: the same.
        let passes = |_: &Path| -> io::Result<Result<(), String>> { Ok(Ok(())) };
        let (lines, aside) = open_lines(&path, 1024, true, Some(&passes), Duration::ZERO).unwrap();
        assert_eq!(aside, []);
        assert_eq!(lines.lines().lines.len(), 2);
        drop(lines);

        // A look that finds the file before this one open to others,
        // and is refused the file itself: both are put aside, each with
        // its reason, and a new file is begun.
        let look = |file: &Path| -> io::Result<Result<(), String>> {
            if file.ends_with("record.jsonl.1") {
                open_to_others(file)
            } else {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
        };
        let (lines, aside) = open_lines(&path, 1024, true, Some(&look), Duration::ZERO).unwrap();
        assert_eq!(
            aside
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["record.jsonl.broken-1", "record.jsonl.1.broken-1"]
        );
        assert!(aside[0].1.starts_with("the service itself may not open it"));
        assert!(aside[1].1.starts_with("it is not closed to the users"));
        assert_eq!(lines.lines(), crate::log::Lines::default());
        lines.entry("a new line").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "a new line\n");
        assert_eq!(
            fs::read_to_string(dir.path().join("record.jsonl.broken-1")).unwrap(),
            "an old line\n"
        );
    }

    #[test]
    fn a_change_that_cannot_be_written_is_refused_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        part.set(changed()).unwrap();
        let before = fs::read(dir.path().join("sample.json")).unwrap();
        // A folder where the new file is to be made, which the part can
        // neither remove as a file nor write: it stands in for a disk
        // that takes no more.
        fs::create_dir(dir.path().join("sample.json.new")).unwrap();

        let refused = part.set(Sample::default()).unwrap_err();
        assert!(matches!(refused, NotChanged::Write { .. }), "{refused}");
        assert!(
            refused
                .to_string()
                .starts_with("the samples could not be written: "),
            "{refused}"
        );
        // Neither what the part is now nor what is on the disk.
        assert_eq!(part.get(), &changed());
        assert_eq!(fs::read(dir.path().join("sample.json")).unwrap(), before);
        // And the part can be set as soon as the way is clear.
        fs::remove_dir(dir.path().join("sample.json.new")).unwrap();
        part.set(Sample::default()).unwrap();
        assert_eq!(load(dir.path()).get(), &Sample::default());
    }

    #[test]
    fn a_file_that_is_too_large_is_not_what_the_service_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let large = vec![b' '; (MAX_BYTES + 1) as usize];
        fs::write(dir.path().join("sample.json"), &large).unwrap();
        let part = load(dir.path());
        assert_eq!(part.get(), &Sample::default());
        assert!(part.notes()[0].contains("sample.json.broken-1"));
    }

    #[test]
    fn a_new_file_that_was_left_half_written_changes_nothing() {
        // What a power cut in the middle of a change leaves: the old
        // file whole, and a new one beside it that is not.
        let dir = tempfile::tempdir().unwrap();
        let mut part = load(dir.path());
        part.set(changed()).unwrap();
        fs::write(dir.path().join("sample.json.new"), r#"{"layout": 2, "care"#).unwrap();

        let mut again = load(dir.path());
        assert_eq!(again.get(), &changed());
        assert!(again.notes().is_empty());
        // And the next change takes its place.
        again.set(Sample::default()).unwrap();
        assert!(!dir.path().join("sample.json.new").exists());
        assert_eq!(load(dir.path()).get(), &Sample::default());
    }
}
