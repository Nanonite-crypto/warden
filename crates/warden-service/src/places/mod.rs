//! What the service asks the system about folders.
//!
//! A scan asks the system where an open file is, through the engine's
//! seam for that, [`Places`]. The service keeps a list of folders that
//! scans leave out, and has more to ask about each of them:
//!
//! - **Which folder it is.** A place is a volume and names, and another
//!   folder can be put where one was. So the service keeps, with the
//!   place, three things of the folder itself: the number that it has
//!   for as long as it is that folder ([`System::number_of`]), who owns
//!   it ([`System::owner_of`]), and a mark that the file system keeps
//!   for it and makes up itself ([`System::mark_of`]). A folder is left
//!   out only while the folder at its place has all three.
//! - **Who else can write into it.** Whoever can put a file into a
//!   folder that is not scanned can hide a file there. The service
//!   takes such a folder all the same, and says so:
//!   [`System::others_who_can_write`].
//! - **What is to be said about where it is**: a drive that can be
//!   taken out, the folder of the system itself.
//!
//! [`System`] is all of that as one seam, so that everything that is
//! decided from the answers is plain code, tested with answers that the
//! tests make up. [`of_this_computer`] is the system's own.
//!
//! Every question here is asked with the service's own rights, of
//! something that the service opened by its real place. A path that a
//! caller wrote is opened once, with that caller's rights, and asked
//! where it is; from there on the place is what counts.
//!
//! The system also opens a file by its name from an open folder, which
//! is the engine's seam for a scan that walks on what is open:
//! [`Tree`]. It is with these questions because both go one name at a
//! time, through no link, by the same calls.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;

pub use warden_engine::places::{Place, Places, open_to_ask};
pub use warden_engine::tree::{Entry, Kind, Listing, Tree, Unopened};

#[cfg(not(windows))]
mod unix;
#[cfg(windows)]
mod windows;

/// A folder that every computer of its kind has, and that is not left
/// out without a word about what that means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Named {
    /// The folder of the system itself: on Windows, the Windows folder.
    System,
    /// The folder that holds the folders of the computer's users, into
    /// which each of them can write.
    Users,
}

/// Why the folder at a place was not opened.
#[derive(Debug)]
pub enum NotOpened {
    /// Nothing is at that place, on a volume that is there and
    /// answers. An answer, and not the lack of one: an entry of the
    /// list whose folder is "not there" is over.
    NotThere,
    /// The volume that the place is on is not there, or is not where
    /// it was: a drive that was taken out, one that this computer has
    /// not seen, a place that another volume lies over. What is on it
    /// may be on it still.
    NoVolume,
    /// Something is there, on that volume, that is no folder: what, in
    /// a word or two that go after "there is". An answer as well.
    NoFolder(&'static str),
    /// It could not be opened, or not asked what it is.
    Failed(io::Error),
}

/// What an opening says when another program holds what is at a place
/// in a way that would make the service wait for it. The service does
/// not wait.
///
/// It is told apart from every other failure, because whoever holds a
/// folder decides for how long, and may let go of it: a scan on a
/// schedule tries such a place once more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldBack;

impl std::fmt::Display for HeldBack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another program holds it back, and the service does not wait for that")
    }
}

impl std::error::Error for HeldBack {}

/// That another program holds what is at a place: see [`HeldBack`].
#[must_use]
pub fn held() -> NotOpened {
    NotOpened::Failed(io::Error::other(HeldBack))
}

/// What Windows says when a program has something open and shares it
/// with nobody, or has locked a part of it.
const NOT_SHARED: [i32; 2] = [32, 33];

impl NotOpened {
    /// Whether the folder was not opened because another program holds
    /// it: in the way that makes the system ask that program first, or,
    /// on Windows, by having it open without sharing it. Either may be
    /// over a moment later, which nothing else that is said here is.
    #[must_use]
    pub fn is_held(&self) -> bool {
        match self {
            Self::Failed(error) => {
                error.get_ref().is_some_and(|inner| inner.is::<HeldBack>())
                    || (cfg!(windows)
                        && error
                            .raw_os_error()
                            .is_some_and(|code| NOT_SHARED.contains(&code)))
            }
            Self::NotThere | Self::NoVolume | Self::NoFolder(_) => false,
        }
    }
}

/// What a scan starts at, opened by the path that its caller named.
#[derive(Debug)]
pub enum Started {
    /// A folder, open to be listed and to have what is in it opened by
    /// name.
    Folder(File),
    /// A file, open to be read.
    File(File),
}

/// Why a path that a scan was to start at was not opened.
#[derive(Debug)]
pub enum NotStarted {
    /// Another program holds it back, and the opening would have to
    /// wait for that program. It does not.
    Held,
    /// Something is there that is neither a folder nor a file with
    /// content of its own: what, in a word or two that go after "there
    /// is".
    Other(&'static str),
    /// The system refused or failed: nothing is there, it is closed to
    /// whoever asks, another program has it open so that nobody else
    /// may.
    Failed(io::Error),
}

impl NotStarted {
    /// What was opened did not answer the question whether it is a
    /// folder or a file: a whole volume does not, by a link that leads
    /// to one. Nothing is read through such an opening. The words say
    /// that it was the question that failed, since the system's own
    /// words for it read as if the path were written wrongly.
    #[must_use]
    pub fn does_not_say(why: &io::Error) -> Self {
        Self::Failed(io::Error::other(format!(
            "what was opened does not say whether it is a folder or a file: {why}"
        )))
    }

    /// The same as an error of the usual kind, for what tells a caller
    /// why its scan did not begin.
    #[must_use]
    pub fn into_error(self) -> io::Error {
        match self {
            Self::Held => io::Error::other(HeldBack),
            Self::Other(what) => io::Error::other(format!(
                "there is {what}, and a scan starts at a folder or a file"
            )),
            Self::Failed(error) => error,
        }
    }
}

/// Asks twice before "nothing is there" stands.
///
/// That answer is put together from two looks, one at the place and
/// one at its volume, and a drive can arrive between the two: then the
/// first look was at a moment without the drive and the second at one
/// with it, and together they say that the folder is gone from a
/// volume that is there, which neither of them saw. A service looks at
/// its list when it starts, which is when drives arrive. So the whole
/// question is asked once more, and what that says is the answer. Any
/// other answer stands as it is.
pub(crate) fn twice<T>(mut look: impl FnMut() -> Result<T, NotOpened>) -> Result<T, NotOpened> {
    match look() {
        Err(NotOpened::NotThere) => look(),
        other => other,
    }
}

/// What is said of a place with a link at one of the names on the way
/// to it: which name, counted from the top, and not the name itself.
/// No answer about the folder: it may be where it was, behind a name
/// that somebody changed, and the service does not go through the link
/// to see. A whole path is resolved by the system in one go, through
/// any link in the middle of it, and what the link leads to has been
/// spoken to before anybody can ask where it is: so a place is opened
/// one name at a time, each from the folder before it and as what it
/// is.
pub(crate) fn a_link_on_the_way(name_from_the_top: usize, names: usize) -> NotOpened {
    NotOpened::Failed(io::Error::other(format!(
        "there is a link on the way to it, at name {name_from_the_top} of {names} from the top, \
         and the service does not go through a link to see what is behind it"
    )))
}

/// How many folders below where it starts a scan of the service goes
/// when it walks on what is open.
///
/// Every level that such a walk is in is an open folder, so there is a
/// bound, and a folder below it is in the report as one that was not
/// scanned. What the bound costs at its worst, for a tree that somebody
/// made as deep as it goes: one open folder for every level, and with
/// it what the system needs to list one. On Windows that is one handle
/// and 16 KiB for the listing, 16 MiB in all, and nothing that a
/// process runs out of. Elsewhere a listing is a second open file, and
/// a process may have about a thousand of them open unless it was given
/// more, so the bound is a quarter of that: two for every level, and
/// what the names that wait to be read keep open, stay below it.
pub const DEEPEST: usize = if cfg!(windows) { 1024 } else { 256 };

/// The part of a folder's number that is its volume's own: what the
/// numbers of all folders of one volume begin with, on every system
/// that this crate has answers for. See [`System::number_of`].
#[must_use]
pub fn volume_part(number: &str) -> &str {
    number.split_once('-').map_or(number, |(volume, _)| volume)
}

/// What a folder holds, as far as the look below a folder goes: the
/// folders in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listed {
    /// The names of the folders that are directly in it. A link to a
    /// folder is not one of them.
    pub folders: Vec<String>,
    /// How many more folders are in it whose names are not text. Such a
    /// folder has no place, and nobody can go on from it.
    pub without_a_place: u64,
}

/// The system, as the service asks it about folders.
///
/// An implementation is shared between everything that asks. Every
/// question is asked with the rights of the program itself.
pub trait System: Places + Tree {
    /// Opens the folder that is at `place` at this moment, to ask about
    /// it. What is at the end of the place is opened as what it is: a
    /// link there is not followed, and is no folder. And no link on the
    /// way to it is gone through: the place is opened from the top, one
    /// name at a time, each from the folder before it, so that nothing
    /// which a link leads to is spoken to. A link on the way is no
    /// answer about the folder, and comes back as a failure that says
    /// at which name it is.
    ///
    /// # Errors
    ///
    /// If nothing is there, something that is no folder, or it could
    /// not be opened.
    fn open(&self, place: &Place) -> Result<File, NotOpened>;

    /// Opens the folder at `place` as [`open`](Self::open) does, to be
    /// listed besides: what a scan that walks on what is open starts
    /// at.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    fn open_to_list(&self, place: &Place) -> Result<File, NotOpened>;

    /// Opens every folder on the way to `place`: the top of its volume
    /// first and the folder at the place itself last, each from the one
    /// before it and as what it is, as [`open`](Self::open) goes there.
    /// Each is open to be told about it and for nothing else: not to be
    /// listed, and not to be asked who may do what with it.
    ///
    /// It is for the search for a file's package, which asks for two
    /// names in the folders above a file: see
    /// [`packages`](crate::packages). With more than that right, a
    /// program that holds a folder on the way without sharing it would
    /// keep the search from every file below it.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open), of the first folder on the way that
    /// was not opened. "Nothing is there" is not asked twice here.
    fn open_the_way(&self, place: &Place) -> Result<Vec<File>, NotOpened>;

    /// Whether the content of what is open, a file or a folder, is
    /// kept elsewhere than on this disk, as the system marks such a
    /// thing: a cloud service keeps it, and would fetch it for whoever
    /// reads the file or asks for a name in the folder. A scan that
    /// lists a folder is told by the listing, before anything is
    /// opened. This is for what no listing has judged: the folders
    /// above a file, and a file that is asked for by a name of the
    /// program's own. Nothing is marked so on systems other than
    /// Windows.
    ///
    /// # Errors
    ///
    /// If the system does not say what is open.
    fn content_is_elsewhere(&self, open: &File) -> io::Result<bool>;

    /// Opens what is at `path` for a scan to start at: a path that a
    /// caller named, in the form in which every name is taken as it is
    /// written. It is the one question here that goes by a whole path.
    /// The service asks it with the rights of the scan on, so for a
    /// scan as its caller the path is looked up with the caller's
    /// rights, and on Windows among the caller's own names for drives.
    ///
    /// It is the caller's path: links on the way and at its end are
    /// gone through. The opening does not wait for a program that
    /// holds what is there, and what was opened is asked what it is
    /// before anything is read through it.
    ///
    /// # Errors
    ///
    /// If nothing is there, something that is neither a folder nor a
    /// file, if it is held, or could not be opened.
    fn start(&self, path: &Path) -> Result<Started, NotStarted>;

    /// The number that the open folder has for as long as it is this
    /// folder, wherever it is moved to on its volume and whatever it is
    /// called, and that no other folder has while this one is there. A
    /// folder that is made under the name of one that was removed has
    /// another.
    ///
    /// It is not a number for all time. A file system may give the
    /// number of a folder that is gone to a new one, sooner or later,
    /// so the number says which folder it is only together with
    /// [`owner_of`](Self::owner_of) and [`mark_of`](Self::mark_of).
    ///
    /// # Errors
    ///
    /// If the system does not say, or if the folder's file system has
    /// no such number: such a folder cannot be told from another that
    /// is put in its place.
    fn number_of(&self, open: &File) -> io::Result<String>;

    /// Whether the volume that is at the volume of `place` at this
    /// moment is the one on which a folder has `number`: a number
    /// begins with its volume's own, see [`volume_part`].
    ///
    /// The name of a volume can stand for a drive and not for what is
    /// in it: by how Windows keeps such names, that of a card reader
    /// does, though none was at hand to try. Another card in it is
    /// then another volume under the same name, and what is or is not
    /// at a place on that one says nothing about a folder on the
    /// first.
    ///
    /// # Errors
    ///
    /// If the system does not say which volume is there.
    fn is_the_volume_of(&self, place: &Place, number: &str) -> io::Result<bool>;

    /// Who owns the open folder, in the form that the system writes a
    /// user or group in.
    ///
    /// A folder is known by its number, by this and by its mark. A
    /// folder that somebody makes is that somebody's, and nobody
    /// without the rights of an administrator can make a folder that
    /// belongs to another. So whoever makes folders and removes them
    /// until the number of one that is gone comes round again has a
    /// folder with that number and the wrong owner.
    ///
    /// That is true and is not enough. A user can have a folder that
    /// belongs to the administrators without having made it: one that a
    /// program with an administrator's rights made where the user may
    /// move it and write into it. And where the folder that was named
    /// belongs to the user, the owner tells nothing apart.
    ///
    /// # Errors
    ///
    /// If the system does not say who owns the folder.
    fn owner_of(&self, open: &File) -> io::Result<String>;

    /// The mark that the open folder carries, which the file system
    /// keeps with the folder and makes up itself: a caller chooses one
    /// only with a right that the programs of an administrator can
    /// have. `None` if the folder has none. With `make`, a folder that
    /// has none is given one: that is done when a folder is named, and
    /// at no other time.
    ///
    /// The number and the owner do not settle which folder it is. The
    /// number comes round again when enough folders were made and
    /// removed, and that can be steered. And a folder that belongs to
    /// the administrators can lie where a user may move it and write
    /// into it. The mark is what such a user does not choose: a new
    /// folder has none, or gets one that the system makes up.
    ///
    /// Whoever may write into the folder can take its mark off. Then it
    /// is not the folder that was named, and is scanned. Such a user
    /// can also carry the mark to another folder: it tells the folder
    /// that was named from one that somebody made who never could
    /// write into it, and from no other.
    ///
    /// # Errors
    ///
    /// If the system does not say, or the folder's file system keeps no
    /// such mark, or one could not be made.
    fn mark_of(&self, open: &File, make: bool) -> io::Result<Option<String>>;

    /// Who can put something into the open folder, or change who may,
    /// other than the system and those who administer the computer: a
    /// sentence for each, without its full stop. Empty if the look
    /// found nobody, which says nothing about a folder below it or a
    /// file in it.
    ///
    /// # Errors
    ///
    /// If the system does not say who may do what with the folder.
    fn others_who_can_write(&self, open: &File) -> io::Result<Vec<String>>;

    /// Whether [`others_who_can_write`](Self::others_who_can_write)
    /// would name anybody, without the sentences: asked of every folder
    /// of the list before every scan, so it must not take long.
    ///
    /// # Errors
    ///
    /// As for that question.
    fn open_to_others(&self, open: &File) -> io::Result<bool> {
        Ok(!self.others_who_can_write(open)?.is_empty())
    }

    /// The folders directly in the folder at `place`. The folder is
    /// opened as [`open`](Self::open) opens one, and listed through
    /// what was opened.
    ///
    /// # Errors
    ///
    /// If the folder cannot be opened so, or cannot be listed.
    fn folders_in(&self, place: &Place) -> io::Result<Listed>;

    /// Whether the volume of `place` is on a drive that can be taken
    /// out of the computer, as far as the system says. Another drive
    /// can then be made to look like it.
    fn can_be_taken_out(&self, place: &Place) -> bool;

    /// Whether this system has drives that the service can find by
    /// itself, anew each time: what "everything" means to a scan on a
    /// schedule. Where it has none, a schedule names its folders.
    fn has_drives(&self) -> bool {
        false
    }

    /// The top of every drive that "everything" means at this moment:
    /// on Windows each volume that has a drive letter and is on a disk
    /// which is built into the computer, as
    /// [`can_be_taken_out`](Self::can_be_taken_out) tells such a disk
    /// from one that is plugged in. Each volume once, whatever letters
    /// it has, in the order of its first letter, and by the volume's
    /// own name: a letter is each user's own to define, and the service
    /// goes by none.
    ///
    /// They are found anew for each scan. A drive that is locked, or
    /// that does not answer, is among them: that it could not be
    /// scanned is said by the scan, which tries to open it.
    ///
    /// # Errors
    ///
    /// If the system does not say which drives there are. Where
    /// [`has_drives`](Self::has_drives) says no, there are none, and
    /// that is no error.
    fn drives(&self) -> io::Result<Vec<Place>> {
        Ok(Vec::new())
    }

    /// The places of the folders that have a name here, where the
    /// system has them.
    fn named(&self) -> Vec<(Named, Place)>;

    /// `place` as it is written for a person: with a drive letter where
    /// the volume has one.
    fn written(&self, place: &Place) -> String;
}

/// The system that the program runs on.
#[must_use]
pub fn of_this_computer() -> Arc<dyn System> {
    #[cfg(windows)]
    {
        Arc::new(windows::Windows::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(unix::Unix)
    }
}

/// The system that the program runs on, as the service asks it when it
/// takes a file into its quarantine: see
/// [`Takes`](crate::quarantine::Takes).
pub(crate) fn takes() -> Arc<dyn crate::quarantine::Takes> {
    #[cfg(windows)]
    {
        Arc::new(windows::Taking)
    }
    #[cfg(not(windows))]
    {
        Arc::new(unix::Unix)
    }
}

/// The system that the program runs on, as the service asks it when it
/// puts a file back from its quarantine: see
/// [`Returns`](crate::quarantine::Returns).
pub(crate) fn returns() -> Arc<dyn crate::quarantine::Returns> {
    #[cfg(windows)]
    {
        Arc::new(windows::Returning)
    }
    #[cfg(not(windows))]
    {
        Arc::new(unix::Unix)
    }
}

/// How much room the disk of `folder` has, by the system's own means.
pub(crate) fn room_of(folder: &Path) -> io::Result<crate::quarantine::Room> {
    #[cfg(windows)]
    {
        windows::room_of(folder)
    }
    #[cfg(not(windows))]
    {
        unix::room_of(folder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_that_a_program_holds_is_told_from_every_other_failure() {
        assert!(held().is_held());
        let NotOpened::Failed(error) = held() else {
            panic!("held is a failure");
        };
        assert_eq!(
            error.to_string(),
            "another program holds it back, and the service does not wait for that"
        );
        // A start that is held says the same, in the same words.
        assert_eq!(NotStarted::Held.into_error().to_string(), error.to_string());
        for other in [
            NotOpened::NotThere,
            NotOpened::NoVolume,
            NotOpened::NoFolder("a file"),
            NotOpened::Failed(io::Error::from(io::ErrorKind::PermissionDenied)),
            NotOpened::Failed(io::Error::other("anything else")),
            a_link_on_the_way(1, 2),
        ] {
            assert!(!other.is_held(), "{other:?}");
        }
        // Windows' own two words for a program that shares nothing.
        for code in NOT_SHARED {
            assert_eq!(
                NotOpened::Failed(io::Error::from_raw_os_error(code)).is_held(),
                cfg!(windows),
                "{code}"
            );
        }
    }

    #[test]
    fn nothing_is_there_has_to_be_said_twice() {
        // A drive that arrives between the look at the place and the
        // look at its volume: the first answer is put together from
        // two moments, and the second look finds the folder.
        let mut looks = 0;
        let found = twice(|| {
            looks += 1;
            if looks == 1 {
                Err(NotOpened::NotThere)
            } else {
                Ok("the folder")
            }
        });
        assert!(matches!(found, Ok("the folder")), "{found:?}");
        assert_eq!(looks, 2);

        // Said twice, it stands.
        let mut looks = 0;
        let gone: Result<(), _> = twice(|| {
            looks += 1;
            Err(NotOpened::NotThere)
        });
        assert!(matches!(gone, Err(NotOpened::NotThere)), "{gone:?}");
        assert_eq!(looks, 2);

        // The second answer is the answer, whatever it is.
        let mut looks = 0;
        let away: Result<(), _> = twice(|| {
            looks += 1;
            Err(if looks == 1 {
                NotOpened::NotThere
            } else {
                NotOpened::NoVolume
            })
        });
        assert!(matches!(away, Err(NotOpened::NoVolume)), "{away:?}");

        // Every other answer stands as it is, and nothing is asked a
        // second time for it.
        for first in [
            || Err(NotOpened::NoVolume),
            || Err(NotOpened::NoFolder("a link")),
            || Err(NotOpened::Failed(io::Error::other("refused"))),
            || Ok(()),
        ] {
            let mut looks = 0;
            let answer = twice(|| {
                looks += 1;
                first()
            });
            assert_eq!(looks, 1, "{answer:?}");
        }
    }

    #[test]
    fn a_number_begins_with_its_volumes_own() {
        assert_eq!(
            volume_part("7e7092377091f5dd-b3b0150000009b00"),
            "7e7092377091f5dd"
        );
        assert_eq!(volume_part("803-2a-17f0"), "803");
        // What has no such part is all of it its own, so that two of
        // them are the same volume only if they are the same.
        assert_eq!(volume_part("nothing"), "nothing");
        assert_eq!(volume_part(""), "");
    }
}
