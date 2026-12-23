//! What the service asks the system about folders.
//!
//! A scan asks the system where an open file is, through the engine's
//! seam for that, [`Places`]. The service keeps a list of folders that
//! scans leave out, and has more to ask about each of them:
//!
//! - **Which folder it is.** A place is a volume and names, and another
//!   folder can be put where one was. So the service keeps, with the
//!   place, a number that the folder itself has for as long as it is
//!   that folder: [`System::number_of`]. A folder is left out only
//!   while the folder at its place has that number.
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

use std::fs::File;
use std::io;
use std::sync::Arc;

pub use warden_engine::places::{Place, Places, open_to_ask};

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
    /// Nothing is at that place.
    NotThere,
    /// Something is there that is no folder: what, in a word or two
    /// that go after "there is".
    NoFolder(&'static str),
    /// It could not be opened, or not asked what it is.
    Failed(io::Error),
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
pub trait System: Places {
    /// Opens the folder that is at `place` at this moment, to ask about
    /// it. What is at the end of the place is opened as what it is: a
    /// link there is not followed, and is no folder.
    ///
    /// # Errors
    ///
    /// If nothing is there, something that is no folder, or it could
    /// not be opened.
    fn open(&self, place: &Place) -> Result<File, NotOpened>;

    /// The number that the open folder has for as long as it is this
    /// folder, wherever it is moved to on its volume and whatever it is
    /// called, and that no other folder has while this one is there. A
    /// folder that is made under the name of one that was removed has
    /// another.
    ///
    /// It is not a number for all time. A file system may give the
    /// number of a folder that is gone to a new one, sooner or later,
    /// so the number says which folder it is only together with
    /// [`owner_of`](Self::owner_of).
    ///
    /// # Errors
    ///
    /// If the system does not say, or if the folder's file system has
    /// no such number: such a folder cannot be told from another that
    /// is put in its place.
    fn number_of(&self, open: &File) -> io::Result<String>;

    /// Who owns the open folder, in the form that the system writes a
    /// user or group in.
    ///
    /// A folder is known by its number and by this. A folder that
    /// somebody makes is that somebody's, and nobody without the rights
    /// of an administrator can make a folder that belongs to another.
    /// So whoever makes folders and removes them until the number of
    /// one that is gone comes round again has a folder with that number
    /// and the wrong owner.
    ///
    /// # Errors
    ///
    /// If the system does not say who owns the folder.
    fn owner_of(&self, open: &File) -> io::Result<String>;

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

    /// The folders directly in the folder at `place`.
    ///
    /// # Errors
    ///
    /// If the folder cannot be listed.
    fn folders_in(&self, place: &Place) -> io::Result<Listed>;

    /// Whether the volume of `place` is on a drive that can be taken
    /// out of the computer, as far as the system says. Another drive
    /// can then be made to look like it.
    fn can_be_taken_out(&self, place: &Place) -> bool;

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
