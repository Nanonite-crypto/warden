//! The seam for a scan that walks on what is open.
//!
//! A scan finds its files by their paths. It lists a folder by its path,
//! and a moment or a minute later it opens each file by its path. A path
//! is gone through anew at every opening, and whoever may write
//! somewhere on the way can change what it leads to between the two. For
//! a scan that reads with the rights of whoever asked for it, that is no
//! matter: the path leads nowhere that its caller could not have gone.
//!
//! A scan that reads with more rights than the people who can write on
//! the way is another matter. It can be led to what none of them may
//! read, and its report would tell them of it. Such a scan has to open
//! what it listed and nothing else: by its one name, from the open
//! folder that the name was listed in. Then what is listed and what is
//! opened are in the same folder by how they are opened, and not because
//! two readings of a path agree.
//!
//! How a name is opened from an open folder is a question for the
//! operating system, and this crate asks the operating system nothing of
//! the kind, as with [`Rights`](crate::Rights) and
//! [`Places`](crate::Places). So it says what it needs, as [`Tree`], and
//! a client hands it something that can do it.
//!
//! The seam has one question so far, the opening of a file, and
//! [`ScanSession::scan_open`](crate::ScanSession::scan_open) reads what
//! that opened. No scan of this crate walks on what is open yet.

use std::ffi::OsStr;
use std::fs::File;
use std::io;

/// Why a name in an open folder was not opened.
#[derive(Debug)]
pub enum Unopened {
    /// Nothing of that name is in the folder.
    NotThere,
    /// A link has that name. It was not gone through, and nothing that
    /// it leads to was spoken to.
    Link,
    /// Something has that name that is not what was asked for: what, in
    /// a word or two that go after "there is".
    Other(&'static str),
    /// Another program holds it back, and the opening did not wait for
    /// that program to let go.
    Held,
    /// It could not be opened, or not asked what it is.
    Failed(io::Error),
}

/// What a scan that walks on what is open asks of the system.
///
/// An implementation is shared between the threads of a scan.
pub trait Tree: Send + Sync {
    /// Opens the file called `name` in the open `folder`, to be read
    /// once from front to back.
    ///
    /// `name` is one name, as a listing of that folder gives it, and
    /// what has that name in that folder is what is opened, whatever a
    /// path to the folder leads to by now. Four things hold for the
    /// opening:
    ///
    /// - **No link is gone through.** A link under that name is not
    ///   opened, and what it leads to is not spoken to.
    /// - **Only a file is opened**: something with content of its own
    ///   to read. A folder that stands under the name since the listing
    ///   is not, and neither is a device, a pipe or the like.
    /// - **It does not wait** for a program that holds the file back.
    ///   Such a file is not opened, and is not read through anything
    ///   that the attempt left open.
    /// - **Nobody is kept out by it.** Other programs go on reading,
    ///   writing, renaming and deleting the file.
    ///
    /// What is opened is opened so that its content is what a program
    /// reads that opens the file by its path: not as the thing that the
    /// file system keeps in its place, where it keeps a file in another
    /// form.
    ///
    /// # Errors
    ///
    /// If `name` is not one name, and in the cases of [`Unopened`].
    fn file(&self, folder: &File, name: &OsStr) -> Result<File, Unopened>;
}
