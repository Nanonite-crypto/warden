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
//! There is a second reason to walk so, and it holds for every scan that
//! a program makes for others, with whose rights ever. An opening by a
//! path waits where another program holds what is there, for as long as
//! that program likes. An opening by name from an open folder can be
//! told not to wait, and a scan that walks so is not kept from its end
//! by a program that holds one file or one folder.
//!
//! How a name is opened from an open folder is a question for the
//! operating system, and this crate asks the operating system nothing of
//! the kind, as with [`Rights`](crate::Rights) and
//! [`Places`](crate::Places). So it says what it needs, as [`Tree`], and
//! a client hands it something that can do it.
//!
//! [`Scanner::scan_open_folders`](crate::Scanner::scan_open_folders) is
//! the scan that walks so, and
//! [`Scanner::scan_open_folders_as`](crate::Scanner::scan_open_folders_as)
//! the same with rights that it is handed. It is handed open folders
//! and open files to start at, and no path: what its report shows as a
//! path is put together from the names that it listed.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;

use crate::file;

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

/// What has a name in a folder, as a listing of the folder says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A folder, and no link to one.
    Folder,
    /// A file: something with content of its own to read.
    File,
    /// A link, to whatever. A scan does not go through it.
    Link,
    /// Something else: a device, a pipe, a socket.
    Other,
}

/// One name in a folder, as a listing of the folder gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The name, as it is written in the folder.
    pub name: OsString,
    /// What has the name.
    pub kind: Kind,
    /// Whether the listing says that the content is not on this disk.
    /// Such a file is not opened: reading it would fetch it, and by
    /// Microsoft's description the opening does already for some of
    /// them, which only a listing says beforehand. See
    /// [`content_is_elsewhere`].
    pub not_on_this_disk: bool,
}

/// Whether attributes, as Windows gives them for a file, say that its
/// content is not on this disk: a cloud service keeps it, and would
/// fetch it for whoever reads the file. For an implementation of
/// [`Listing`] on Windows, so that a listing and an open file are
/// judged by the same marks. On other systems nothing is marked so.
#[must_use]
pub fn content_is_elsewhere(attributes: u32) -> bool {
    file::attributes_say_not_on_this_disk(attributes)
}

/// The listing of one open folder, entry by entry.
///
/// A folder is listed as far as the scan has come, and no further: a
/// scan goes into a folder when the listing names it, and comes back
/// for the next name afterwards. So a listing keeps where it is, and
/// nothing is collected first, however many names a folder has.
pub trait Listing: Send {
    /// The next name in `folder`, which is the same open folder at
    /// every call of one listing. `None` when the folder has no more.
    /// The names that a folder has for itself and for the folder above
    /// it are not among them.
    ///
    /// After an error the listing is over, and this is not called
    /// again.
    fn next(&mut self, folder: &File) -> Option<io::Result<Entry>>;
}

/// What a scan that walks on what is open asks of the system.
///
/// An implementation is shared between the threads of a scan.
pub trait Tree: Send + Sync {
    /// Opens the folder called `name` in the open `folder`, to be
    /// listed and to have what is in it opened by name.
    ///
    /// As with a file, `name` is one name from a listing of that
    /// folder, what has that name there is what is opened, and no link
    /// is gone through: a link under the name is not opened, whatever
    /// it leads to. A file under the name is not opened either.
    ///
    /// # Errors
    ///
    /// If `name` is not one name, and in the cases of [`Unopened`].
    fn folder(&self, folder: &File, name: &OsStr) -> Result<File, Unopened>;

    /// A listing that has not begun, for one open folder.
    fn listing(&self) -> Box<dyn Listing>;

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
