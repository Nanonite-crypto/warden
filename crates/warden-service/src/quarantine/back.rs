//! The way back of a file: what the service hands the quarantine to
//! put a file back with, and what it keeps about where.
//!
//! The quarantine's crate goes to no place. It reads the entry, checks
//! the content against the entry's record on the way, and hands it to
//! whoever holds the folder that the file goes into: see
//! [`PutsBack`]. Here that is a folder which the service holds open,
//! opened from the top of its volume down with the caller's rights on
//! and no link gone through. The file is made in it by one name, the
//! name of the moment, written, dressed, and given its own name in
//! that same folder.
//!
//! The order, and what each step can leave behind:
//!
//! 1. *Made*, under a name that nobody could know beforehand, and only
//!    if nothing has that name. Refused: nothing is there. On Windows
//!    the file gets two things at once, before any content: the mark
//!    of a file from the internet, and the access rights that the
//!    entry holds for it, so that what is written is under the
//!    original's rights from its first byte.
//! 2. *Written.* The quarantine checks the content while it goes
//!    through. If it is not what the entry's record says, or the disk
//!    does not take it, the file is thrown away again: emptied, and
//!    then removed. If it does not go, what is left has none of the
//!    content, and whoever asked is told its name. That holds on
//!    every way out. The quarantine's own words for a content that
//!    was given up know nothing of the folder, so the hand keeps what
//!    is to be said of such a file ([`IntoTheFolder::left`]), and
//!    whoever answers adds it and writes it into the log: nothing in
//!    the store remembers a file that was thrown away.
//! 3. *Dressed*, through its handle: its times.
//! 4. *Named*, within the folder that is held. Without the word to
//!    replace, only if nothing has the name. With it, in the place of
//!    a file, and never of a folder or of a link. Refused: the file is
//!    thrown away again. A program that holds one of the two files so
//!    that the system asks it first is waited for a few seconds and no
//!    longer: that is a refusal too, of a file in use. And so is a
//!    file at the name that a program simply has open: Windows puts
//!    nothing in the place of one, and refuses with the word that it
//!    has for missing rights. The system's side asks who has that
//!    file, and whether the caller may remove it. Where the caller
//!    may not, that is the answer, whoever has the file open
//!    ([`NotMade::MayNotReplace`]): ending a program would not be
//!    enough. Where a program is found and the caller's rights are
//!    not what was missing, it says a file in use, with the programs
//!    that the system names ([`NotMade::InUse`]). Where neither is
//!    found, the refusal is said as both things that it can mean
//!    ([`NotMade::NotAllowedOrInUse`]).
//! 5. *Sealed*: on Windows the read-only mark, and its access rights
//!    once more, which is where it is said what of them could not be
//!    put back; and the file and its name written through to its
//!    disk. The entry goes from another
//!    disk after this, and two disks keep no order between them: if
//!    the disk does not take the name, the file is there and the entry
//!    stays. Then the file is let go, before the entry is removed and
//!    before anybody is told that the file is back.
//!
//! A cut between two steps leaves the entry whole, with the note of
//! the putting back in the store. The next start of the service makes
//! a mark of it, which says where the file was going and under which
//! name it was written: see [`BackAt`].

use std::io::{self, Write};

use serde::{Deserialize, Serialize};
use warden_engine::places::Place;
use warden_ipc::ErrorCode;
use warden_quarantine::{EntryInfo, NotFinished, PutsBack};

use super::removal::named_as_having_it;
use super::{HeldFolder, Made, NotMade, PATIENCE_WITH_A_HOLDER, not_let_go};

/// The layout of [`BackAt`] that this program writes.
pub const BACK_AT_LAYOUT: u32 = 1;

/// Where a file is put back to, as the service keeps it with the
/// quarantine's note of the putting back, and with the mark of one
/// that was cut off: the folder as the system named it when it was
/// held open, and the name in it.
///
/// A path would not do. A path means what its names mean on the day,
/// a drive letter for one, and what a putting back left behind is
/// looked for, and removed, only in the folder that it was made in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackAt {
    /// The layout of this record.
    pub layout: u32,
    /// The folder that the file was to go into.
    pub folder: Place,
    /// The name that it was to have there.
    pub name: String,
}

impl BackAt {
    /// The record for a file that goes into `folder` as `name`, in the
    /// text that the quarantine keeps.
    #[must_use]
    pub fn written(folder: &Place, name: &str) -> String {
        serde_json::to_string(&Self {
            layout: BACK_AT_LAYOUT,
            folder: folder.clone(),
            name: name.to_owned(),
        })
        // A structure of text and a number: there is nothing in it
        // that cannot be written.
        .unwrap_or_default()
    }

    /// Reads the record back from what a mark holds. `None` if the
    /// mark holds none, or one of a layout that this program does not
    /// know: then nothing is looked for by it.
    #[must_use]
    pub fn read(kept: &str) -> Option<Self> {
        serde_json::from_str::<Self>(kept)
            .ok()
            .filter(|at| at.layout == BACK_AT_LAYOUT)
    }
}

/// Puts a file back for the quarantine into a folder that is held
/// open: see the [module](self).
pub struct IntoTheFolder<'a> {
    folder: &'a dyn HeldFolder,
    /// The folder, written for a person.
    shown: &'a str,
    moment: &'a str,
    name: &'a str,
    replace: bool,
    made: Option<Box<dyn Made>>,
    /// Where the content goes when there is no file: nowhere, and the
    /// write says so.
    nowhere: Nowhere,
    refusal: Option<ErrorCode>,
    replaced: bool,
    /// What was left in the folder, if the file was thrown away and
    /// did not go: a clause that names it.
    left: Option<String>,
}

impl<'a> IntoTheFolder<'a> {
    /// A putting back into `folder`, which is written `shown` for a
    /// person: the file is made as `moment` and becomes `name`, in the
    /// place of a file that has the name only with `replace`.
    #[must_use]
    pub fn new(
        folder: &'a dyn HeldFolder,
        shown: &'a str,
        moment: &'a str,
        name: &'a str,
        replace: bool,
    ) -> Self {
        Self {
            folder,
            shown,
            moment,
            name,
            replace,
            made: None,
            nowhere: Nowhere,
            refusal: None,
            replaced: false,
            left: None,
        }
    }

    /// The code of the refusal, if the putting back was refused for a
    /// reason that has one of its own.
    #[must_use]
    pub fn refusal(&self) -> Option<ErrorCode> {
        self.refusal
    }

    /// Whether the file took the place of one that was there.
    #[must_use]
    pub fn replaced(&self) -> bool {
        self.replaced
    }

    /// What was left in the folder, if the file was thrown away and
    /// did not go: a clause that names it and says whether it was
    /// emptied, to go after whatever is said of the putting back.
    /// Whoever asked is told of such a file on every way out, the one
    /// on which the quarantine gave the content up among them: nothing
    /// in the store remembers it.
    #[must_use]
    pub fn left(&self) -> Option<&str> {
        self.left.as_deref()
    }

    /// Throws away the file that was made, and says in a clause what
    /// is left if it did not go. Whether what is left still has the
    /// content that was written is the system's side's to say: it
    /// empties the file before it removes it.
    fn thrown_away(&mut self) -> String {
        match self.made.take().map(|mut made| made.discard()) {
            Some(Err(error)) => {
                let clause = format!(
                    "; a file was left in \"{}\" under the name \"{}\": {error}",
                    self.shown, self.moment
                );
                self.left = Some(clause.clone());
                clause
            }
            _ => String::new(),
        }
    }
}

/// What takes the content when no file was made. Nothing is written.
struct Nowhere;

impl Write for Nowhere {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("no file was made to write to"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl PutsBack for IntoTheFolder<'_> {
    fn make(&mut self, info: &EntryInfo) -> Result<(), String> {
        match self.folder.make(self.moment, info) {
            Ok(made) => {
                self.made = Some(made);
                Ok(())
            }
            Err(NotMade::Taken) => Err(format!(
                "something has the name \"{}\" in \"{}\", under which the file was to be \
                 written",
                self.moment, self.shown
            )),
            Err(NotMade::NotAllowed(error)) => {
                self.refusal = Some(ErrorCode::NotWithTheseRights);
                Err(format!(
                    "the system does not let this caller make a file in \"{}\" ({error}), and \
                     the service makes it with the caller's own rights and no others",
                    self.shown
                ))
            }
            Err(NotMade::Rights(error)) => {
                self.refusal = Some(ErrorCode::NotAllowed);
                Err(format!(
                    "the caller's rights could not be taken on ({error}), and nothing is made \
                     with the service's own instead"
                ))
            }
            // No making waits for a program, or finds one at the name:
            // nothing has the name yet. Said as what it would be all
            // the same.
            Err(NotMade::Held | NotMade::InUse(_)) => {
                self.refusal = Some(ErrorCode::InUse);
                Err(format!(
                    "a file could not be made in \"{}\": {}",
                    self.shown,
                    not_let_go()
                ))
            }
            Err(
                NotMade::Failed(error)
                | NotMade::NotAllowedOrInUse(error)
                | NotMade::MayNotReplace(error, _),
            ) => Err(format!(
                "a file could not be made in \"{}\": {error}",
                self.shown
            )),
        }
    }

    fn content(&mut self) -> &mut dyn Write {
        match &mut self.made {
            Some(made) => made.content(),
            None => &mut self.nowhere,
        }
    }

    fn finish(&mut self, info: &EntryInfo) -> Result<Vec<String>, NotFinished> {
        let Some(made) = &mut self.made else {
            return Err(NotFinished::NotBack("no file was made".to_owned()));
        };
        let mut notes = match made.dress(info) {
            Ok(notes) => notes,
            Err(error) => {
                let left = self.thrown_away();
                return Err(NotFinished::NotBack(format!(
                    "its content could not be written out in full ({error}){left}"
                )));
            }
        };
        if let Err(not_named) = made.name(self.name, self.replace) {
            let why = match not_named {
                NotMade::Taken => {
                    self.refusal = Some(ErrorCode::SomethingThere);
                    if self.replace {
                        format!(
                            "what has the name \"{}\" in \"{}\" is no file any more, and a \
                             file is never put in the place of anything else",
                            self.name, self.shown
                        )
                    } else {
                        format!(
                            "something has taken the name \"{}\" in \"{}\" meanwhile",
                            self.name, self.shown
                        )
                    }
                }
                NotMade::NotAllowed(error) => {
                    self.refusal = Some(ErrorCode::NotWithTheseRights);
                    format!(
                        "the system does not let this caller give it the name \"{}\" in \"{}\" \
                         ({error})",
                        self.name, self.shown
                    )
                }
                // One answer of the system's for two things, and which
                // of them it is was not to be found out: both are
                // said. The code is the one for rights, which is what
                // the system said.
                NotMade::NotAllowedOrInUse(error) => {
                    self.refusal = Some(ErrorCode::NotWithTheseRights);
                    format!(
                        "the system does not let this caller put it in the place of the file \
                         \"{}\" in \"{}\" ({error}): this caller's rights do not reach that \
                         file, or a program uses it, and the system has one answer for both",
                        self.name, self.shown
                    )
                }
                // Rights first: ending the program that has the file
                // open would not be enough, so the answer is not one
                // that says to end it.
                NotMade::MayNotReplace(error, programs) => {
                    self.refusal = Some(ErrorCode::NotWithTheseRights);
                    format!(
                        "the system does not let this caller remove the file \"{}\" in \"{}\", \
                         in whose place it was to go ({error}){}",
                        self.name,
                        self.shown,
                        if programs.is_empty() {
                            String::new()
                        } else {
                            format!(
                                ", and a program has that file open as well{}",
                                named_as_having_it(&programs)
                            )
                        }
                    )
                }
                NotMade::InUse(programs) => {
                    self.refusal = Some(ErrorCode::InUse);
                    format!(
                        "a program has the file open that has the name \"{}\" in \"{}\", and \
                         nothing is put in the place of a file that is open{}",
                        self.name,
                        self.shown,
                        named_as_having_it(&programs)
                    )
                }
                NotMade::Rights(error) => {
                    self.refusal = Some(ErrorCode::NotAllowed);
                    format!("the caller's rights could not be taken on ({error})")
                }
                // A file in use: the one that has the name, where one
                // was to be replaced, or the one that was written.
                // Which of the two the system does not say.
                NotMade::Held => {
                    self.refusal = Some(ErrorCode::InUse);
                    format!(
                        "it could not be given the name \"{}\" in \"{}\": a program holds \
                         {} and did not let go of it when the system asked it to; the service \
                         waits {} seconds for that, and no longer",
                        self.name,
                        self.shown,
                        if self.replace {
                            "the file that has the name, or the one that was written to take \
                             its place,"
                        } else {
                            "the file that was written"
                        },
                        PATIENCE_WITH_A_HOLDER.as_secs()
                    )
                }
                NotMade::Failed(error) => format!(
                    "it could not be given the name \"{}\" in \"{}\": {error}",
                    self.name, self.shown
                ),
            };
            let left = self.thrown_away();
            return Err(NotFinished::NotBack(format!("{why}{left}")));
        }
        self.replaced = self.replace;
        let (more, through) = made.seal(info);
        notes.extend(more);
        // The file is let go here, before anybody is told that it is
        // back: on Windows it was made so that nobody else could open
        // it while it was written, and whoever is told that it is back
        // opens it.
        self.made = None;
        match through {
            Ok(()) => Ok(notes),
            Err(error) => Err(NotFinished::NotThrough(error.to_string())),
        }
    }

    fn give_up(&mut self) {
        // What is left, if anything, has the name of the moment. The
        // quarantine says why the content was given up, and what is
        // said of a file that did not go is kept for whoever answers:
        // see `left`.
        let _ = self.thrown_away();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_a_file_goes_back_to_is_read_back_as_it_was_written() {
        let folder = Place {
            volume: "\\\\?\\Volume{0}\\".to_owned(),
            names: vec!["Users".to_owned(), "me".to_owned()],
        };
        let kept = BackAt::written(&folder, "x.exe");
        assert_eq!(
            BackAt::read(&kept),
            Some(BackAt {
                layout: BACK_AT_LAYOUT,
                folder,
                name: "x.exe".to_owned(),
            })
        );
        // Nothing, and a layout that this program does not know, are
        // no place to look at.
        assert_eq!(BackAt::read(""), None);
        assert_eq!(BackAt::read("a path"), None);
        let later = kept.replacen("\"layout\":1", "\"layout\":2", 1);
        assert_ne!(later, kept);
        assert_eq!(BackAt::read(&later), None);
    }
}
