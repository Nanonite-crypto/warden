//! How a file that is held open is removed, on Windows: the one place
//! where the way is chosen.
//!
//! Windows has two ways to remove a file through its handle, and what
//! each does was not taken from a description: a trial asked Windows,
//! on four file systems, and the service's own documents have what it
//! said. What follows from it is decided here, in plain code, from the
//! answers of a [`Handle`]. On Windows each answer is one call on the
//! file's handle. The tests answer in Windows' place, so that every
//! turn of the way is tried on every system, the ones that no Windows
//! at hand takes among them.
//!
//! **Where the file system has the newer way**, which the volume says
//! and which is so on NTFS and ReFS: that way, with three flags
//! together. One passes over a read-only mark, so the mark is not
//! touched. One has Windows look for programs that use the file as a
//! program or a library, whatever other names the file has: without
//! it, one name of a file with two goes while programs run from both.
//! One takes the name when the handle is closed and not when the last
//! reader lets go: without it the name stays, listed and not to be
//! opened, under a program that only reads the file, and a power cut
//! brings the file back after the service said "taken".
//!
//! Refused, which is one answer of Windows and no other: a program
//! uses it. Only then is Windows asked which programs have the file,
//! to have names for the answer. If Windows calls the question itself
//! wrong, the other way is taken, and no other answer leads there: by
//! Microsoft's list of the flags, the one for read-only is younger
//! than the newer way, so a Windows of the years between has the one
//! without the other.
//!
//! **Where it has not**, which is FAT32 and exFAT: a read-only mark is
//! taken off first, and the removal is set the usual way. Set: now
//! Windows is asked which programs have the file, because nobody new
//! can open it while the removal is set. If it names one, the removal
//! is taken back and the mark put back: there the name would stay for
//! as long as that program has the file, and a stick is pulled out. A
//! question that failed never counts as "nobody".
//!
//! On both ways, an answer of Windows that is neither "yes" nor the
//! one refusal is said as what it is: a stick that was pulled out is
//! not a program that uses the file.
//!
//! **A program that holds the file and is asked first.** A program can
//! hold a file in a way that has Windows ask it before the file is
//! removed under it, and Windows waits for its answer with no limit of
//! its own. The removal, on either way, is given up when it has waited
//! as long as the service does: nothing is set then, the file is where
//! it was, and it is a file in use. Windows is asked who has it, for
//! names, as after the one refusal.

use std::fmt;
use std::io;

/// What Windows said to a removal that it did not carry out.
#[derive(Debug)]
pub enum Said {
    /// The one refusal that means that a program uses the file.
    Refused,
    /// The question itself is wrong, to this Windows or to this file
    /// system: it does not know the way that was asked for.
    NotKnown,
    /// Windows asked a program that holds the file to let go, the
    /// program did not for as long as the service waits, and the call
    /// was given up. Nothing was set by it.
    NotLetGo,
    /// Anything else, as what it is.
    Other(io::Error),
}

/// A file that is held open to be removed, as the removal asks it.
///
/// The removal is set through this and carried out by Windows when
/// what is held is closed, which is whoever holds it's to do after
/// [`remove`] said that the file goes.
pub trait Handle {
    /// Whether the file system of the file's volume has the newer way
    /// to remove, as the volume says.
    ///
    /// # Errors
    ///
    /// If the volume does not say.
    fn has_the_newer_way(&self) -> io::Result<bool>;

    /// Sets the removal the newer way, with its three flags together.
    ///
    /// # Errors
    ///
    /// What Windows said, if it did not set it.
    fn remove_the_newer_way(&mut self) -> Result<(), Said>;

    /// Whether the file carries the read-only mark.
    ///
    /// # Errors
    ///
    /// If the file does not say.
    fn is_read_only(&self) -> io::Result<bool>;

    /// Takes the read-only mark off the file, or puts it back, through
    /// a second opening from the first that is closed again.
    ///
    /// # Errors
    ///
    /// If that opening is refused, or the mark is.
    fn set_read_only(&mut self, on: bool) -> io::Result<()>;

    /// Sets the removal the usual way, or takes it back.
    ///
    /// # Errors
    ///
    /// What Windows said, if it did neither.
    fn set_the_usual_removal(&mut self, remove: bool) -> Result<(), Said>;

    /// The programs that have the file, by their numbers, as Windows
    /// names them: those that run from it and those that only read it.
    /// The opening through which it is asked does not count: a program
    /// that has the file open in that one way is not among them, and
    /// one that has it open a second time is.
    ///
    /// # Errors
    ///
    /// If Windows does not answer. That is no answer, and never
    /// "nobody".
    fn programs_that_have_it(&self) -> io::Result<Vec<u32>>;
}

/// How a file goes that is let go.
#[derive(Debug, PartialEq, Eq)]
pub enum Removed {
    /// When what holds it is closed.
    Gone,
    /// When the programs that have it let go, and not before: the
    /// removal was set the usual way, a program has the file, and the
    /// removal could not be taken back. The file is taken all the same,
    /// since it will go: the sentence says what is so until then.
    WhenLetGo(String),
}

/// Why a file was not let go.
#[derive(Debug)]
pub enum Why {
    /// A program uses it: Windows refused the removal with its one
    /// answer for that, or named a program that has the file where
    /// the name would stay under it. The numbers are those that
    /// Windows named, and there are none if it named none or did not
    /// answer.
    InUse(Vec<u32>),
    /// A program holds it in a way that has Windows ask that program
    /// before the file goes, and the program did not let go for as
    /// long as the service waits. The numbers are those that Windows
    /// named as having the file, and there are none if it named none
    /// or did not answer.
    NotLetGo(Vec<u32>),
    /// It could not be told who has the file, where the removal waits
    /// for whoever does: Windows did not answer the question.
    NotTold(io::Error),
    /// Windows said something else, at this step.
    Failed(&'static str, io::Error),
}

/// A file that was not let go: it is where it was.
#[derive(Debug)]
pub struct Left {
    /// Why.
    pub why: Why,
    /// Why the read-only mark that was taken off could not be put back,
    /// if that is so: the file is where it was without its mark.
    pub mark_not_put_back: Option<io::Error>,
}

impl Left {
    fn as_it_was(why: Why) -> Self {
        Self {
            why,
            mark_not_put_back: None,
        }
    }
}

/// Who has a file, as far as Windows named anybody: a clause to go
/// after what is said of the file, and nothing if it named nobody.
/// The numbers are those that Windows gives its programs.
#[must_use]
pub fn named_as_having_it(programs: &[u32]) -> String {
    if programs.is_empty() {
        return String::new();
    }
    let numbers: Vec<String> = programs.iter().map(u32::to_string).collect();
    format!(
        "; the {} that Windows names as having the file: {}",
        if programs.len() == 1 {
            "program"
        } else {
            "programs"
        },
        numbers.join(", ")
    )
}

impl fmt::Display for Left {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let named = |f: &mut fmt::Formatter<'_>, programs: &[u32]| {
            f.write_str(&named_as_having_it(programs))
        };
        match &self.why {
            Why::InUse(programs) => {
                f.write_str("a program uses it")?;
                named(f, programs)?;
            }
            Why::NotLetGo(programs) => {
                f.write_str(&super::not_let_go())?;
                named(f, programs)?;
            }
            Why::NotTold(error) => write!(
                f,
                "it could not be told whether a program has it, and where it lies its name \
                 would stay for as long as one has ({error})"
            )?,
            Why::Failed(step, error) => write!(f, "{step} failed: {error}")?,
        }
        if let Some(error) = &self.mark_not_put_back {
            write!(
                f,
                "; its read-only mark was taken off for the removal and could not be put back \
                 ({error})"
            )?;
        }
        Ok(())
    }
}

/// Sets the removal of the file that `file` holds, by the way that its
/// file system has. With `Ok`, the file goes when what holds it is
/// closed. With an error it is where it was, and nothing is set.
///
/// # Errors
///
/// Why the file was not let go.
pub fn remove(file: &mut dyn Handle) -> Result<Removed, Left> {
    let newer = file
        .has_the_newer_way()
        .map_err(|error| Left::as_it_was(Why::Failed("asking its volume how to remove", error)))?;
    if newer {
        match file.remove_the_newer_way() {
            Ok(()) => return Ok(Removed::Gone),
            // Only now the question of who has it, for names: it
            // decides nothing, because Windows names a program that
            // only reads the file too, and such a one does not keep
            // the file here.
            Err(Said::Refused) => {
                let programs = file.programs_that_have_it().unwrap_or_default();
                return Err(Left::as_it_was(Why::InUse(programs)));
            }
            // Given up, and nothing is set. Who has it is asked for
            // names here too: the program that did not let go has the
            // file open, or Windows would not have asked it.
            Err(Said::NotLetGo) => {
                let programs = file.programs_that_have_it().unwrap_or_default();
                return Err(Left::as_it_was(Why::NotLetGo(programs)));
            }
            // This Windows does not know the flags: the other way. No
            // other answer leads there.
            Err(Said::NotKnown) => {}
            Err(Said::Other(error)) => {
                return Err(Left::as_it_was(Why::Failed("the removal", error)));
            }
        }
    }
    the_other_way(file)
}

/// The usual way, with the mark off first and the question of who has
/// the file at the end.
fn the_other_way(file: &mut dyn Handle) -> Result<Removed, Left> {
    let marked = file
        .is_read_only()
        .map_err(|error| Left::as_it_was(Why::Failed("asking what the file is", error)))?;
    if marked {
        file.set_read_only(false).map_err(|error| {
            Left::as_it_was(Why::Failed("taking its read-only mark off", error))
        })?;
    }
    // The file stays: the mark goes back on, and if it does not, that
    // is said.
    let stays = |file: &mut dyn Handle, why: Why| Left {
        why,
        mark_not_put_back: if marked {
            file.set_read_only(true).err()
        } else {
            None
        },
    };
    match file.set_the_usual_removal(true) {
        Ok(()) => {}
        Err(Said::Refused) => {
            let programs = file.programs_that_have_it().unwrap_or_default();
            return Err(stays(file, Why::InUse(programs)));
        }
        Err(Said::NotLetGo) => {
            let programs = file.programs_that_have_it().unwrap_or_default();
            return Err(stays(file, Why::NotLetGo(programs)));
        }
        Err(Said::NotKnown) => {
            return Err(stays(
                file,
                Why::Failed(
                    "the removal",
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Windows calls both of its ways to remove a file through its handle wrong here",
                    ),
                ),
            ));
        }
        Err(Said::Other(error)) => return Err(stays(file, Why::Failed("the removal", error))),
    }
    // Set. Nobody new can open the file now, so whoever has it had it
    // before: the question is asked at the end and not at the
    // beginning.
    let why = match file.programs_that_have_it() {
        Ok(programs) if programs.is_empty() => return Ok(Removed::Gone),
        Ok(programs) => Why::InUse(programs),
        Err(error) => Why::NotTold(error),
    };
    match file.set_the_usual_removal(false) {
        Ok(()) => Err(stays(file, why)),
        // The removal stands, so the file goes when it is let go, and
        // an answer of "not taken" would be followed by the file's
        // end. It is taken, and what is so until then is said. The
        // mark stays off: with it on, Windows would not carry the
        // removal out.
        Err(said) => Ok(Removed::WhenLetGo(format!(
            "{}, and the removal that was set could not be taken back ({}): the file goes when \
             it is let go, and until then its name stays where it was",
            match &why {
                Why::InUse(programs) if programs.len() == 1 => "a program has the file".to_owned(),
                Why::InUse(programs) => format!("{} programs have the file", programs.len()),
                _ => "it could not be told whether a program has the file".to_owned(),
            },
            match said {
                Said::Refused => "Windows refused".to_owned(),
                Said::NotKnown => "Windows calls the question wrong".to_owned(),
                Said::NotLetGo =>
                    "Windows waited for a program for longer than the service does".to_owned(),
                Said::Other(error) => error.to_string(),
            }
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// What a stand-in for Windows says to each question, and what it
    /// was asked, in order.
    #[derive(Default)]
    struct Stand {
        newer: Option<bool>,
        to_the_newer_way: Option<Said>,
        read_only: bool,
        mark_off: Option<io::Error>,
        mark_on: Option<io::Error>,
        to_the_usual_way: Option<Said>,
        to_taking_it_back: Option<Said>,
        programs: Option<Vec<u32>>,
        asked: RefCell<Vec<&'static str>>,
        /// How the file stands at the end.
        removal_set: bool,
        marked_now: bool,
    }

    impl Stand {
        fn on(newer: bool) -> Self {
            Self {
                newer: Some(newer),
                programs: Some(Vec::new()),
                ..Self::default()
            }
        }

        fn read_only(mut self) -> Self {
            self.read_only = true;
            self.marked_now = true;
            self
        }

        fn asked(&self) -> Vec<&'static str> {
            self.asked.borrow().clone()
        }
    }

    fn gone() -> io::Error {
        io::Error::other("the stick was pulled out")
    }

    impl Handle for Stand {
        fn has_the_newer_way(&self) -> io::Result<bool> {
            self.asked.borrow_mut().push("volume");
            self.newer.ok_or_else(gone)
        }

        fn remove_the_newer_way(&mut self) -> Result<(), Said> {
            self.asked.borrow_mut().push("newer");
            match self.to_the_newer_way.take() {
                None => {
                    self.removal_set = true;
                    Ok(())
                }
                Some(said) => Err(said),
            }
        }

        fn is_read_only(&self) -> io::Result<bool> {
            self.asked.borrow_mut().push("marked?");
            Ok(self.read_only)
        }

        fn set_read_only(&mut self, on: bool) -> io::Result<()> {
            self.asked
                .borrow_mut()
                .push(if on { "mark on" } else { "mark off" });
            let refused = if on {
                self.mark_on.take()
            } else {
                self.mark_off.take()
            };
            match refused {
                None => {
                    self.marked_now = on;
                    Ok(())
                }
                Some(error) => Err(error),
            }
        }

        fn set_the_usual_removal(&mut self, remove: bool) -> Result<(), Said> {
            self.asked
                .borrow_mut()
                .push(if remove { "usual" } else { "taken back" });
            let said = if remove {
                self.to_the_usual_way.take()
            } else {
                self.to_taking_it_back.take()
            };
            match said {
                None => {
                    self.removal_set = remove;
                    Ok(())
                }
                Some(said) => Err(said),
            }
        }

        fn programs_that_have_it(&self) -> io::Result<Vec<u32>> {
            self.asked.borrow_mut().push("who?");
            self.programs.clone().ok_or_else(gone)
        }
    }

    #[test]
    fn where_the_file_system_has_the_newer_way_that_is_the_one_call_and_the_mark_is_not_touched() {
        let mut file = Stand::on(true).read_only();
        assert_eq!(remove(&mut file).unwrap(), Removed::Gone);
        assert_eq!(file.asked(), ["volume", "newer"]);
        assert!(file.removal_set);
        assert!(file.marked_now, "the mark is passed over, not taken off");
    }

    #[test]
    fn the_one_refusal_is_a_program_that_uses_it_and_only_then_windows_is_asked_for_names() {
        // Windows names two.
        let mut file = Stand::on(true);
        file.to_the_newer_way = Some(Said::Refused);
        file.programs = Some(vec![4312, 77]);
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(&left.why, Why::InUse(programs) if programs == &[4312, 77]));
        assert!(left.mark_not_put_back.is_none());
        assert_eq!(file.asked(), ["volume", "newer", "who?"]);
        assert!(!file.removal_set);
        assert_eq!(
            left.to_string(),
            "a program uses it; the programs that Windows names as having the file: 4312, 77"
        );

        // Windows names none, or does not answer: the refusal has no
        // names, and is the same refusal.
        for programs in [Some(Vec::new()), None] {
            let mut file = Stand::on(true);
            file.to_the_newer_way = Some(Said::Refused);
            file.programs = programs;
            let left = remove(&mut file).unwrap_err();
            assert!(matches!(&left.why, Why::InUse(programs) if programs.is_empty()));
            assert_eq!(left.to_string(), "a program uses it");
            assert_eq!(file.asked(), ["volume", "newer", "who?"]);
        }
    }

    #[test]
    fn a_program_that_does_not_let_go_when_windows_asks_it_is_a_file_in_use_on_either_way() {
        // The newer way was given up: nothing is set, nothing else is
        // tried, and Windows is asked for names.
        let mut file = Stand::on(true).read_only();
        file.to_the_newer_way = Some(Said::NotLetGo);
        file.programs = Some(vec![612]);
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(&left.why, Why::NotLetGo(programs) if programs == &[612]));
        assert!(left.mark_not_put_back.is_none());
        assert_eq!(file.asked(), ["volume", "newer", "who?"]);
        assert!(!file.removal_set);
        assert!(file.marked_now);
        assert_eq!(
            left.to_string(),
            "another program holds it and did not let go of it when the system asked it to: \
             the service waits 3 seconds for that, and no longer; the program that Windows \
             names as having the file: 612"
        );

        // The usual way was given up: the mark that was taken off for
        // it is put back, and the file is as it was.
        let mut file = Stand::on(false).read_only();
        file.to_the_usual_way = Some(Said::NotLetGo);
        file.programs = None;
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(&left.why, Why::NotLetGo(programs) if programs.is_empty()));
        assert!(left.mark_not_put_back.is_none());
        assert_eq!(
            file.asked(),
            ["volume", "marked?", "mark off", "usual", "who?", "mark on"]
        );
        assert!(!file.removal_set);
        assert!(file.marked_now);
        assert_eq!(left.to_string(), crate::quarantine::not_let_go());

        // And a removal that stands and cannot be taken back says so
        // of a wait as of anything else.
        let mut file = Stand::on(false);
        file.programs = Some(vec![9]);
        file.to_taking_it_back = Some(Said::NotLetGo);
        let Removed::WhenLetGo(what) = remove(&mut file).unwrap() else {
            panic!("the removal stands");
        };
        assert!(
            what.contains("Windows waited for a program for longer than the service does"),
            "{what}"
        );
    }

    #[test]
    fn a_windows_that_calls_the_newer_way_wrong_is_asked_the_other_way_and_no_other_answer_leads_there()
     {
        // Error 87 of a Windows that has the newer way without the flag
        // for read-only: no such Windows was at hand, so this stands in
        // for one.
        let mut file = Stand::on(true).read_only();
        file.to_the_newer_way = Some(Said::NotKnown);
        assert_eq!(remove(&mut file).unwrap(), Removed::Gone);
        assert_eq!(
            file.asked(),
            ["volume", "newer", "marked?", "mark off", "usual", "who?"]
        );
        assert!(file.removal_set);
        assert!(!file.marked_now);

        // Anything else is said as what it is, and nothing more is
        // tried.
        let mut file = Stand::on(true).read_only();
        file.to_the_newer_way = Some(Said::Other(gone()));
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(&left.why, Why::Failed("the removal", _)));
        assert_eq!(
            left.to_string(),
            "the removal failed: the stick was pulled out"
        );
        assert_eq!(file.asked(), ["volume", "newer"]);
        assert!(file.marked_now);
    }

    #[test]
    fn a_volume_that_does_not_say_how_to_remove_is_no_removal() {
        let mut file = Stand::default();
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(
            &left.why,
            Why::Failed("asking its volume how to remove", _)
        ));
        assert_eq!(file.asked(), ["volume"]);
    }

    #[test]
    fn where_it_has_not_the_mark_goes_off_first_and_who_has_the_file_is_asked_at_the_end() {
        // Nobody has it: gone, and the mark stays off, as the removal
        // needs it.
        let mut file = Stand::on(false).read_only();
        assert_eq!(remove(&mut file).unwrap(), Removed::Gone);
        assert_eq!(
            file.asked(),
            ["volume", "marked?", "mark off", "usual", "who?"]
        );
        assert!(file.removal_set);

        // A file without the mark is asked nothing about it.
        let mut file = Stand::on(false);
        assert_eq!(remove(&mut file).unwrap(), Removed::Gone);
        assert_eq!(file.asked(), ["volume", "marked?", "usual", "who?"]);
    }

    #[test]
    fn a_reader_there_takes_the_removal_back_and_the_mark_is_put_back() {
        let mut file = Stand::on(false).read_only();
        file.programs = Some(vec![900]);
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(&left.why, Why::InUse(programs) if programs == &[900]));
        assert!(left.mark_not_put_back.is_none());
        assert_eq!(
            file.asked(),
            [
                "volume",
                "marked?",
                "mark off",
                "usual",
                "who?",
                "taken back",
                "mark on"
            ]
        );
        assert!(!file.removal_set, "the file is where it was");
        assert!(file.marked_now, "with its mark");
        assert_eq!(
            left.to_string(),
            "a program uses it; the program that Windows names as having the file: 900"
        );
    }

    #[test]
    fn a_question_that_failed_never_counts_as_nobody() {
        let mut file = Stand::on(false).read_only();
        file.programs = None;
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(&left.why, Why::NotTold(_)));
        assert_eq!(
            file.asked(),
            [
                "volume",
                "marked?",
                "mark off",
                "usual",
                "who?",
                "taken back",
                "mark on"
            ]
        );
        assert!(!file.removal_set);
        assert!(file.marked_now);
        assert_eq!(
            left.to_string(),
            "it could not be told whether a program has it, and where it lies its name would \
             stay for as long as one has (the stick was pulled out)"
        );
    }

    #[test]
    fn the_usual_removal_that_is_refused_puts_the_mark_back() {
        let mut file = Stand::on(false).read_only();
        file.to_the_usual_way = Some(Said::Refused);
        file.programs = Some(vec![12]);
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(&left.why, Why::InUse(programs) if programs == &[12]));
        assert_eq!(
            file.asked(),
            ["volume", "marked?", "mark off", "usual", "who?", "mark on"]
        );
        assert!(file.marked_now);

        // Another answer is said as what it is, and the mark goes back
        // on too.
        let mut file = Stand::on(false).read_only();
        file.to_the_usual_way = Some(Said::Other(gone()));
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(&left.why, Why::Failed("the removal", _)));
        assert_eq!(
            file.asked(),
            ["volume", "marked?", "mark off", "usual", "mark on"]
        );
        assert!(file.marked_now);

        // And a Windows that calls both ways wrong removes nothing.
        let mut file = Stand::on(true);
        file.to_the_newer_way = Some(Said::NotKnown);
        file.to_the_usual_way = Some(Said::NotKnown);
        let left = remove(&mut file).unwrap_err();
        assert_eq!(
            left.to_string(),
            "the removal failed: Windows calls both of its ways to remove a file through its \
             handle wrong here"
        );
        assert!(!file.removal_set);
    }

    #[test]
    fn a_mark_that_cannot_be_taken_off_is_no_removal_and_one_that_cannot_be_put_back_is_said() {
        let mut file = Stand::on(false).read_only();
        file.mark_off = Some(io::Error::from(io::ErrorKind::PermissionDenied));
        let left = remove(&mut file).unwrap_err();
        assert!(matches!(
            &left.why,
            Why::Failed("taking its read-only mark off", _)
        ));
        assert_eq!(file.asked(), ["volume", "marked?", "mark off"]);
        assert!(file.marked_now);
        assert!(!file.removal_set);

        let mut file = Stand::on(false).read_only();
        file.programs = Some(vec![5]);
        file.mark_on = Some(gone());
        let left = remove(&mut file).unwrap_err();
        assert!(left.mark_not_put_back.is_some());
        assert!(!file.removal_set);
        assert!(!file.marked_now);
        assert_eq!(
            left.to_string(),
            "a program uses it; the program that Windows names as having the file: 5; its \
             read-only mark was taken off for the removal and could not be put back (the stick \
             was pulled out)"
        );
    }

    #[test]
    fn a_removal_that_cannot_be_taken_back_is_a_file_that_goes_and_is_answered_as_one() {
        // The answer must not be "not taken": the entry would be taken
        // out of the store, and the file would go when it is let go.
        let mut file = Stand::on(false).read_only();
        file.programs = Some(vec![5]);
        file.to_taking_it_back = Some(Said::Other(gone()));
        let Removed::WhenLetGo(what) = remove(&mut file).unwrap() else {
            panic!("the file goes");
        };
        assert_eq!(
            what,
            "a program has the file, and the removal that was set could not be taken back (the \
             stick was pulled out): the file goes when it is let go, and until then its name \
             stays where it was"
        );
        assert_eq!(
            file.asked(),
            [
                "volume",
                "marked?",
                "mark off",
                "usual",
                "who?",
                "taken back"
            ]
        );
        assert!(file.removal_set);
        assert!(
            !file.marked_now,
            "the mark stays off, or the removal would fail"
        );

        let mut file = Stand::on(false);
        file.programs = None;
        file.to_taking_it_back = Some(Said::Refused);
        let Removed::WhenLetGo(what) = remove(&mut file).unwrap() else {
            panic!("the file goes");
        };
        assert!(
            what.starts_with("it could not be told whether a program has the file, and the removal that was set could not be taken back (Windows refused)"),
            "{what}"
        );
    }
}
