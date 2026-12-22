//! The seam for a scan that reads with somebody else's rights.
//!
//! A scan lists folders and opens files with the rights of the program
//! that runs the engine. For the command line those are the rights of
//! whoever typed the command, and that is what a scan should have. A
//! service is another matter: it runs with more rights than the callers
//! who ask it for scans, and a scan with the service's rights would read
//! what its caller may not, and tell the caller about it.
//!
//! How one program acts with the rights of another program's user is a
//! question for the operating system, and this crate asks the operating
//! system nothing of the kind. So the engine only says where it matters,
//! as [`Rights`], and a client hands it something that can do it.
//!
//! # Where the rights are taken on
//!
//! Where the engine finds or opens something by its name, and nowhere
//! else:
//!
//! - when it asks whether the paths to scan are there,
//! - in the thread that lists the folders, which does nothing but list,
//! - around the opening of each file, in the threads that read them, and
//! - in a [`TrustCheck`](crate::TrustCheck), which is handed the rights
//!   and has to open with them what it opens.
//!
//! Everything else is done with the program's own rights: reading from a
//! file that is open, running the detectors, unpacking an archive, asking
//! who signed a file. That is on purpose, and it is the narrower of two
//! ways. While a thread acts for somebody else, a name can mean what that
//! somebody made it mean: on Windows a drive letter is each user's own to
//! define. A thread that loaded a library or looked up a file of the
//! program in that state could be handed a stranger's. So the state lasts
//! for a listing or for one opening, and nothing is done in it that
//! depends on a name the program itself chose.
//!
//! # If the rights cannot be taken on
//!
//! Then what was to be done with them is not done. Before the scan has
//! started, that is the end of it: [`ScanError::Rights`]. After that, a
//! file is reported as skipped and a listing as broken off. What never
//! happens is that the thing is done with the program's own rights
//! instead. That is the mistake this seam is there to prevent.
//!
//! [`ScanError::Rights`]: crate::ScanError::Rights

use std::io;
use std::marker::PhantomData;

/// Rights that a scan lists folders and opens files with, where they are
/// not those of the program that runs the engine.
///
/// The engine calls [`take_on`](Self::take_on) and
/// [`lay_down`](Self::lay_down) in pairs, on the same thread, and never
/// one pair inside another. Between the two it lists a folder or opens a
/// file, and does nothing else. An implementation is shared between the
/// threads of a scan.
pub trait Rights: Send + Sync {
    /// Gives the calling thread these rights, until
    /// [`lay_down`](Self::lay_down).
    ///
    /// # Errors
    ///
    /// If the thread does not have them now. It then has its own, as
    /// before the call, and `lay_down` is not called.
    fn take_on(&self) -> io::Result<()>;

    /// Gives the calling thread its own rights back. Called once for
    /// every [`take_on`](Self::take_on) that succeeded, on the same
    /// thread, also while that thread unwinds from a panic.
    ///
    /// This cannot fail. An implementation that cannot give a thread its
    /// own rights back must not return: whatever the thread did next, it
    /// would do as somebody else.
    fn lay_down(&self);
}

/// Rights that the calling thread has on. They are laid down when this is
/// dropped, on every way out of the block that holds it.
#[must_use = "the rights are laid down when this is dropped"]
pub struct Taken<'a> {
    rights: &'a dyn Rights,
    /// Dropped where it was made: the rights are a thread's, and are laid
    /// down by the thread that took them on.
    on_this_thread: PhantomData<*const ()>,
}

impl std::fmt::Debug for Taken<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Taken").finish_non_exhaustive()
    }
}

impl<'a> Taken<'a> {
    /// Takes `rights` on, for the calling thread.
    ///
    /// # Errors
    ///
    /// If they cannot be taken on. The thread has its own then.
    pub fn on(rights: &'a dyn Rights) -> io::Result<Self> {
        rights.take_on()?;
        Ok(Self {
            rights,
            on_this_thread: PhantomData,
        })
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        self.rights.lay_down();
    }
}

/// Does `what` with `rights` on, if there are any, and with the thread's
/// own otherwise.
///
/// `what` is one listing or one opening: see the [module](self) for why
/// it is nothing more.
///
/// # Errors
///
/// If there are rights and they cannot be taken on. `what` was not done
/// then.
pub fn with<T>(rights: Option<&dyn Rights>, what: impl FnOnce() -> T) -> io::Result<T> {
    let _taken = rights.map(Taken::on).transpose()?;
    Ok(what())
}

#[cfg(test)]
mod tests {
    use std::panic::{self, AssertUnwindSafe};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    /// Rights that count how often they were taken on and laid down, and
    /// that can be told to refuse.
    #[derive(Default)]
    struct Counted {
        refuses: AtomicBool,
        taken: AtomicUsize,
        laid_down: AtomicUsize,
    }

    impl Counted {
        fn counts(&self) -> (usize, usize) {
            (
                self.taken.load(Ordering::SeqCst),
                self.laid_down.load(Ordering::SeqCst),
            )
        }
    }

    impl Rights for Counted {
        fn take_on(&self) -> io::Result<()> {
            if self.refuses.load(Ordering::SeqCst) {
                return Err(io::Error::other("not today"));
            }
            self.taken.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn lay_down(&self) {
            self.laid_down.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn what_is_done_is_done_with_the_rights_on_and_they_are_laid_down_after() {
        let rights = Counted::default();
        let during = with(Some(&rights), || rights.counts()).unwrap();
        assert_eq!(during, (1, 0));
        assert_eq!(rights.counts(), (1, 1));
    }

    #[test]
    fn without_rights_it_is_done_all_the_same() {
        assert_eq!(with(None, || 7).unwrap(), 7);
    }

    #[test]
    fn rights_that_cannot_be_taken_on_mean_that_it_is_not_done() {
        let rights = Counted::default();
        rights.refuses.store(true, Ordering::SeqCst);
        let done = AtomicBool::new(false);
        let outcome = with(Some(&rights), || done.store(true, Ordering::SeqCst));
        assert_eq!(outcome.unwrap_err().to_string(), "not today");
        assert!(!done.load(Ordering::SeqCst));
        // Nothing was taken on, so nothing is laid down.
        assert_eq!(rights.counts(), (0, 0));
    }

    #[test]
    fn a_panic_with_the_rights_on_lays_them_down() {
        let rights = Counted::default();
        let attempt = panic::catch_unwind(AssertUnwindSafe(|| {
            with(Some(&rights), || panic!("in the middle of it")).unwrap();
        }));
        assert!(attempt.is_err());
        assert_eq!(rights.counts(), (1, 1));
    }
}
