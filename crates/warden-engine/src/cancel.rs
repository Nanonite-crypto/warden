use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// A flag that asks a running scan to stop.
///
/// Clones share the same flag, so one clone can live in a Ctrl-C handler or a
/// user-interface thread while the scan checks another. A cancelled scan
/// starts no further file and returns a report marked
/// [`cancelled`](crate::ScanReport::cancelled).
///
/// The files that are being read at that moment are not read to their
/// end for it: a large file that is being hashed and an archive that is
/// being unpacked are left, and are in the report neither as scanned nor
/// as skipped, like the files that the scan never got to. What does run
/// to its end is the pass of the detectors over the one file or archive
/// member they are looking at, which the limits on those sizes bound. So
/// a scan ends soon after it is cancelled, whatever it was reading.
///
/// # Whether a scan moves
///
/// The same token is what a scan's threads and whoever started the scan
/// have in common, so it also carries the one thing that somebody who
/// watches over a scan from another thread needs to see: that it moves.
/// A scan counts a step ([`steps`](Self::steps)) for every name that it
/// lists, every file that it begins, every piece of a large file that
/// it reads, every member of an archive that it unpacks and every
/// result that it counts. A scan whose count does not change does none
/// of these: it waits in a call that does not come back. Whoever
/// watches compares two readings; the number itself says nothing.
///
/// A token made with [`watched`](Self::watched) also knows which files
/// the scan's threads are at ([`at_work`](Self::at_work)): the file
/// that a scan stopped moving at is the first thing that anybody asks
/// for. A plain token keeps no such list, and a scan that goes by one
/// pays nothing for it.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<Inner>);

#[derive(Debug, Default)]
struct Inner {
    cancelled: AtomicBool,
    /// How many steps the scan has taken.
    steps: AtomicU64,
    /// The files that threads of the scan are at, each under the number
    /// that it was given when it was begun. None for a token that keeps
    /// no such list.
    at_work: Option<Mutex<AtWork>>,
}

#[derive(Debug, Default)]
struct AtWork {
    next: u64,
    files: Vec<(u64, PathBuf)>,
}

/// A file that a thread of a scan is at, from when it began the file
/// until this is dropped.
#[derive(Debug)]
pub(crate) struct At<'t> {
    token: &'t CancelToken,
    number: u64,
}

impl Drop for At<'_> {
    fn drop(&mut self) {
        if let Some(at_work) = &self.token.0.at_work {
            at_work
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .files
                .retain(|(number, _)| *number != self.number);
        }
    }
}

impl CancelToken {
    /// Creates a token that has not been cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a token that also knows which files the threads of its
    /// scan are at: for a scan that somebody watches over.
    #[must_use]
    pub fn watched() -> Self {
        Self(Arc::new(Inner {
            at_work: Some(Mutex::default()),
            ..Inner::default()
        }))
    }

    /// Requests cancellation. Can be called from any thread, any number of times.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Relaxed);
    }

    /// Whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::Relaxed)
    }

    /// Counts a step of the scan: see [the type](Self). A scan's own
    /// threads call this, and so may whoever runs the scan, for what
    /// it does around it.
    pub fn step(&self) {
        self.0.steps.fetch_add(1, Ordering::Relaxed);
    }

    /// How many steps the scan has taken so far. Two readings that are
    /// the same, a while apart, are a scan that did not move in
    /// between.
    #[must_use]
    pub fn steps(&self) -> u64 {
        self.0.steps.load(Ordering::Relaxed)
    }

    /// Says that a thread of the scan is at the file `path` from now
    /// until what is returned is dropped. Counts a step.
    pub(crate) fn at(&self, path: &Path) -> At<'_> {
        self.step();
        let number = match &self.0.at_work {
            None => 0,
            Some(at_work) => {
                let mut at_work = at_work.lock().unwrap_or_else(PoisonError::into_inner);
                at_work.next += 1;
                let number = at_work.next;
                at_work.files.push((number, path.to_path_buf()));
                number
            }
        };
        At {
            token: self,
            number,
        }
    }

    /// The files that threads of the scan are at, at this moment, in
    /// the order in which they were begun. Empty for a token that was
    /// not made with [`watched`](Self::watched), and for a scan none of
    /// whose threads is at a file.
    ///
    /// The paths are in the form for people, as a report has them: a
    /// scan keeps a path in the form that Windows opens exactly, and
    /// that form is not what is said to anybody.
    #[must_use]
    pub fn at_work(&self) -> Vec<PathBuf> {
        self.0.at_work.as_ref().map_or_else(Vec::new, |at_work| {
            at_work
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .files
                .iter()
                .map(|(_, path)| warden_path::into_shown(path.clone()))
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_the_count_of_steps() {
        let token = CancelToken::new();
        let clone = token.clone();
        assert_eq!(clone.steps(), 0);
        token.step();
        token.step();
        assert_eq!(clone.steps(), 2);
    }

    #[test]
    fn a_watched_token_knows_which_files_its_scan_is_at_and_a_plain_one_keeps_no_list() {
        let token = CancelToken::watched();
        assert!(token.at_work().is_empty());
        let first = token.at(Path::new("a"));
        let second = token.clone();
        let second = second.at(Path::new("b"));
        // In the order in which they were begun, and each is a step.
        assert_eq!(token.at_work(), [PathBuf::from("a"), PathBuf::from("b")]);
        assert_eq!(token.steps(), 2);
        drop(first);
        assert_eq!(token.at_work(), [PathBuf::from("b")]);
        let third = token.at(Path::new("c"));
        assert_eq!(token.at_work(), [PathBuf::from("b"), PathBuf::from("c")]);
        drop(second);
        drop(third);
        assert!(token.at_work().is_empty());

        // A scan on Windows has its paths in the form that Windows
        // opens exactly. What it is at is said as a report says a
        // path, and a path that is in no such form is said as it is.
        #[cfg(windows)]
        {
            let exact = token.at(Path::new(r"\\?\C:\games\clean\file.bin"));
            let plain = token.at(Path::new(r"D:\other\file.bin"));
            assert_eq!(
                token.at_work(),
                [
                    PathBuf::from(r"C:\games\clean\file.bin"),
                    PathBuf::from(r"D:\other\file.bin")
                ]
            );
            drop(exact);
            drop(plain);
        }

        // A plain token counts the step and keeps nothing.
        let plain = CancelToken::new();
        let at = plain.at(Path::new("a"));
        assert!(plain.at_work().is_empty());
        assert_eq!(plain.steps(), 1);
        drop(at);
        assert!(!plain.is_cancelled());
    }

    #[test]
    fn clones_share_the_flag() {
        let token = CancelToken::new();
        let clone = token.clone();
        assert!(!clone.is_cancelled());
        token.cancel();
        assert!(clone.is_cancelled());
    }
}
