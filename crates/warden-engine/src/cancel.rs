use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// Creates a token that has not been cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cancellation. Can be called from any thread, any number of times.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    /// Whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_the_flag() {
        let token = CancelToken::new();
        let clone = token.clone();
        assert!(!clone.is_cancelled());
        token.cancel();
        assert!(clone.is_cancelled());
    }
}
