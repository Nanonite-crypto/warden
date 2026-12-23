use std::io;
use std::path::PathBuf;

/// A scan could not start.
///
/// Problems with individual files never produce a `ScanError`: they are
/// recorded in the report as skipped files. This type is only for requests
/// that make no sense as a whole.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScanError {
    /// No path was given.
    #[error("nothing to scan: no path was given")]
    NoRoots,

    /// A path to scan, or to exclude, could not be resolved or does not exist.
    #[error("cannot scan {}", path.display())]
    Root {
        /// The offending path, as given.
        path: PathBuf,
        /// Why it could not be used.
        #[source]
        source: io::Error,
    },

    /// A scan that walks on open folders was made with paths to leave
    /// out. It has no paths to compare them with, and does not pass
    /// them over in silence.
    #[error(
        "a scan that walks on open folders has no paths, so it cannot leave any out by their \
         paths: {0} were given"
    )]
    PathsToLeaveOut(usize),

    /// The scan was to read with rights that are not the program's own,
    /// and they could not be taken on. Nothing was looked at: not with
    /// those rights, and not with the program's.
    ///
    /// This is the error of whoever opens what such a scan starts at:
    /// the engine is handed its starts open and does not make it. What
    /// a scan cannot do later, because the rights cannot be taken on
    /// then, is in its report.
    #[error("the rights that the scan was to read with could not be taken on")]
    Rights(#[source] io::Error),
}
