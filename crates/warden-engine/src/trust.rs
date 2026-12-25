//! The seam for the check of who a file comes from.
//!
//! A rule describes byte patterns, and clean software has byte patterns
//! too, so a rule that was written to find malware will sooner or later
//! match a file of Windows or of a well-known program. For such a file
//! there is better evidence than the rule: a signature that says who it
//! comes from. Whether a signature holds is a question for the operating
//! system, and this crate asks the operating system nothing. So the engine
//! only says what it needs to know, as [`TrustCheck`], and a client hands
//! it something that can answer.
//!
//! What the engine does with the answer is narrow on purpose, see
//! [`VerdictPolicy::settle_with_trust`](crate::VerdictPolicy::settle_with_trust):
//! only a finding that says of itself that it
//! [yields](crate::Finding::yields_to_trust) is set aside, and the check
//! is only asked when such a finding would otherwise be reported.
//!
//! The check is about the file that was scanned. So the engine hands it
//! that file, as it read it and still open, and not a path to it: a
//! path is gone through anew every time something is opened by it, and
//! can lead to another file by then. Whether a check may do anything
//! by a name besides is said with each question, as [`ByName`].

use std::fs::File;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{Name, Rights, Sha256};

/// What a [`TrustCheck`] says about one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum TrustAnswer {
    /// The file has a valid signature of a publisher the check trusts.
    Trusted {
        /// The publisher, by the name the check knows it under.
        publisher: String,
        /// Where the signature was found, as a stable identifier.
        route: Name,
        /// The same for a person to read, to follow a colon.
        detail: String,
    },
    /// No signature of a trusted publisher speaks for the file.
    NotTrusted {
        /// Why not, as a stable identifier.
        reason: Name,
        /// Why not, for a person to read, to follow a colon.
        detail: String,
    },
}

impl TrustAnswer {
    /// Whether the file comes from a trusted publisher.
    #[must_use]
    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Trusted { .. })
    }
}

/// A trust check's description of itself, recorded in every report so that
/// a result can be traced back to the list of publishers behind it, and
/// to whom the check asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustCheckInfo {
    /// Whether signatures can be checked on this system. Where they
    /// cannot, the check is never asked and nothing yields.
    pub available: bool,
    /// SHA-256 of the list of trusted publishers, in lowercase
    /// hexadecimal.
    pub trust_list: String,
    /// How many publishers are on it.
    pub publishers: u64,
    /// Whom the check asks over the network. Whether a certificate was
    /// revoked is not in a file: somebody has to be asked, or to have
    /// been asked before. A check that asks nobody vouches for fewer
    /// files than one that asks, and a report that did not say which
    /// it was could not be told from the other's. A report from before
    /// this field does not say, and is written again without it.
    #[serde(default, skip_serializing_if = "NetworkUse::is_not_said")]
    pub network: NetworkUse,
}

/// Whom a [`TrustCheck`] asks over the network while it checks, as it
/// says of itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkUse {
    /// The description is from before a check said this.
    #[default]
    NotSaid,
    /// Nobody. It goes by what the system has stored from earlier
    /// checks, and what is not stored counts as not known.
    Never,
    /// The computers that its list names for a publisher, about the
    /// certificates of that publisher's signers, and nobody else.
    ListedSigners,
    /// Whomever the system sees fit to ask, with the system's own
    /// fetcher.
    AsTheSystemSeesFit,
}

impl NetworkUse {
    /// Whether this is the word of a description that does not say.
    #[must_use]
    pub fn is_not_said(&self) -> bool {
        matches!(self, Self::NotSaid)
    }
}

/// What a [`TrustCheck`] may do by a name, beside the file that it is
/// handed open.
///
/// The file itself is never opened by its path for a check: a path is
/// gone through anew at every opening and can lead elsewhere by then.
/// But a check can have reasons to look beside a file, as for the
/// package that a file belongs to, and whether it may is the scan's to
/// say. The file's path is in here and nowhere else, so a check that is
/// to go by no name has none.
#[derive(Clone, Copy)]
pub enum ByName<'a> {
    /// By the file's path, with the program's own rights: the scan goes
    /// by paths itself, for whoever runs the program.
    AsItself(&'a Path),
    /// By the file's path, with rights that the scan was handed: those
    /// of whoever asked for it. Whatever the check opens, it opens
    /// [with them](crate::rights::with), and it does nothing else while
    /// it has them on: a check that opened a name with the program's
    /// own rights would be the program reading, for its caller, what
    /// the caller may not read.
    As(&'a Path, &'a dyn Rights),
    /// By no name at all: the scan was handed what is open and reads
    /// with the program's own rights, which can be more than those of
    /// the people who can write where it scans.
    Never,
}

impl<'a> ByName<'a> {
    /// The rights that the scan opens with, if they are not the
    /// program's own.
    #[must_use]
    pub fn rights(self) -> Option<&'a dyn Rights> {
        match self {
            Self::As(_, rights) => Some(rights),
            Self::AsItself(_) | Self::Never => None,
        }
    }

    /// The file's path, if the check may go by it.
    #[must_use]
    pub fn path(self) -> Option<&'a Path> {
        match self {
            Self::AsItself(path) | Self::As(path, _) => Some(path),
            Self::Never => None,
        }
    }
}

impl std::fmt::Debug for ByName<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AsItself(path) => formatter.debug_tuple("AsItself").field(path).finish(),
            Self::As(path, _) => formatter.debug_tuple("As").field(path).finish(),
            Self::Never => formatter.write_str("Never"),
        }
    }
}

/// Says whether a file comes from a publisher that is trusted.
///
/// The engine asks this about a scanned file, never about a file inside an
/// archive and never about bytes that were handed to it in memory. An
/// implementation is shared between worker threads.
pub trait TrustCheck: Send + Sync {
    /// Describes the check for the report.
    fn describe(&self) -> TrustCheckInfo;

    /// Checks the file that `open` is.
    ///
    /// `open` is the file as the scan read it, still open. The check
    /// reads the file through it, or through another opening that it
    /// makes from it: never by a path. The scan does not read through
    /// `open` again.
    ///
    /// `sha256` is the digest of the content that was scanned. The answer
    /// has to be about that content: an implementation that finds other
    /// content in the file now answers that the file is not trusted.
    ///
    /// `by_name` says what the check may do by a name besides, and with
    /// whose rights it opens. The check is not called with those rights
    /// on.
    fn check(&self, open: &File, sha256: &Sha256, by_name: ByName<'_>) -> TrustAnswer;

    /// [`check`](Self::check) for a scan that can be stopped, which is
    /// how a scan asks: `stopped` says whether the scan was cancelled.
    ///
    /// A check that can take long, because it waits for somebody's
    /// answer, looks at `stopped` and waits no longer once it says
    /// yes. What it answers then says that it was cut short, in a
    /// report that says of itself that the scan was cancelled. A check
    /// that never waits need not look, and gets this for nothing.
    fn check_while(
        &self,
        open: &File,
        sha256: &Sha256,
        by_name: ByName<'_>,
        stopped: &dyn Fn() -> bool,
    ) -> TrustAnswer {
        let _ = stopped;
        self.check(open, sha256, by_name)
    }
}
