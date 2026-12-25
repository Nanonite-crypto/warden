//! The scanner as Warden ships it.
//!
//! The engine walks folders, reads files and hands them to detectors. The
//! detectors live in crates of their own, and so does the check of who
//! signed a file. This crate puts them together, in one place, so that
//! every program that scans does it with the same layers in the same
//! order: the command line in its own process, and the service for its
//! callers.
//!
//! The order is the most certain first:
//!
//! 1. **Hashes.** The built-in signatures, and a signature database if one
//!    is named.
//! 2. **YARA rules.** The built-in rules, or a rule bundle if one is named.
//! 3. **Heuristics.** The structure of Windows executables.
//!
//! Behind them stands the trust check: before the match of a bundle's rule
//! is reported, the scanner looks at who signed the file.
//!
//! [`Layers`] says which of these run and with what, and [`scanner`]
//! builds the engine's [`Scanner`] from it.

use std::path::PathBuf;
use std::sync::Arc;

use warden_engine::{ArchiveOptions, HashDetector, ScanOptions, Scanner};
use warden_pe::PeDetector;
use warden_sigdb::{SigDb, SigDbError};
use warden_trust::package::ByPlace;
use warden_trust::{ListError, TrustList, Verifier};
use warden_yara::{BundleError, RuleBundle, YaraDetector};

/// Which detection layers run, and with what.
///
/// The default is everything that Warden has, with the signatures and
/// rules that are part of the program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layers {
    /// A signature database to use on top of the built-in signatures.
    pub sigdb: Option<PathBuf>,
    /// A rule bundle to use instead of only the built-in YARA rules.
    pub rules: Option<PathBuf>,
    /// Whether YARA rules run at all, the built-in ones included.
    pub yara: bool,
    /// Whether Windows executables are judged by their structure.
    pub heuristics: bool,
    /// Whether zip archives are unpacked and their members checked.
    pub archives: bool,
    /// Whether the scanner checks who signed a file before it reports the
    /// match of a rule from a bundle.
    pub trust: bool,
    /// Whether that check may use the network, which Windows does to ask
    /// whether a certificate was revoked. Without it a certificate that
    /// Windows has nothing stored about counts as not checked, and its
    /// file is not trusted.
    pub network: bool,
}

impl Default for Layers {
    fn default() -> Self {
        Self {
            sigdb: None,
            rules: None,
            yara: true,
            heuristics: true,
            archives: true,
            trust: true,
            network: true,
        }
    }
}

/// Why a scanner could not be built.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The signature database that was named cannot be used.
    #[error(transparent)]
    SigDb(#[from] SigDbError),
    /// The rule bundle that was named cannot be used.
    #[error(transparent)]
    Rules(#[from] BundleError),
    /// The rules that are part of the program do not compile. A test
    /// guards against it.
    #[error("the built-in YARA rules are broken")]
    BuiltinRules(#[source] BundleError),
    /// The trust list that is part of the program is not acceptable. A
    /// test guards against it.
    #[error("the built-in trust list is broken")]
    BuiltinTrustList(#[source] ListError),
}

/// Builds a scanner with the layers that `layers` asks for.
///
/// `threads` is the number of worker threads, zero for one per logical
/// CPU up to the engine's limit. `exclude` are paths to leave out.
///
/// # Errors
///
/// If a file that `layers` names cannot be read or is not what it should
/// be.
pub fn scanner(layers: &Layers, threads: usize, exclude: Vec<PathBuf>) -> Result<Scanner, Error> {
    build(layers, threads, exclude, None)
}

/// [`scanner`], whose check of who signed a file has a second way to a
/// file's package: `way`, which goes by where the open file is. A scan
/// that goes by no name, as one that a service runs with rights of its
/// own does, finds a file's package by it. Every other scan looks for
/// a package by the names above the file, as before, and does not ask
/// `way`.
///
/// Where `layers` has no check of who signed a file, nothing asks
/// `way`.
///
/// # Errors
///
/// As [`scanner`].
pub fn scanner_with_packages_by_place(
    layers: &Layers,
    threads: usize,
    exclude: Vec<PathBuf>,
    way: Arc<dyn ByPlace>,
) -> Result<Scanner, Error> {
    build(layers, threads, exclude, Some(way))
}

fn build(
    layers: &Layers,
    threads: usize,
    exclude: Vec<PathBuf>,
    way: Option<Arc<dyn ByPlace>>,
) -> Result<Scanner, Error> {
    let hash = match &layers.sigdb {
        Some(path) => HashDetector::with_database(Arc::new(SigDb::open(path)?)),
        None => HashDetector::new(),
    };
    let options = ScanOptions {
        threads,
        exclude,
        archives: ArchiveOptions {
            enabled: layers.archives,
            ..ArchiveOptions::default()
        },
        ..ScanOptions::default()
    };
    let mut builder = Scanner::builder().detector(hash).options(options);
    if layers.yara {
        let yara = match &layers.rules {
            Some(path) => YaraDetector::new(RuleBundle::open(path)?),
            None => YaraDetector::builtin().map_err(Error::BuiltinRules)?,
        };
        builder = builder.detector(yara);
    }
    if layers.heuristics {
        builder = builder.detector(PeDetector::new());
    }
    if layers.trust {
        let list = TrustList::builtin().map_err(Error::BuiltinTrustList)?;
        let options = warden_trust::Options {
            network: if layers.network {
                warden_trust::Network::AsWindowsSeesFit
            } else {
                warden_trust::Network::Never
            },
        };
        let verifier = Verifier::new(list, options);
        builder = builder.trust(match way {
            Some(way) => verifier.with_packages_by_place(way),
            None => verifier,
        });
    }
    Ok(builder.build())
}

/// The layers as options of a command line.
///
/// Every program that scans takes the same ones, with the same names and
/// the same words of help: `warden scan`, the benchmark, the check for
/// false positives, and the service when it runs in a terminal.
#[cfg(feature = "clap")]
#[derive(Debug, Clone, Default, clap::Args)]
pub struct LayerArgs {
    /// Signature database to use on top of the built-in signatures
    #[arg(long, value_name = "FILE", env = "WARDEN_SIGDB")]
    pub sigdb: Option<PathBuf>,

    /// Rule bundle to use instead of only the built-in YARA rules
    #[arg(long, value_name = "FILE", env = "WARDEN_RULES")]
    pub rules: Option<PathBuf>,

    /// Do not run YARA rules, not even the built-in ones
    #[arg(long)]
    pub no_yara: bool,

    /// Do not judge Windows executables by their structure
    #[arg(long)]
    pub no_heuristics: bool,

    /// Do not look inside zip archives
    #[arg(long)]
    pub no_archives: bool,

    /// Do not check who signed a file: report every match of a rule from
    /// the bundle, also in a file that a trusted publisher signed
    #[arg(long)]
    pub no_trust: bool,

    /// Do not use the network. A scan uses it for one thing: when it
    /// checks who signed a file, Windows may ask whether a certificate was
    /// revoked. Without the network a certificate that Windows has
    /// nothing stored about counts as not checked, and its file is not
    /// trusted
    #[arg(long)]
    pub offline: bool,
}

#[cfg(feature = "clap")]
impl From<&LayerArgs> for Layers {
    fn from(args: &LayerArgs) -> Self {
        Self {
            sigdb: args.sigdb.clone(),
            rules: args.rules.clone(),
            yara: !args.no_yara,
            heuristics: !args.no_heuristics,
            archives: !args.no_archives,
            trust: !args.no_trust,
            network: !args.offline,
        }
    }
}

#[cfg(test)]
mod tests {
    use warden_engine::{CancelToken, NoObserver};

    use super::*;

    fn detector_ids(scanner: &Scanner) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"nothing").unwrap();
        let report = scanner
            .scan(
                &[dir.path().to_path_buf()],
                &mut NoObserver,
                &CancelToken::new(),
            )
            .unwrap();
        report
            .detectors
            .iter()
            .map(|detector| detector.id.to_string())
            .collect()
    }

    #[test]
    fn the_default_is_every_layer_in_the_order_of_certainty() {
        let scanner = scanner(&Layers::default(), 1, Vec::new()).unwrap();
        assert_eq!(detector_ids(&scanner), ["hash", "yara", "heuristic"]);
    }

    #[test]
    fn a_layer_that_is_switched_off_is_not_in_the_scanner() {
        let layers = Layers {
            yara: false,
            heuristics: false,
            ..Layers::default()
        };
        let scanner = scanner(&layers, 1, Vec::new()).unwrap();
        assert_eq!(detector_ids(&scanner), ["hash"]);
    }

    #[test]
    fn a_database_that_is_not_there_is_an_error_that_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("none.wdb");
        let layers = Layers {
            sigdb: Some(missing.clone()),
            ..Layers::default()
        };
        let Err(error) = scanner(&layers, 1, Vec::new()) else {
            panic!("a scanner was built from a database that is not there");
        };
        assert!(matches!(error, Error::SigDb(_)));
        assert!(error.to_string().contains("none.wdb"), "{error}");
    }

    #[test]
    fn a_bundle_that_is_no_bundle_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.wrb");
        std::fs::write(&path, b"these are not rules").unwrap();
        let layers = Layers {
            rules: Some(path),
            ..Layers::default()
        };
        assert!(matches!(
            scanner(&layers, 1, Vec::new()),
            Err(Error::Rules(_))
        ));
    }

    #[cfg(feature = "clap")]
    #[test]
    fn the_options_of_a_command_line_say_what_is_left_out() {
        let args = LayerArgs {
            no_yara: true,
            offline: true,
            ..LayerArgs::default()
        };
        let layers = Layers::from(&args);
        assert!(!layers.yara);
        assert!(!layers.network);
        assert!(layers.heuristics && layers.archives && layers.trust);
        assert_eq!(Layers::from(&LayerArgs::default()), Layers::default());
    }
}
