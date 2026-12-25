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
//! builds the engine's [`Scanner`] from it. A program that keeps one
//! scanner and wants a second way to ask about a signature beside it
//! gets the check alone from [`trust_check`], and gives it to a sibling
//! of its scanner.

use std::path::PathBuf;
use std::sync::Arc;

use warden_engine::{ArchiveOptions, HashDetector, ScanOptions, Scanner};
use warden_pe::PeDetector;
use warden_sigdb::{SigDb, SigDbError};
pub use warden_trust::Network;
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
    /// How that check may use the network to learn whether a certificate
    /// was revoked. Where nobody is asked, a certificate that Windows
    /// has nothing stored about counts as not checked, and its file is
    /// not trusted.
    pub network: Network,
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
            network: Network::AsWindowsSeesFit,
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
        builder = builder.trust(trust_check(layers.network, way)?);
    }
    Ok(builder.build())
}

/// The check of who signed a file as a [`scanner`] has it, by itself:
/// with the trust list that is part of the program, using the network
/// as `network` says, and with `way` to a file's package for a scan
/// that goes by no name, if there is one.
///
/// It is for a program that keeps one scanner for a long time and
/// lets each scan ask about a signature in one of two ways: the second
/// way is this check on a sibling of the scanner
/// ([`Scanner::with_trust`]), which shares the detectors, so that no
/// rule is read twice.
///
/// # Errors
///
/// If the trust list that is part of the program is not acceptable,
/// which a test guards against.
pub fn trust_check(network: Network, way: Option<Arc<dyn ByPlace>>) -> Result<Verifier, Error> {
    let list = TrustList::builtin().map_err(Error::BuiltinTrustList)?;
    let verifier = Verifier::new(list, warden_trust::Options { network });
    Ok(match way {
        Some(way) => verifier.with_packages_by_place(way),
        None => verifier,
    })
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
            // A command line names two of the three ways. The third,
            // which asks about listed signers alone, is for a program
            // that runs as the system: see `trust_check`.
            network: if args.offline {
                Network::Never
            } else {
                Network::AsWindowsSeesFit
            },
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
        assert_eq!(layers.network, Network::Never);
        assert!(layers.heuristics && layers.archives && layers.trust);
        assert_eq!(Layers::from(&LayerArgs::default()), Layers::default());
        assert_eq!(Layers::default().network, Network::AsWindowsSeesFit);
    }

    /// The report of a scan says whom its check asks, by the layers
    /// that the scanner was built from.
    #[test]
    fn a_scanner_says_how_its_check_uses_the_network() {
        use warden_engine::NetworkUse;

        for (network, says) in [
            (Network::Never, NetworkUse::Never),
            (Network::AboutListed, NetworkUse::ListedSigners),
            (Network::AsWindowsSeesFit, NetworkUse::AsTheSystemSeesFit),
        ] {
            let layers = Layers {
                network,
                ..Layers::default()
            };
            let scanner = scanner(&layers, 1, Vec::new()).unwrap();
            assert_eq!(scanner.trust_check().unwrap().network, says);
        }
        let none = Layers {
            trust: false,
            ..Layers::default()
        };
        assert!(
            scanner(&none, 1, Vec::new())
                .unwrap()
                .trust_check()
                .is_none()
        );
    }

    /// The second way of a program that keeps one scanner: the check by
    /// itself, on a sibling of the scanner. The sibling has the
    /// scanner's detectors, and the trust list is the same one.
    #[test]
    fn the_check_alone_goes_on_a_sibling_of_a_scanner() {
        use warden_engine::NetworkUse;

        let layers = Layers {
            network: Network::Never,
            ..Layers::default()
        };
        let first = scanner(&layers, 1, Vec::new()).unwrap();
        let second = first.with_trust(trust_check(Network::AboutListed, None).unwrap());
        assert_eq!(detector_ids(&second), detector_ids(&first));
        let (one, other) = (first.trust_check().unwrap(), second.trust_check().unwrap());
        assert_eq!(one.network, NetworkUse::Never);
        assert_eq!(other.network, NetworkUse::ListedSigners);
        assert_eq!(one.trust_list, other.trust_list);
        assert_eq!(one.publishers, other.publishers);
        assert_eq!(one.available, other.available);
    }
}
