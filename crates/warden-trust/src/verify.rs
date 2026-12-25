//! The check: the three routes in order, and the list.
//!
//! The routes differ in what part of a file their hash covers, and the
//! order and the conditions below follow from that.
//!
//! - **The package route** hashes every byte of the file, so it needs no
//!   precaution: either the file is what the package's block map says or
//!   it is not. The three files that describe a package are not in the
//!   block map; the signature names each of them by its own digest. The
//!   signature file itself is the one file of a package that nothing
//!   covers.
//! - **The embedded route** cannot cover the table that holds the
//!   signature. It is tried for executables only, where
//!   [`sigarea`] can look through that table, and it counts only when the
//!   table holds one signature and nothing else.
//! - **The catalogue route** uses the same hash as the embedded route, so
//!   it leaves the same table uncovered. It is tried only for an
//!   executable that has no such table.
//!
//! A file that is no executable can therefore be trusted only as part of a
//! package. That leaves out signed scripts and installers; for those,
//! Warden could not say what a signature leaves uncovered.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sha2::{Digest, Sha256};
use warden_engine::rights;
use warden_engine::{ByName, Rights};

use crate::asking::{Asked, Asking, Outcome};
use crate::list::{Anchor, TrustList};
use crate::package::{self, BlockMap, ByPlace, PackageDigests, PackageFiles, Reached, Sought};
use crate::sigarea::{self, SignatureArea};
use crate::signature::{
    Certificate, Examination, Found, Origin, Reason, Revocation, Route, RouteReport, Signer, Trust,
    hex,
};

/// How many packages are remembered. A survey goes through a package file
/// by file, and reading its block map once is enough.
const PACKAGES_REMEMBERED: usize = 16;

/// What the package route says in a check that may go by no name and
/// was given no other way to a package: a file's package is found by
/// the names of the folders above it.
const NO_PACKAGE_BY_NO_NAME: &str = "a package was not looked for: this scan goes by no name, and a file's package is found by names";

/// What Windows is asked. Everything else in the check is arithmetic and
/// the same on every system, which is what lets it be tested anywhere.
pub(crate) trait Os: Send + Sync {
    /// Whether signatures can be checked at all on this system.
    fn available(&self) -> bool {
        true
    }

    /// The file that `open` is, opened once more for a check: from the
    /// open file itself and by no name, so that it is that file whatever
    /// its path leads to by now. Others may read it meanwhile and do
    /// nothing else, so it stays as it is while the check lasts. A
    /// program that holds the file is not waited for.
    ///
    /// # Errors
    ///
    /// If somebody has the file open to write to it or to remove it, if
    /// a program holds it back, or if the system refuses.
    fn once_more(&self, open: &File) -> io::Result<File>;

    /// Asks about the signature inside an executable. `file` is open and
    /// cannot change. Windows is told no path: nothing that a caller
    /// wrote reaches it.
    fn embedded(&self, file: &File) -> Found;

    /// Looks the file up in the catalogues of Windows and asks about the
    /// signature of a catalogue that lists it.
    fn catalog(&self, file: &File) -> Found;

    /// Asks about the signature of a package, given the bytes of the
    /// package's signature file.
    fn package_signature(&self, signature_file: &[u8]) -> Found;

    /// Finds out whether a certificate is on the list of revoked
    /// certificates that its issuer keeps: fetches the list where the
    /// certificate says it is, over the network, and has the system
    /// judge it. `stopped` says whether the scan that the question is
    /// for was stopped: a question that is out then is given up, and
    /// comes back as [`Asked::Stopped`].
    ///
    /// Only a check that goes [by listed signers](Network::AboutListed)
    /// calls this, and by [the rules](crate::asking) for when.
    fn revoked(&self, question: &Question<'_>, stopped: &dyn Fn() -> bool) -> Asked {
        let _ = (question, stopped);
        Asked::NoAnswer("no list can be judged on this system".to_owned())
    }
}

/// One question to an authority: whether a certificate was revoked.
pub(crate) struct Question<'a> {
    /// The certificate that is asked about.
    pub certificate: &'a Certificate,
    /// The certificate above it in the chain: its issuer's.
    pub issuer: &'a Certificate,
    /// The computers that may be asked, as the publisher's entry on the
    /// trust list names them. Never empty.
    pub computers: &'a [String],
    /// How long the question may take, for all of the certificate's
    /// addresses together.
    pub limit: Duration,
}

/// How a check may use the network to learn whether a certificate was
/// revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Network {
    /// Not at all. Only what Windows has stored from earlier checks is
    /// used, and a certificate that is not in that store counts as
    /// unknown.
    Never,
    /// About the certificates of a listed signer's chain, and nothing
    /// else, and not through Windows. Windows is asked about a
    /// signature with what it has stored. Where that finds a signature
    /// of a publisher on the trust list to hold, and cannot say whether
    /// a certificate of its chain was revoked, the check fetches the
    /// list of revoked certificates that the issuer of each certificate
    /// keeps, with a request of its own that follows nothing and logs
    /// in nowhere, at a computer that the trust list names for the
    /// publisher, and Windows says whether the certificate is on that
    /// list. A file brings no address of its own choosing into this: a
    /// certificate of anybody's making is that of no listed signer.
    ///
    /// A certificate that is on the list which the check fetched is
    /// revoked for it, whenever the signature was made. Windows itself
    /// lets a signature stand that is older than the revocation, and
    /// where Windows has the list stored and says so, nobody is asked
    /// and that stands.
    AboutListed,
    /// As Windows sees fit, with its own fetcher, in the program's own
    /// process: about the signer's chain, about the chain of a
    /// signature's time stamp, and about what else it finds to ask, at
    /// whatever address it is sent to.
    #[default]
    AsWindowsSeesFit,
}

/// How a check is to go about its work.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    /// How far the network may be used to learn whether a certificate
    /// was revoked.
    pub network: Network,
}

/// What a check carries through its routes: its scan's word for
/// "stopped", and what came of asking an authority, route by route.
struct Carried<'a> {
    stopped: &'a dyn Fn() -> bool,
    /// Whether the lists of a signer's chain may be asked for.
    lists: bool,
    said: RefCell<Vec<(Route, String)>>,
}

impl<'a> Carried<'a> {
    fn by(stopped: &'a dyn Fn() -> bool) -> Self {
        Self {
            stopped,
            lists: true,
            said: RefCell::new(Vec::new()),
        }
    }

    /// The same, for a check that goes by what Windows says alone.
    fn asking_for_no_list(mut self) -> Self {
        self.lists = false;
        self
    }

    fn say(&self, route: Route, what: String) {
        self.said.borrow_mut().push((route, what));
    }
}

/// A check that no scan stops.
fn never_stopped() -> bool {
    false
}

/// What is remembered about one package's folder.
enum Package {
    /// Its signature holds, and this is what it signs: the digests of the
    /// files that describe the package, and through one of them the block
    /// map.
    Signed {
        signer: Signer,
        digests: PackageDigests,
        block_map: BlockMap,
    },
    /// It vouches for nothing, and this is what to say about it.
    Unusable(Found),
}

/// Checks who signed a file and whether that publisher is on a trust
/// list.
pub struct Verifier {
    list: TrustList,
    os: Box<dyn Os>,
    packages: Mutex<HashMap<PathBuf, Arc<Package>>>,
    /// The way to a file's package for a check that may go by no name,
    /// if the program has one.
    by_place: Option<Arc<dyn ByPlace>>,
    /// What the check has asked of authorities, if it goes
    /// [by listed signers](Network::AboutListed).
    asking: Option<Asking>,
    /// How the check may use the network: what it says of itself in a
    /// report.
    network: Network,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Verifier")
            .field("publishers", &self.list.len())
            .field("available", &self.os.available())
            .field("packages_by_place", &self.by_place.is_some())
            .field("network", &self.network)
            .field("asking", &self.asking)
            .finish()
    }
}

impl Verifier {
    /// Creates a verifier for this system that trusts the publishers on
    /// `list`.
    #[must_use]
    pub fn new(list: TrustList, options: Options) -> Self {
        let network = options.network;
        let asking = (network == Network::AboutListed).then(Asking::new);
        let mut verifier = Self::with_os(list, crate::system(options));
        verifier.asking = asking;
        verifier.network = network;
        verifier
    }

    /// A verifier that asks `os` in the place of the system. What `os`
    /// does with the network is its own affair: this verifier says of
    /// itself that it asks nobody, unless it is made to
    /// [ask about listed signers](Self::asking_about_listed).
    pub(crate) fn with_os(list: TrustList, os: Box<dyn Os>) -> Self {
        Self {
            list,
            os,
            packages: Mutex::new(HashMap::new()),
            by_place: None,
            asking: None,
            network: Network::Never,
        }
    }

    /// The same verifier, which goes
    /// [by listed signers](Network::AboutListed) and keeps what it asked
    /// in `asking`.
    #[cfg(test)]
    pub(crate) fn asking_about_listed(mut self, asking: Asking) -> Self {
        self.asking = Some(asking);
        self.network = Network::AboutListed;
        self
    }

    /// How this check may use the network.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// Gives the check a way to a file's package for a scan that goes
    /// by no name: by where the open file is, as `way` finds it. See
    /// [`ByPlace`] for what such a way has to keep to.
    ///
    /// Without one, a check that may go by no name looks for no package
    /// and says so. With one, it asks `way` and nobody else: a check
    /// that may go by a name goes by the name, as before.
    #[must_use]
    pub fn with_packages_by_place(mut self, way: Arc<dyn ByPlace>) -> Self {
        self.by_place = Some(way);
        self
    }

    /// The trust list in use.
    #[must_use]
    pub fn list(&self) -> &TrustList {
        &self.list
    }

    /// Whether signatures can be checked on this system. Where they
    /// cannot, every file is [not trusted](Trust::NotTrusted).
    #[must_use]
    pub fn available(&self) -> bool {
        self.os.available()
    }

    /// Checks the file at `path` and stops at the first route that makes
    /// it trusted: [`examine`](Self::examine), for the answer alone.
    ///
    /// `scanned` is the SHA-256 the file had when it was scanned. If the
    /// file has another one now, it is not trusted: the answer would be
    /// about other bytes than the finding it is asked for.
    #[must_use]
    pub fn trust(&self, path: &Path, scanned: Option<&[u8; 32]>) -> Trust {
        self.examine(path, scanned, false).trust
    }

    /// Checks the file at `path` and reports what each route found.
    /// With `every_route`, a route is tried even when an earlier one
    /// has already made the file trusted.
    ///
    /// This is the check for somebody who names a file: it opens the
    /// file by its path, with the program's own rights, and looks for
    /// the file's package by that path. A scan does not come this way.
    /// It has the file open and was not necessarily asked for by
    /// whoever's rights the program has: see
    /// [`examine_open`](Self::examine_open).
    #[must_use]
    pub fn examine(
        &self,
        path: &Path,
        scanned: Option<&[u8; 32]>,
        every_route: bool,
    ) -> Examination {
        self.examine_path(path, scanned, every_route, Carried::by(&never_stopped))
    }

    fn examine_path(
        &self,
        path: &Path,
        scanned: Option<&[u8; 32]>,
        every_route: bool,
        carried: Carried<'_>,
    ) -> Examination {
        if !self.os.available() {
            return refused(
                None,
                Reason::Unavailable,
                "signatures can only be checked on Windows".to_owned(),
            );
        }
        match open_for_check(path) {
            Ok(file) => self.examine_held(
                file,
                scanned,
                every_route,
                ByName::AsItself(path),
                None,
                carried,
            ),
            Err(error) => refused(
                None,
                Reason::NotChecked,
                format!(
                    "the file cannot be opened in a way that keeps it from changing during the check: {error}"
                ),
            ),
        }
    }

    /// Checks a file that is open, as a scan has it: the scan read the
    /// file through `open`, and the check is to be about that file and
    /// no other. So nothing is opened by a path here. The system opens
    /// the same file once more, from the open file and by no name, in
    /// a way that keeps it from changing while the check lasts, and
    /// the check reads through that.
    ///
    /// `by_name` says what else the check may do by a name, which is to
    /// look for the file's package, and with whose rights. With rights
    /// that a scan was handed, those of whoever asked for it, they are
    /// on for everything that is opened here: for the second opening of
    /// the file, for the search for its package's folder, and for the
    /// two files that describe the package. Windows is asked with the
    /// program's own, about the file as it was opened and about bytes
    /// that were read. And what a package is worth is not remembered
    /// from one such check to the next: what one caller's rights opened
    /// is not handed to another.
    ///
    /// A check that may go by no name looks for the file's package by
    /// where the open file is, if the verifier was given
    /// [a way to](Self::with_packages_by_place). The two files that
    /// describe the package are then handed over open, and are read
    /// with the program's own rights, which are the scan's. Without
    /// such a way it does not look for a package, and says so where
    /// nothing else vouches for the file.
    #[must_use]
    pub fn examine_open(
        &self,
        open: &File,
        scanned: Option<&[u8; 32]>,
        every_route: bool,
        by_name: ByName<'_>,
    ) -> Examination {
        self.examine_open_while(open, scanned, every_route, by_name, &never_stopped)
    }

    /// [`examine_open`](Self::examine_open) for a scan that can be
    /// stopped: `stopped` says whether it was. A check that goes
    /// [by listed signers](Network::AboutListed) can wait for an
    /// authority's answer, and does not wait on when its scan is
    /// stopped. Nothing else in a check takes long.
    #[must_use]
    pub fn examine_open_while(
        &self,
        open: &File,
        scanned: Option<&[u8; 32]>,
        every_route: bool,
        by_name: ByName<'_>,
        stopped: &dyn Fn() -> bool,
    ) -> Examination {
        if !self.os.available() {
            return refused(
                None,
                Reason::Unavailable,
                "signatures can only be checked on Windows".to_owned(),
            );
        }
        // With the rights of the scan: the system asks who is asking
        // when a file is opened, also when it is opened from itself.
        let opened = match rights::with(by_name.rights(), || self.os.once_more(open)) {
            Ok(opened) => opened,
            Err(error) => {
                return refused(
                    None,
                    Reason::NotChecked,
                    format!(
                        "the file was not opened once more: {}",
                        package::not_taken_on(&error)
                    ),
                );
            }
        };
        match opened {
            Ok(file) => self.examine_held(
                file,
                scanned,
                every_route,
                by_name,
                Some(open),
                Carried::by(stopped),
            ),
            Err(error) => refused(
                None,
                Reason::NotChecked,
                format!(
                    "the file cannot be opened once more in a way that keeps it from changing during the check: {error}"
                ),
            ),
        }
    }

    /// The check itself, of a file that is open in a way that keeps it
    /// from changing: the comparison with what was scanned, and the
    /// routes.
    ///
    /// `as_scanned` is the same file as a scan handed it over, where
    /// one did. The way to a package by where a file is, is asked about
    /// that opening: it is the one that the scan itself asks where it
    /// is, for the folders that it leaves out.
    fn examine_held(
        &self,
        mut file: File,
        scanned: Option<&[u8; 32]>,
        every_route: bool,
        by_name: ByName<'_>,
        as_scanned: Option<&File>,
        carried: Carried<'_>,
    ) -> Examination {
        let rights = by_name.rights();
        let unreadable = |error: io::Error| {
            refused(
                None,
                Reason::NotChecked,
                format!("the file cannot be read: {error}"),
            )
        };
        let sha256 = match sha256_of(&mut file) {
            Ok(sha256) => sha256,
            Err(error) => return unreadable(error),
        };
        let sha256_text = hex(&sha256);
        if scanned.is_some_and(|scanned| *scanned != sha256) {
            return refused(
                Some(sha256_text),
                Reason::Changed,
                "the file has changed since it was scanned".to_owned(),
            );
        }
        let area = match sigarea::inspect(&mut file) {
            Ok(area) => area,
            Err(error) => return unreadable(error),
        };

        let mut routes: Vec<RouteReport> = Vec::with_capacity(3);
        let mut trusted: Option<Trust> = None;
        for route in Route::ALL {
            if trusted.is_some() && !every_route {
                break;
            }
            let found = match route {
                Route::Embedded => match &area {
                    SignatureArea::NotExecutable => Found::NotApplicable {
                        why: "the file is no Windows executable, and a signature inside a file is only looked for in those".to_owned(),
                    },
                    SignatureArea::NoTable => Found::Nothing,
                    SignatureArea::Untidy(why) => Found::Invalid {
                        why: format!("{why}, so what the file carries as a signature does not count"),
                    },
                    SignatureArea::Tidy => {
                        self.settled(route, &carried, self.os.embedded(&file))
                    }
                },
                Route::WindowsCatalog => match &area {
                    SignatureArea::NoTable => {
                        self.settled(route, &carried, self.os.catalog(&file))
                    }
                    SignatureArea::NotExecutable => Found::NotApplicable {
                        why: "the file is no Windows executable, and only those are looked up in the catalogues".to_owned(),
                    },
                    SignatureArea::Tidy | SignatureArea::Untidy(_) => Found::NotApplicable {
                        why: "the file has a signature table, which the hash in a catalogue does not cover".to_owned(),
                    },
                },
                // Where the package's folder is, is asked of the system
                // by name, so with the rights of whoever this is for. A
                // check that may go by no name asks by where the open
                // file is, if the program has a way to, and not at all
                // otherwise.
                Route::Package => match by_name.path() {
                    None => match (&self.by_place, as_scanned) {
                        (Some(way), Some(open)) => {
                            self.by_where_it_is(way.as_ref(), open, &mut file, &sha256, &carried)
                        }
                        _ => Found::NotApplicable {
                            why: NO_PACKAGE_BY_NO_NAME.to_owned(),
                        },
                    },
                    Some(path) => match rights::with(rights, || package::locate(path)) {
                        Ok(Some((folder, name))) => {
                            self.in_package(&folder, &name, &mut file, &sha256, rights, &carried)
                        }
                        Ok(None) => Found::Nothing,
                        Err(error) => Found::Failed {
                            why: format!(
                                "the file's package was not looked for: {}",
                                package::not_taken_on(&error)
                            ),
                        },
                    },
                },
            };
            if trusted.is_none()
                && let Found::Valid { signer, .. } = &found
                && signer.revocation == Revocation::Checked
                && let Some(publisher) = self.list.publisher_of(signer)
            {
                trusted = Some(Trust::Trusted {
                    publisher: publisher.name.clone(),
                    route,
                });
            }
            routes.push(RouteReport { route, found });
        }

        let trust = trusted.unwrap_or_else(|| self.why_not(&area, &routes, &carried.said.borrow()));
        Examination {
            sha256: Some(sha256_text),
            executable: Some(area != SignatureArea::NotExecutable),
            routes,
            trust,
        }
    }

    /// Checks one file by every route and says whether it is part of the
    /// operating system: whether a signature holds for it that was made by
    /// a publisher the trust list marks so.
    ///
    /// This is another question than [`trust`](Self::trust), and it is
    /// answered more readily. Trust lets a finding go, so it asks for a
    /// chain whose certificates were looked up. This keeps a file from
    /// being taken away, where the mistake to avoid is the other one: a
    /// signature of the system counts whether or not its certificates
    /// could be looked up, and where Windows could not be asked at all the
    /// answer is [`Origin::Unknown`] and not "no".
    ///
    /// So no list of revoked certificates is asked for here, whichever
    /// way the check uses [the network](Network): the answer would not
    /// turn on it, and a list that names a certificate of Windows'
    /// chain is not to take the protection off the files of Windows.
    /// The examination that comes back is what Windows said, and no
    /// more.
    #[must_use]
    pub fn origin(&self, path: &Path) -> (Examination, Origin) {
        let examination = self.examine_path(
            path,
            None,
            true,
            Carried::by(&never_stopped).asking_for_no_list(),
        );
        let origin = self.origin_in(&examination);
        (examination, origin)
    }

    /// Reads the answer to [`origin`](Self::origin) off an examination
    /// that tried every route.
    fn origin_in(&self, examination: &Examination) -> Origin {
        let mut failed = None;
        for report in &examination.routes {
            match &report.found {
                Found::Valid { signer, .. } => {
                    if let Some(publisher) = self
                        .list
                        .publisher_of(signer)
                        .filter(|publisher| publisher.operating_system)
                    {
                        return Origin::OperatingSystem {
                            publisher: publisher.name.clone(),
                            route: report.route,
                            revocation: signer.revocation,
                        };
                    }
                }
                Found::Failed { why } => {
                    failed.get_or_insert(why);
                }
                Found::Nothing | Found::Invalid { .. } | Found::NotApplicable { .. } => {}
            }
        }
        if let Some(why) = failed {
            return Origin::Unknown { why: why.clone() };
        }
        match &examination.trust {
            Trust::NotTrusted {
                reason: Reason::Unavailable,
                ..
            } => Origin::Unavailable,
            // The file could not be opened or read, so no route was tried.
            Trust::NotTrusted {
                reason: Reason::NotChecked | Reason::Changed,
                detail,
            } if examination.routes.is_empty() => Origin::Unknown {
                why: detail.clone(),
            },
            Trust::Trusted { .. } | Trust::NotTrusted { .. } => Origin::Elsewhere,
        }
    }

    /// What a route finds: what Windows says, and for a check that
    /// goes [by listed signers](Network::AboutListed), what the lists
    /// of the signer's chain add to it.
    ///
    /// `found` is Windows' answer about the route, with what Windows
    /// has stored: about the signature in the file, about the file's
    /// hash in a catalogue, or about the signature of a package that
    /// vouches for the file. If it is a signature of a listed publisher
    /// that Windows calls good, of which Windows cannot say whether a
    /// certificate was revoked, every certificate of the signer's chain
    /// below the root is asked about, as [the rules](crate::asking)
    /// allow. A signature that Windows turned down for not knowing is
    /// not asked about: the first of the two answers is missing then.
    ///
    /// The answer is put together from two that are Windows': the
    /// signature holds, and none of those certificates is on its
    /// issuer's list now. One that is on its list makes the signature
    /// one that does not hold, and one that nothing is known of leaves
    /// the answer as it was.
    ///
    /// The two are about the same certificates. The chain is the one
    /// that Windows built for this signature and found to hold, and a
    /// certificate's issuer is the certificate after it in that chain
    /// and nothing else: Windows, handed a list, does not ask whether
    /// the key of the issuer that it is handed signed the certificate
    /// (`docs/TESTING.md`, "What Windows asks about a certificate,
    /// tried").
    ///
    /// Whether a file is [part of the operating system](Self::origin)
    /// is found out without any of this.
    fn settled(&self, route: Route, carried: &Carried<'_>, found: Found) -> Found {
        let Some(asking) = self.asking.as_ref().filter(|_| carried.lists) else {
            return found;
        };
        let Found::Valid { mut signer, place } = found else {
            return found;
        };
        let asked = match self.list.publisher_of(&signer) {
            Some(publisher) if signer.revocation == Revocation::Unknown => {
                if !signer.accepted {
                    // The first of the two answers is missing: Windows
                    // did not call this signature good. It may have
                    // missed more than the lists of the signer's chain
                    // can tell, the time stamp's certificates for one.
                    Outcome::Stays(
                        "nobody was asked, because Windows itself turned the signature down for not knowing that, as this computer is set to, and the check does not overrule it"
                            .to_owned(),
                    )
                } else if publisher.revocation_hosts.is_empty() {
                    Outcome::Stays(
                        "nobody was asked, because the trust list names no computer that may be asked about this publisher's certificates"
                            .to_owned(),
                    )
                } else {
                    asking.about(
                        &signer.chain,
                        carried.stopped,
                        &|certificate, issuer, left| {
                            self.os.revoked(
                                &Question {
                                    certificate,
                                    issuer,
                                    computers: &publisher.revocation_hosts,
                                    limit: left,
                                },
                                carried.stopped,
                            )
                        },
                    )
                }
            }
            // Not a listed publisher's, or known to Windows already:
            // nobody is asked.
            _ => return Found::Valid { signer, place },
        };
        match asked {
            // Asking's word for all of them, which nothing else can
            // give.
            Outcome::NotRevoked(_every_one) => {
                signer.revocation = Revocation::Checked;
                Found::Valid { signer, place }
            }
            Outcome::Revoked(whose) => Found::Invalid {
                why: format!(
                    "the certificate of {whose} in the signer's chain is on its issuer's list of revoked certificates now; whether it was when the file was signed is not asked"
                ),
            },
            Outcome::Stays(why) => {
                carried.say(route, why);
                Found::Valid { signer, place }
            }
        }
    }

    /// Says why no route made the file trusted, by the route that came
    /// closest.
    fn why_not(
        &self,
        area: &SignatureArea,
        routes: &[RouteReport],
        said: &[(Route, String)],
    ) -> Trust {
        let signed = routes.iter().filter_map(|report| match &report.found {
            Found::Valid { signer, .. } => Some((report.route, signer)),
            _ => None,
        });
        let mut not_listed = None;
        for (route, signer) in signed {
            if self.list.publisher_of(signer).is_some() {
                // On the list, so what kept it from counting is
                // revocation. A check that asks authorities says what
                // came of that.
                let asked = said
                    .iter()
                    .rev()
                    .find(|(of, _)| *of == route)
                    .map(|(_, what)| format!(": {what}"))
                    .unwrap_or_default();
                return Trust::NotTrusted {
                    reason: Reason::RevocationUnknown,
                    detail: format!(
                        "signed for {}, which is on the trust list, but it could not be found out whether a certificate of the chain was revoked{asked}",
                        signer.common_name
                    ),
                };
            }
            not_listed.get_or_insert((route, signer));
        }
        if let Some((route, signer)) = not_listed {
            // The names of a listed publisher without that publisher's
            // chain: anyone who runs a certificate authority can issue
            // such a certificate, so it counts as somebody else's. The
            // explanation says so, because "not on the list" would read
            // as a mistake next to a name that is on it.
            let why = match self.list.namesake_of(signer) {
                Some(namesake) => format!(
                    "the trust list has a publisher with these names, but only with a chain that {}, which this signature does not have",
                    match namesake.anchor {
                        Anchor::MicrosoftRoot => "ends in one of Microsoft's own root certificates",
                        Anchor::Certificate(_) => "holds the certificate the list names",
                    }
                ),
                None => "that publisher is not on the trust list".to_owned(),
            };
            return Trust::NotTrusted {
                reason: Reason::NotListed,
                detail: format!(
                    "signed for {}, found in {}; {why}",
                    name_of(signer),
                    route.in_words()
                ),
            };
        }
        let first = |wanted: fn(&Found) -> Option<&String>| {
            routes.iter().find_map(|report| wanted(&report.found))
        };
        if let Some(why) = first(|found| match found {
            Found::Invalid { why } => Some(why),
            _ => None,
        }) {
            return Trust::NotTrusted {
                reason: Reason::Invalid,
                detail: why.clone(),
            };
        }
        if let Some(why) = first(|found| match found {
            Found::Failed { why } => Some(why),
            _ => None,
        }) {
            return Trust::NotTrusted {
                reason: Reason::NotChecked,
                detail: why.clone(),
            };
        }
        // Whether a package was looked for: a check that may go by no
        // name does not, and "not in a package" would say more than
        // was found out.
        let no_package_looked_for = routes.iter().any(|report| {
            report.route == Route::Package
                && matches!(&report.found, Found::NotApplicable { why } if why == NO_PACKAGE_BY_NO_NAME)
        });
        let detail = match (*area == SignatureArea::NotExecutable, no_package_looked_for) {
            (true, false) => {
                "the file is no Windows executable and no package vouches for it; signatures of other files are not looked for"
            }
            (true, true) => {
                "the file is no Windows executable, and a package was not looked for, because this scan goes by no name; signatures of other files are not looked for"
            }
            (false, false) => {
                "no signature was found: not in the file, not in a catalogue of Windows, and not in a package"
            }
            (false, true) => {
                "no signature was found in the file or in a catalogue of Windows; a package was not looked for, because this scan goes by no name"
            }
        };
        Trust::NotTrusted {
            reason: Reason::NoSignature,
            detail: detail.to_owned(),
        }
    }

    /// The package route for a file in a package's folder. `sha256` is
    /// the digest of the whole file.
    fn in_package(
        &self,
        folder: &Path,
        name: &str,
        file: &mut File,
        sha256: &[u8; 32],
        rights: Option<&dyn Rights>,
        carried: &Carried<'_>,
    ) -> Found {
        let package = match rights {
            // Read afresh, with the rights at hand, and not kept: what
            // is remembered was opened with somebody's rights, and those
            // are not everybody's.
            Some(_) => Arc::new(self.read_package(folder, rights)),
            None => self.package(folder),
        };
        // The folder as it is written for people: the file was found
        // by the form of its path that a scan walks by.
        let found = Self::vouched(&package, name, file, sha256, || {
            warden_path::shown(folder).display().to_string()
        });
        self.settled(Route::Package, carried, found)
    }

    /// The package route for a file that is open, in a check that may
    /// go by no name: the package is the one that `way` comes to by
    /// where the file is. `open` is the file as the scan handed it
    /// over, which is what the way is asked about, and `file` the same
    /// file as the check holds it, whose bytes are compared.
    ///
    /// What the package is worth is read anew for every file and not
    /// remembered. A package is remembered by its folder's name on the
    /// other way, and here nothing is known by a name.
    fn by_where_it_is(
        &self,
        way: &dyn ByPlace,
        open: &File,
        file: &mut File,
        sha256: &[u8; 32],
        carried: &Carried<'_>,
    ) -> Found {
        match way.package_of(open) {
            Sought::NoPackage => Found::Nothing,
            Sought::Ended(why) => Found::Failed {
                why: format!(
                    "the search for the file's package ended before it came to one: {why}"
                ),
            },
            Sought::Package(Reached {
                signature,
                block_map,
                name,
                place,
            }) => {
                let package = match PackageFiles::read_open(signature, block_map) {
                    Ok(files) => self.worth(&files),
                    Err(error) => Package::Unusable(Found::Invalid {
                        why: error.to_string(),
                    }),
                };
                let found = Self::vouched(&package, &name, file, sha256, || place.clone());
                self.settled(Route::Package, carried, found)
            }
        }
    }

    /// Whether `package` vouches for the file that is called `name` in
    /// it. `sha256` is the digest of the whole file, and `place` says
    /// where the package is, for a person.
    fn vouched(
        package: &Package,
        name: &str,
        file: &mut File,
        sha256: &[u8; 32],
        place: impl Fn() -> String,
    ) -> Found {
        let (signer, digests, block_map) = match package {
            Package::Unusable(found) => return found.clone(),
            Package::Signed {
                signer,
                digests,
                block_map,
            } => (signer, digests, block_map),
        };
        let vouched_for = || Found::Valid {
            signer: signer.clone(),
            place: Some(place()),
        };
        // One of the files that describe the package: the signature names
        // it whole.
        if let Some(signed) = digests.of_whole_file(name) {
            return if signed == *sha256 {
                vouched_for()
            } else {
                Found::Invalid {
                    why: "the file is not the one that the signature of its package names"
                        .to_owned(),
                }
            };
        }
        if name.eq_ignore_ascii_case(package::SIGNATURE_FILE) {
            return Found::Invalid {
                why: "this is the signature file of a package, and a signature does not cover \
                      itself"
                    .to_owned(),
            };
        }
        let Some(entry) = block_map.file(name) else {
            return Found::Invalid {
                why: "the block map of the file's package does not list the file".to_owned(),
            };
        };
        let matches = file
            .seek(SeekFrom::Start(0))
            .and_then(|_| entry.matches(file));
        match matches {
            Ok(true) => vouched_for(),
            Ok(false) => Found::Invalid {
                why: "the file is not the one that the block map of its package describes"
                    .to_owned(),
            },
            Err(error) => Found::Invalid {
                why: format!(
                    "the file could not be compared with the block map of its package: {error}"
                ),
            },
        }
    }

    /// What a package's folder is worth, looked up once and remembered:
    /// what Windows says of its signature with what Windows has stored,
    /// and which files it describes. What the lists of the signer's
    /// chain say is no part of this. That is asked for each file that
    /// the package vouches for ([`settled`](Self::settled)), and
    /// remembered by [its own rules](crate::asking), which let go of an
    /// answer after a quarter of an hour.
    fn package(&self, folder: &Path) -> Arc<Package> {
        let remembered = |packages: &Mutex<HashMap<PathBuf, Arc<Package>>>| {
            packages
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(folder)
                .cloned()
        };
        if let Some(package) = remembered(&self.packages) {
            return package;
        }
        // Worked out without holding the lock: two threads may do it at
        // the same time, and both get the same answer.
        let package = Arc::new(self.read_package(folder, None));
        let mut packages = self.packages.lock().unwrap_or_else(PoisonError::into_inner);
        if packages.len() >= PACKAGES_REMEMBERED {
            packages.clear();
        }
        packages.insert(folder.to_path_buf(), Arc::clone(&package));
        package
    }

    fn read_package(&self, folder: &Path, rights: Option<&dyn Rights>) -> Package {
        match PackageFiles::read_as(folder, rights) {
            Ok(files) => self.worth(&files),
            Err(error) => Package::Unusable(Found::Invalid {
                why: error.to_string(),
            }),
        }
    }

    /// What the two files of a package are worth, once they are read:
    /// whether Windows accepts the signature, and whose it is.
    fn worth(&self, files: &PackageFiles) -> Package {
        // Windows gets the bytes that were read here, so its answer is
        // about the signature whose digest the block map was compared
        // with.
        let signer = match self.os.package_signature(files.signature()) {
            Found::Valid { signer, .. } => signer,
            Found::Nothing => {
                return Package::Unusable(Found::Invalid {
                    why: "Windows finds no signature in the signature file of the file's package"
                        .to_owned(),
                });
            }
            other => return Package::Unusable(other),
        };
        match files.block_map() {
            Ok(block_map) => Package::Signed {
                signer,
                digests: *files.digests(),
                block_map,
            },
            Err(error) => Package::Unusable(Found::Invalid {
                why: error.to_string(),
            }),
        }
    }
}

/// A signer's name for a sentence: the name, and the organisation where
/// it says more.
fn name_of(signer: &Signer) -> String {
    if signer.organization.is_empty() || signer.organization == signer.common_name {
        signer.common_name.clone()
    } else {
        format!("{} ({})", signer.common_name, signer.organization)
    }
}

fn refused(sha256: Option<String>, reason: Reason, detail: String) -> Examination {
    Examination {
        sha256,
        executable: None,
        routes: Vec::new(),
        trust: Trust::NotTrusted { reason, detail },
    }
}

/// Opens a file for the check. On Windows nobody can write to the file,
/// rename it or delete it while it is open this way, so what the routes
/// look at is one and the same content. Other readers are not kept out.
#[cfg(windows)]
fn open_for_check(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    /// Others may open the file for reading, and for nothing else.
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

/// Opens a file for the check. Only Windows can answer about signatures,
/// and only there does opening a file keep others from changing it.
#[cfg(not(windows))]
fn open_for_check(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// The file that `open` is, opened once more, for what stands in for
/// Windows in tests. On Linux through the system's own link to the open
/// file, which gives an opening with a position of its own. Elsewhere a
/// second handle to the same opening, which is the same file all the
/// same: the check goes back to the start before each of its readings.
pub(crate) fn the_same_file_again(open: &File) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        File::open(format!("/proc/self/fd/{}", open.as_raw_fd()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        open.try_clone()
    }
}

fn sha256_of(file: &mut File) -> io::Result<[u8; 32]> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => hasher.update(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(hasher.finalize().into())
}

/// A stand-in for Windows that answers with what it was told to, for tests
/// here and of the code that uses a [`Verifier`].
#[doc(hidden)]
pub mod stand_in {
    use std::fs::File;
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, PoisonError};
    use std::time::Duration;

    use base64::Engine as _;
    use sha2::{Digest, Sha256};

    pub use crate::asking::Asked;

    use super::{Os, Question, Verifier};
    use crate::list::TrustList;
    use crate::package::{
        BLOCK_BYTES, BLOCK_MAP_FILE, CONTENT_TYPES_FILE, SIGNATURE_FILE, unsigned_signature_file,
    };
    use crate::signature::{Certificate, Encoded, Found, Revocation, Signer};

    /// What [`package_in`] writes as the file that says what kinds of
    /// file a package holds.
    pub const CONTENT_TYPES: &[u8] = b"<Types xmlns=\"http://example.test/content-types\"/>";
    /// What [`package_in`] writes as the catalogue of a package's
    /// executables.
    pub const CATALOGUE: &[u8] = b"stands in for a catalogue of the package's executables";

    /// Makes the folder at `root` a package's: writes `files` into it,
    /// each under its name in the package, with a backslash between
    /// folders as a block map writes names, then the block map that
    /// lists them, the two other files that describe a package, and a
    /// signature file that names those three by their digests.
    ///
    /// There is no signature in the signature file. What one would be
    /// worth is for the stand-in to say, as [`Answers::package`].
    ///
    /// # Errors
    ///
    /// If a folder or a file cannot be written.
    pub fn package_in(root: &Path, files: &[(&str, &[u8])]) -> io::Result<()> {
        std::fs::create_dir_all(root)?;
        let mut xml = String::from(
            "<BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" \
             HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\">",
        );
        for (name, content) in files {
            let path = root.join(name.replace('\\', "/"));
            if let Some(folder) = path.parent() {
                std::fs::create_dir_all(folder)?;
            }
            std::fs::write(&path, content)?;
            xml.push_str(&format!(
                "<File Name=\"{name}\" Size=\"{}\">",
                content.len()
            ));
            for block in content.chunks(BLOCK_BYTES) {
                let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(block));
                xml.push_str(&format!("<Block Hash=\"{hash}\"/>"));
            }
            xml.push_str("</File>");
        }
        xml.push_str("</BlockMap>");
        std::fs::write(root.join(BLOCK_MAP_FILE), &xml)?;
        // The two other files that describe a package, which the block
        // map does not list.
        std::fs::write(root.join(CONTENT_TYPES_FILE), CONTENT_TYPES)?;
        std::fs::create_dir_all(root.join("AppxMetadata"))?;
        std::fs::write(
            root.join("AppxMetadata").join("CodeIntegrity.cat"),
            CATALOGUE,
        )?;
        let mut digests = b"APPX".to_vec();
        for (name, content) in [
            (b"AXCT", CONTENT_TYPES),
            (b"AXBM", xml.as_bytes()),
            (b"AXCI", CATALOGUE),
        ] {
            digests.extend_from_slice(name);
            digests.extend_from_slice(&Sha256::digest(content));
        }
        std::fs::write(root.join(SIGNATURE_FILE), unsigned_signature_file(&digests))
    }

    /// What is found out about a certificate when its issuer's list is
    /// asked for: handed the certificate, its issuer and the computers
    /// that may be asked.
    pub struct Authority(
        #[allow(clippy::type_complexity)]
        pub  Box<dyn Fn(&Certificate, &Certificate, &[String]) -> Asked + Send + Sync>,
    );

    impl std::fmt::Debug for Authority {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("Authority")
        }
    }

    impl Default for Authority {
        /// One that nobody reaches.
        fn default() -> Self {
            Self(Box::new(|_, _, _| {
                Asked::NoAnswer("the stand-in has no authority to ask".to_owned())
            }))
        }
    }

    /// The answers to give, and how often each question was asked.
    #[derive(Debug)]
    pub struct Answers {
        /// What the embedded route finds.
        pub embedded: Found,
        /// What the catalogue route finds.
        pub catalog: Found,
        /// What the signature of any package is worth.
        pub package: Found,
        /// What is found out about a certificate when its issuer's list
        /// is asked for.
        pub authority: Authority,
        /// How often the embedded route was asked.
        pub embedded_asked: AtomicUsize,
        /// How often the catalogue route was asked.
        pub catalog_asked: AtomicUsize,
        /// How often a package's signature was asked about.
        pub package_asked: AtomicUsize,
        /// How often an open file was opened once more for a check.
        pub opened_once_more: AtomicUsize,
        /// How often an authority was asked about a certificate.
        pub authority_asked: AtomicUsize,
        /// How long each of those questions was allowed to take.
        pub authority_limits: Mutex<Vec<Duration>>,
    }

    impl Default for Answers {
        fn default() -> Self {
            Self {
                embedded: Found::Nothing,
                catalog: Found::Nothing,
                package: Found::Nothing,
                authority: Authority::default(),
                embedded_asked: AtomicUsize::new(0),
                catalog_asked: AtomicUsize::new(0),
                package_asked: AtomicUsize::new(0),
                opened_once_more: AtomicUsize::new(0),
                authority_asked: AtomicUsize::new(0),
                authority_limits: Mutex::new(Vec::new()),
            }
        }
    }

    impl Os for &'static Answers {
        fn once_more(&self, open: &File) -> std::io::Result<File> {
            self.opened_once_more.fetch_add(1, Ordering::Relaxed);
            super::the_same_file_again(open)
        }

        fn embedded(&self, _: &File) -> Found {
            self.embedded_asked.fetch_add(1, Ordering::Relaxed);
            self.embedded.clone()
        }

        fn catalog(&self, _: &File) -> Found {
            self.catalog_asked.fetch_add(1, Ordering::Relaxed);
            self.catalog.clone()
        }

        fn package_signature(&self, _: &[u8]) -> Found {
            self.package_asked.fetch_add(1, Ordering::Relaxed);
            self.package.clone()
        }

        fn revoked(&self, question: &Question<'_>, stopped: &dyn Fn() -> bool) -> Asked {
            if stopped() {
                return Asked::Stopped;
            }
            self.authority_asked.fetch_add(1, Ordering::SeqCst);
            self.authority_limits
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(question.limit);
            (self.authority.0)(question.certificate, question.issuer, question.computers)
        }
    }

    /// A verifier that asks `answers` instead of Windows. The answers are
    /// leaked, which is fine for a test.
    #[must_use]
    pub fn verifier(list: TrustList, answers: Answers) -> (Verifier, &'static Answers) {
        let answers: &'static Answers = Box::leak(Box::new(answers));
        (Verifier::with_os(list, Box::new(answers)), answers)
    }

    /// A signature that holds, made by the given signer.
    #[must_use]
    pub fn valid(signer: Signer) -> Found {
        Found::Valid {
            signer,
            place: None,
        }
    }

    /// A signer with a chain of two certificates whose revocation was
    /// checked.
    #[must_use]
    pub fn signer(common_name: &str, organization: &str, microsoft_root: bool) -> Signer {
        Signer {
            common_name: common_name.to_owned(),
            organization: organization.to_owned(),
            chain: vec![
                Certificate {
                    subject: common_name.to_owned(),
                    sha256: "11".repeat(32),
                    encoded: Encoded::default(),
                },
                Certificate {
                    subject: "A root".to_owned(),
                    sha256: "22".repeat(32),
                    encoded: Encoded::default(),
                },
            ],
            microsoft_root,
            revocation: Revocation::Checked,
            accepted: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::stand_in::{Answers, Authority, signer, valid, verifier};
    use super::*;
    use crate::asking::tests::Turned;
    use crate::package::{BLOCK_MAP_FILE, CONTENT_TYPES_FILE, SIGNATURE_FILE};
    use crate::sigarea::{executable_with_table, table_with_signature};
    use crate::signature::Encoded;

    const LIST: &str = r#"
[[publisher]]
name = "Example"
common_name = "Example Ltd"
organization = "Example Ltd"
anchor = "microsoft-root"
signs = "Its own programs."
reason = "For the tests."
added = 2026-11-21

[[publisher.evidence]]
file = 'C:\example.exe'
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
route = "embedded"
seen = 2026-11-21
machine = "a test"
"#;

    fn list() -> TrustList {
        TrustList::parse(LIST).expect("the test list")
    }

    fn listed() -> Signer {
        signer("Example Ltd", "Example Ltd", true)
    }

    fn stranger() -> Signer {
        signer("Somebody Else", "Somebody Else Inc", false)
    }

    /// A stand-in for a signature: one DER value of 100 bytes.
    fn signature() -> Vec<u8> {
        let mut value = vec![0x30, 0x62];
        value.resize(100, 0x5A);
        value
    }

    fn signed_executable() -> Vec<u8> {
        executable_with_table(&table_with_signature(&signature()))
    }

    fn unsigned_executable() -> Vec<u8> {
        executable_with_table(&[])
    }

    fn write(dir: &tempfile::TempDir, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, content).expect("a file in a temporary folder");
        path
    }

    fn reason(trust: &Trust) -> Option<Reason> {
        match trust {
            Trust::NotTrusted { reason, .. } => Some(*reason),
            Trust::Trusted { .. } => None,
        }
    }

    #[test]
    fn an_embedded_signature_of_a_listed_publisher_is_trusted() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let (verifier, answers) = verifier(
            list(),
            Answers {
                embedded: valid(listed()),
                ..Answers::default()
            },
        );
        let examination = verifier.examine(&path, None, false);
        assert_eq!(
            examination.trust,
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::Embedded
            }
        );
        // The first route settled it, and the others were not tried.
        assert_eq!(examination.routes.len(), 1);
        assert_eq!(answers.catalog_asked.load(Ordering::Relaxed), 0);
        assert_eq!(examination.sha256.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn a_valid_signature_of_somebody_else_is_not_trust() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let (verifier, answers) = verifier(
            list(),
            Answers {
                embedded: valid(stranger()),
                // Even a catalogue of a listed publisher does not help a
                // file that carries a signature table.
                catalog: valid(listed()),
                ..Answers::default()
            },
        );
        let examination = verifier.examine(&path, None, false);
        assert_eq!(reason(&examination.trust), Some(Reason::NotListed));
        assert_eq!(answers.catalog_asked.load(Ordering::Relaxed), 0);
        assert!(matches!(
            examination.routes[1].found,
            Found::NotApplicable { .. }
        ));
        let Trust::NotTrusted { detail, .. } = &examination.trust else {
            unreachable!("checked above");
        };
        assert!(detail.contains("Somebody Else"), "{detail}");
        assert!(
            detail.ends_with("that publisher is not on the trust list"),
            "{detail}"
        );
    }

    #[test]
    fn the_right_names_under_another_root_are_not_trust() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let impostor = signer("Example Ltd", "Example Ltd", false);
        let (verifier, _) = verifier(
            list(),
            Answers {
                embedded: valid(impostor),
                ..Answers::default()
            },
        );
        let trust = verifier.trust(&path, None);
        assert_eq!(reason(&trust), Some(Reason::NotListed));
        // The explanation does not say "not on the list" about a name
        // that is on it. It says what is missing.
        let Trust::NotTrusted { detail, .. } = &trust else {
            unreachable!("checked above");
        };
        assert_eq!(
            detail,
            "signed for Example Ltd, found in the file itself; the trust list has a publisher \
             with these names, but only with a chain that ends in one of Microsoft's own root \
             certificates, which this signature does not have"
        );
    }

    #[test]
    fn revocation_that_could_not_be_checked_is_not_trust() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let mut unchecked = listed();
        unchecked.revocation = Revocation::Unknown;
        let (verifier, _) = verifier(
            list(),
            Answers {
                embedded: valid(unchecked),
                ..Answers::default()
            },
        );
        assert_eq!(
            reason(&verifier.trust(&path, None)),
            Some(Reason::RevocationUnknown)
        );
    }

    // --- A check that asks about listed signers ---------------------------

    /// The test list, with a computer that may be asked for its one
    /// publisher.
    fn list_that_names_a_computer() -> TrustList {
        TrustList::parse(&LIST.replace(
            "signs =",
            "revocation_hosts = [\"lists.example.com\"]\nsigns =",
        ))
        .expect("the test list with a computer")
    }

    /// The same signer, of whose chain Windows cannot say whether a
    /// certificate was revoked.
    fn not_known(mut signer: Signer) -> Signer {
        signer.revocation = Revocation::Unknown;
        signer
    }

    /// The same signer, with an authority's certificate between its own
    /// and the root.
    fn with_an_authority_between(mut signer: Signer) -> Signer {
        signer.chain.insert(
            1,
            Certificate {
                subject: "An authority".to_owned(),
                sha256: "33".repeat(32),
                encoded: Encoded::default(),
            },
        );
        signer
    }

    /// A verifier that goes by listed signers, asks `answers` in place
    /// of Windows and of an authority, and counts time by a clock that
    /// the test turns.
    fn asks(list: TrustList, answers: Answers) -> (Verifier, &'static Answers, Arc<Turned>) {
        let answers: &'static Answers = Box::leak(Box::new(answers));
        let clock = Arc::new(Turned::default());
        let verifier = Verifier::with_os(list, Box::new(answers))
            .asking_about_listed(Asking::by(clock.clone()));
        (verifier, answers, clock)
    }

    /// An authority whose list names no certificate.
    fn not_revoked() -> Authority {
        Authority(Box::new(|_, _, _| Asked::NotRevoked(None)))
    }

    fn detail(trust: &Trust) -> &str {
        match trust {
            Trust::NotTrusted { detail, .. } => detail,
            Trust::Trusted { .. } => panic!("the file is trusted"),
        }
    }

    const ON_THE_LIST_NOW: &str = "in the signer's chain is on its issuer's list of revoked certificates now; whether it was when the file was signed is not asked";

    #[test]
    fn a_check_by_listed_signers_asks_for_the_list_and_puts_the_two_answers_together() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let asked: &'static Mutex<Vec<(String, String, Vec<String>)>> =
            Box::leak(Box::new(Mutex::new(Vec::new())));
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(listed())),
                authority: Authority(Box::new(move |certificate, issuer, computers| {
                    asked.lock().unwrap().push((
                        certificate.subject.clone(),
                        issuer.subject.clone(),
                        computers.to_vec(),
                    ));
                    Asked::NotRevoked(None)
                })),
                ..Answers::default()
            },
        );
        let examination = verifier.examine(&path, None, false);
        assert_eq!(
            examination.trust,
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::Embedded
            }
        );
        // Windows was asked about the signature once. What the route
        // found is the signer that Windows named, with the one thing
        // added that the list said.
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 1);
        assert_eq!(
            examination.routes[0].found,
            valid(listed()),
            "{examination:?}"
        );
        // One certificate stands below the root, and it was asked about
        // once: with the certificate after it in the chain as its
        // issuer, and with the computers that the publisher's entry
        // names.
        assert_eq!(
            *asked.lock().unwrap(),
            [(
                "Example Ltd".to_owned(),
                "A root".to_owned(),
                vec!["lists.example.com".to_owned()]
            )]
        );

        // The next file of that publisher: Windows is asked about its
        // signature, and nobody about the certificate.
        let other = write(&dir, "other.exe", &signed_executable());
        assert!(verifier.trust(&other, None).is_trusted());
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 1);
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn nothing_is_asked_about_a_signature_that_is_no_listed_signers_or_does_not_hold() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        for (found, reason_wanted) in [
            // Somebody who is not on the list, whatever Windows knows
            // about the certificates: a certificate of anybody's making
            // names an address of anybody's choosing.
            (valid(not_known(stranger())), Reason::NotListed),
            (valid(stranger()), Reason::NotListed),
            // The names of a listed publisher without its chain.
            (
                valid(not_known(signer("Example Ltd", "Example Ltd", false))),
                Reason::NotListed,
            ),
            (
                Found::Invalid {
                    why: "the file was changed after it was signed".to_owned(),
                },
                Reason::Invalid,
            ),
            (
                Found::Failed {
                    why: "Windows could not be asked".to_owned(),
                },
                Reason::NotChecked,
            ),
            (Found::Nothing, Reason::NoSignature),
        ] {
            let (verifier, answers, _) = asks(
                list_that_names_a_computer(),
                Answers {
                    embedded: found.clone(),
                    authority: Authority(Box::new(|_, _, _| panic!("nobody is asked"))),
                    ..Answers::default()
                },
            );
            let trust = verifier.trust(&path, None);
            assert_eq!(reason(&trust), Some(reason_wanted), "{found:?}");
            assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 0);
            assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn nothing_is_asked_where_windows_knows_already() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(listed()),
                authority: Authority(Box::new(|_, _, _| panic!("nobody is asked"))),
                ..Answers::default()
            },
        );
        assert!(verifier.trust(&path, None).is_trusted());
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_check_on_another_way_asks_for_no_list() {
        // With what is stored, and as Windows sees fit: the check
        // itself asks nobody on either.
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let (verifier, answers) = verifier(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(listed())),
                authority: Authority(Box::new(|_, _, _| panic!("nobody is asked"))),
                ..Answers::default()
            },
        );
        let trust = verifier.trust(&path, None);
        assert_eq!(reason(&trust), Some(Reason::RevocationUnknown));
        assert!(detail(&trust).ends_with("was revoked"), "{trust:?}");
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_signature_that_windows_turned_down_for_not_knowing_has_nobody_asked() {
        // A computer can be set so that Windows turns a signature down
        // when it cannot find out whether a certificate was revoked.
        // The check then knows who signed, and does not know what
        // Windows missed. It asks nobody, and does not put together an
        // answer that Windows did not give.
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let mut turned_down = not_known(listed());
        turned_down.accepted = false;
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(turned_down),
                authority: Authority(Box::new(|_, _, _| panic!("nobody is asked"))),
                ..Answers::default()
            },
        );
        let trust = verifier.trust(&path, None);
        assert_eq!(reason(&trust), Some(Reason::RevocationUnknown));
        assert!(
            detail(&trust).ends_with(
                ": nobody was asked, because Windows itself turned the signature down for not knowing that, as this computer is set to, and the check does not overrule it"
            ),
            "{trust:?}"
        );
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_publisher_for_whom_the_list_names_no_computer_has_nobody_asked() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let (verifier, answers, _) = asks(
            list(),
            Answers {
                embedded: valid(not_known(listed())),
                authority: Authority(Box::new(|_, _, _| panic!("nobody is asked"))),
                ..Answers::default()
            },
        );
        let trust = verifier.trust(&path, None);
        assert_eq!(reason(&trust), Some(Reason::RevocationUnknown));
        assert!(
            detail(&trust).contains("nobody was asked, because the trust list names no computer"),
            "{trust:?}"
        );
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_certificate_that_is_on_its_issuers_list_now_costs_every_file_of_it_the_trust() {
        // Two files with the same certificate, and its issuer's list
        // names it. Neither is trusted, and the second without a new
        // question: what is remembered is which answer it was.
        let dir = tempfile::tempdir().expect("temporary folder");
        let one = write(&dir, "one.exe", &signed_executable());
        let two = write(&dir, "two.exe", &signed_executable());
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(listed())),
                authority: Authority(Box::new(|_, _, _| Asked::Revoked)),
                ..Answers::default()
            },
        );
        for path in [&one, &two, &one] {
            let examination = verifier.examine(path, None, false);
            assert_eq!(reason(&examination.trust), Some(Reason::Invalid));
            assert_eq!(
                detail(&examination.trust),
                format!("the certificate of Example Ltd {ON_THE_LIST_NOW}")
            );
            // The route says so too: a signature that does not hold.
            assert!(
                matches!(&examination.routes[0].found, Found::Invalid { .. }),
                "{examination:?}"
            );
        }
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 1);
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 3);

        // And a certificate further up: the signer's own is good, and
        // its authority's is on the root's list.
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(with_an_authority_between(listed()))),
                authority: Authority(Box::new(|certificate, _, _| {
                    if certificate.subject == "An authority" {
                        Asked::Revoked
                    } else {
                        Asked::NotRevoked(None)
                    }
                })),
                ..Answers::default()
            },
        );
        for path in [&one, &two] {
            let trust = verifier.trust(path, None);
            assert_eq!(reason(&trust), Some(Reason::Invalid));
            assert_eq!(
                detail(&trust),
                format!("the certificate of An authority {ON_THE_LIST_NOW}")
            );
        }
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn every_certificate_below_the_root_has_to_be_answered_for() {
        // The signer's certificate is not on its list. Of its
        // authority's certificate nothing can be found out. So the
        // chain is not known, whatever the first answer was.
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let asked: &'static Mutex<Vec<(String, String)>> =
            Box::leak(Box::new(Mutex::new(Vec::new())));
        let (verifier, _, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(with_an_authority_between(listed()))),
                authority: Authority(Box::new(move |certificate, issuer, _| {
                    asked
                        .lock()
                        .unwrap()
                        .push((certificate.subject.clone(), issuer.subject.clone()));
                    if certificate.subject == "An authority" {
                        Asked::NothingToAsk(
                            "the certificate names no list of revoked certificates, and nothing else is asked for"
                                .to_owned(),
                        )
                    } else {
                        Asked::NotRevoked(None)
                    }
                })),
                ..Answers::default()
            },
        );
        let trust = verifier.trust(&path, None);
        assert_eq!(reason(&trust), Some(Reason::RevocationUnknown));
        assert!(
            detail(&trust).ends_with(
                ": the certificate names no list of revoked certificates, and nothing else is asked for"
            ),
            "{trust:?}"
        );
        // Each certificate was asked about with the one after it in the
        // chain, and with no other.
        assert_eq!(
            *asked.lock().unwrap(),
            [
                ("Example Ltd".to_owned(), "An authority".to_owned()),
                ("An authority".to_owned(), "A root".to_owned())
            ]
        );

        // With an answer for both, the file is trusted.
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(with_an_authority_between(listed()))),
                authority: not_revoked(),
                ..Answers::default()
            },
        );
        assert!(verifier.trust(&path, None).is_trusted());
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 2);

        // And a chain of one certificate has nobody to be asked about
        // it with.
        let mut alone = not_known(listed());
        alone.chain.truncate(1);
        let (verifier, _, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(alone),
                authority: Authority(Box::new(|_, _, _| panic!("nobody is asked"))),
                ..Answers::default()
            },
        );
        let trust = verifier.trust(&path, None);
        assert_eq!(reason(&trust), Some(Reason::RevocationUnknown));
        assert!(
            detail(&trust).contains("no certificate above the signer's"),
            "{trust:?}"
        );
    }

    #[test]
    fn the_questions_about_a_chain_share_six_seconds() {
        // The first question takes two and a half seconds. The second
        // is handed what is left.
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let clock: &'static Mutex<Option<Arc<Turned>>> = Box::leak(Box::new(Mutex::new(None)));
        let (verifier, answers, turned) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(with_an_authority_between(listed()))),
                authority: Authority(Box::new(move |_, _, _| {
                    if let Some(clock) = &*clock.lock().unwrap() {
                        clock.forward(Duration::from_millis(2_500));
                    }
                    Asked::NotRevoked(None)
                })),
                ..Answers::default()
            },
        );
        *clock.lock().unwrap() = Some(turned);
        assert!(verifier.trust(&path, None).is_trusted());
        assert_eq!(
            *answers.authority_limits.lock().unwrap(),
            [Duration::from_secs(6), Duration::from_millis(3_500)]
        );
    }

    #[test]
    fn a_list_that_does_not_come_leaves_a_file_as_it_was_and_is_not_asked_for_again_soon() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let (verifier, answers, clock) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(listed())),
                authority: Authority(Box::new(|_, _, _| {
                    Asked::NoAnswer("lists.example.com did not answer within 6 seconds".to_owned())
                })),
                ..Answers::default()
            },
        );
        let examination = verifier.examine(&path, None, false);
        assert_eq!(reason(&examination.trust), Some(Reason::RevocationUnknown));
        assert_eq!(
            detail(&examination.trust),
            "signed for Example Ltd, which is on the trust list, but it could not be found out whether a certificate of the chain was revoked: lists.example.com did not answer within 6 seconds"
        );
        // The route found what Windows said, unchanged.
        assert_eq!(examination.routes[0].found, valid(not_known(listed())));

        // A second file, five minutes later: nobody is asked, and the
        // sentence says since when.
        clock.forward(Duration::from_secs(5 * 60));
        let trust = verifier.trust(&path, None);
        assert!(
            detail(&trust).ends_with(
                "did not answer within 6 seconds; that was 5 minutes ago, and a certificate is asked about once in a quarter of an hour"
            ),
            "{trust:?}"
        );
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 1);
        clock.forward(Duration::from_secs(10 * 60));
        let _ = verifier.trust(&path, None);
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 2);
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn not_revoked_is_asked_anew_after_a_quarter_of_an_hour_and_can_come_out_otherwise() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let revoked: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let (verifier, answers, clock) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(listed())),
                authority: Authority(Box::new(move |_, _, _| {
                    if revoked.load(Ordering::SeqCst) {
                        Asked::Revoked
                    } else {
                        Asked::NotRevoked(None)
                    }
                })),
                ..Answers::default()
            },
        );
        assert!(verifier.trust(&path, None).is_trusted());
        // The issuer puts the certificate on its list.
        revoked.store(true, Ordering::SeqCst);
        clock.forward(Duration::from_secs(15 * 60 - 1));
        assert!(verifier.trust(&path, None).is_trusted());
        clock.forward(Duration::from_secs(1));
        let trust = verifier.trust(&path, None);
        assert_eq!(reason(&trust), Some(Reason::Invalid), "{trust:?}");
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_check_whose_scan_was_stopped_asks_nobody_and_says_so() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(listed())),
                authority: Authority(Box::new(|_, _, _| panic!("nobody is asked"))),
                ..Answers::default()
            },
        );
        let open = File::open(&path).expect("the file, open");
        let examination =
            verifier.examine_open_while(&open, None, false, ByName::AsItself(&path), &|| true);
        assert_eq!(reason(&examination.trust), Some(Reason::RevocationUnknown));
        assert!(
            detail(&examination.trust)
                .ends_with(": the scan was stopped before the authority was asked"),
            "{examination:?}"
        );
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 1);

        // And a scan that is stopped while the question is out: the
        // question comes back as stopped, and nothing is remembered of
        // it.
        let stopped: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(listed())),
                authority: Authority(Box::new(move |_, _, _| {
                    if stopped.swap(true, Ordering::SeqCst) {
                        Asked::NotRevoked(None)
                    } else {
                        Asked::Stopped
                    }
                })),
                ..Answers::default()
            },
        );
        let examination =
            verifier.examine_open_while(&open, None, false, ByName::AsItself(&path), &|| {
                stopped.load(Ordering::SeqCst)
            });
        assert!(
            detail(&examination.trust).contains("the scan was stopped"),
            "{examination:?}"
        );
        // The next scan asks for itself, and is answered.
        let examination =
            verifier.examine_open_while(&open, None, false, ByName::AsItself(&path), &|| false);
        assert!(examination.trust.is_trusted(), "{examination:?}");
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_catalogue_and_a_package_are_asked_about_as_a_signature_in_a_file_is() {
        // A file without a signature of its own, in a catalogue.
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &unsigned_executable());
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                catalog: valid(not_known(listed())),
                authority: not_revoked(),
                ..Answers::default()
            },
        );
        assert_eq!(
            verifier.trust(&path, None),
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::WindowsCatalog
            }
        );
        assert_eq!(answers.catalog_asked.load(Ordering::Relaxed), 1);
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 1);

        // A file of a package: the package's signature.
        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let root = package_folder(&dir, &[("app\\main.js", script)]);
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                package: valid(not_known(listed())),
                authority: not_revoked(),
                ..Answers::default()
            },
        );
        let examination = verifier.examine(&root.join("app").join("main.js"), None, false);
        assert_eq!(
            examination.trust,
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::Package
            }
        );
        // The route still says where the package is.
        assert!(
            matches!(
                &examination.routes[2].found,
                Found::Valid { signer, place: Some(_) } if signer.revocation == Revocation::Checked
            ),
            "{examination:?}"
        );
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 1);
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn nothing_is_asked_about_a_package_for_a_file_that_it_does_not_vouch_for() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let root = package_folder(&dir, &[("app\\main.js", script)]);
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                package: valid(not_known(listed())),
                authority: Authority(Box::new(|_, _, _| panic!("nobody is asked"))),
                ..Answers::default()
            },
        );
        // A file that was changed, and one that the package does not
        // list.
        let changed = root.join("app").join("main.js");
        std::fs::write(&changed, b"console.log('something else');").expect("file");
        let added = root.join("app").join("added.js");
        std::fs::write(&added, b"console.log('added');").expect("file");
        for path in [&changed, &added] {
            let trust = verifier.trust(path, None);
            assert_eq!(reason(&trust), Some(Reason::Invalid), "{trust:?}");
        }
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn what_is_remembered_of_a_package_does_not_outlast_what_is_remembered_of_a_list() {
        // What a package's files say is remembered for as long as the
        // check lives. What a list said about the signer's certificate
        // is not: it is asked for anew by the rules for that.
        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let other = b"console.log('another part');".as_slice();
        let root = package_folder(&dir, &[("app\\main.js", script), ("app\\other.js", other)]);
        let main = root.join("app").join("main.js");
        let other = root.join("app").join("other.js");
        let says: &'static Mutex<Asked> = Box::leak(Box::new(Mutex::new(Asked::NoAnswer(
            "no answer".to_owned(),
        ))));
        let (verifier, answers, clock) = asks(
            list_that_names_a_computer(),
            Answers {
                package: valid(not_known(listed())),
                authority: Authority(Box::new(move |_, _, _| says.lock().unwrap().clone())),
                ..Answers::default()
            },
        );
        let trust = verifier.trust(&main, None);
        assert_eq!(reason(&trust), Some(Reason::RevocationUnknown));
        assert!(detail(&trust).ends_with(": no answer"), "{trust:?}");

        // A quarter of an hour later the list is there, and the
        // package's next file is cleared.
        clock.forward(Duration::from_secs(15 * 60));
        *says.lock().unwrap() = Asked::NotRevoked(None);
        assert!(verifier.trust(&other, None).is_trusted());
        assert!(verifier.trust(&main, None).is_trusted());
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 2);

        // Another quarter of an hour later the certificate is on the
        // list, and no file of the package is trusted any more.
        clock.forward(Duration::from_secs(15 * 60));
        *says.lock().unwrap() = Asked::Revoked;
        for path in [&main, &other] {
            let trust = verifier.trust(path, None);
            assert_eq!(reason(&trust), Some(Reason::Invalid), "{trust:?}");
            assert!(detail(&trust).ends_with(ON_THE_LIST_NOW), "{trust:?}");
        }
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 3);
        // All the while, Windows was asked about the package's
        // signature once.
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn two_files_of_one_publisher_that_are_checked_at_the_same_time_are_both_cleared() {
        // Both are told "not known" by Windows. The first asks for the
        // list. The second waits for its turn, and finds the answer
        // there.
        let dir = tempfile::tempdir().expect("temporary folder");
        let one = write(&dir, "one.exe", &signed_executable());
        let two = write(&dir, "two.exe", &signed_executable());
        let (out, is_out) = std::sync::mpsc::channel();
        let (answer, answered) = std::sync::mpsc::channel::<()>();
        let (out, answered) = (Mutex::new(out), Mutex::new(answered));
        let (verifier, answers, _) = asks(
            list_that_names_a_computer(),
            Answers {
                embedded: valid(not_known(listed())),
                authority: Authority(Box::new(move |_, _, _| {
                    let _ = out.lock().unwrap().send(());
                    let _ = answered.lock().unwrap().recv();
                    Asked::NotRevoked(None)
                })),
                ..Answers::default()
            },
        );
        let verifier = Arc::new(verifier);
        let first = {
            let verifier = verifier.clone();
            std::thread::spawn(move || verifier.trust(&one, None))
        };
        is_out.recv().expect("the question is out");
        let second = {
            let verifier = verifier.clone();
            std::thread::spawn(move || verifier.trust(&two, None))
        };
        // The second file has asked Windows by now, and waits.
        while answers.embedded_asked.load(Ordering::Relaxed) < 2 {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(100));
        assert!(!second.is_finished());
        answer.send(()).unwrap();
        assert!(first.join().unwrap().is_trusted());
        assert!(second.join().unwrap().is_trusted());
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 1);
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn whether_a_file_is_part_of_the_system_is_found_out_without_a_list() {
        // A list that names a certificate of the system's chain costs a
        // file the trust, and does not make it one that may be taken
        // away.
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "kernel.dll", &unsigned_executable());
        let system = LIST
            .replace("name = \"Example\"", "name = \"The System\"")
            .replace("\"Example Ltd\"", "\"System Maker\"")
            .replace(
                "anchor = \"microsoft-root\"",
                "anchor = \"microsoft-root\"\noperating_system = true\nrevocation_hosts = [\"lists.example.com\"]",
            );
        let list = TrustList::parse(&format!("{LIST}{system}")).expect("the list with a system");
        let (verifier, answers, _) = asks(
            list,
            Answers {
                catalog: valid(not_known(of_the_system())),
                authority: Authority(Box::new(|_, _, _| Asked::Revoked)),
                ..Answers::default()
            },
        );
        let of_the_system = Origin::OperatingSystem {
            publisher: "The System".to_owned(),
            route: Route::WindowsCatalog,
            revocation: Revocation::Unknown,
        };
        let (examination, origin) = verifier.origin(&path);
        assert_eq!(origin, of_the_system);
        assert_eq!(reason(&examination.trust), Some(Reason::RevocationUnknown));
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 0);

        // The same file, asked whether a finding in it may be let go:
        // the list is asked for, and it is not.
        let trust = verifier.trust(&path, None);
        assert_eq!(reason(&trust), Some(Reason::Invalid), "{trust:?}");
        assert_eq!(answers.authority_asked.load(Ordering::SeqCst), 1);

        // And it is of the system all the same, also now that the list
        // is remembered.
        assert_eq!(verifier.origin(&path).1, of_the_system);
    }

    #[test]
    fn bytes_added_to_the_signature_table_cost_the_trust() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let mut table = table_with_signature(&signature());
        table.extend_from_slice(b"hidden in the table, sixteen bytes and more");
        table.resize(table.len().next_multiple_of(8), 0);
        let entry_len = table.len() as u32;
        table[..4].copy_from_slice(&entry_len.to_le_bytes());
        let path = write(&dir, "tool.exe", &executable_with_table(&table));

        // Windows would still call the signature valid.
        let (verifier, answers) = verifier(
            list(),
            Answers {
                embedded: valid(listed()),
                catalog: valid(listed()),
                ..Answers::default()
            },
        );
        let examination = verifier.examine(&path, None, false);
        assert_eq!(reason(&examination.trust), Some(Reason::Invalid));
        // Windows was not even asked.
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 0);
        assert_eq!(answers.catalog_asked.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_executable_without_a_signature_is_looked_up_in_the_catalogues() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "system.dll", &unsigned_executable());
        let (verifier, answers) = verifier(
            list(),
            Answers {
                catalog: valid(listed()),
                ..Answers::default()
            },
        );
        let examination = verifier.examine(&path, None, false);
        assert_eq!(
            examination.trust,
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::WindowsCatalog
            }
        );
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 0);
        assert_eq!(examination.routes[0].found, Found::Nothing);
    }

    #[test]
    fn a_file_without_any_signature_is_not_trusted() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "plain.exe", &unsigned_executable());
        let (verifier, _) = verifier(list(), Answers::default());
        let examination = verifier.examine(&path, None, false);
        assert_eq!(reason(&examination.trust), Some(Reason::NoSignature));
        assert_eq!(examination.routes.len(), 3);
    }

    #[test]
    fn a_file_that_is_no_executable_is_not_asked_about() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "notes.txt", b"nothing to see here");
        let (verifier, answers) = verifier(
            list(),
            Answers {
                embedded: valid(listed()),
                catalog: valid(listed()),
                ..Answers::default()
            },
        );
        let examination = verifier.examine(&path, None, false);
        assert_eq!(reason(&examination.trust), Some(Reason::NoSignature));
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 0);
        assert_eq!(answers.catalog_asked.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_file_that_changed_since_the_scan_is_not_trusted() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let content = signed_executable();
        let path = write(&dir, "tool.exe", &content);
        let (verifier, answers) = verifier(
            list(),
            Answers {
                embedded: valid(listed()),
                ..Answers::default()
            },
        );
        let scanned: [u8; 32] = Sha256::digest(&content).into();
        assert!(verifier.trust(&path, Some(&scanned)).is_trusted());

        let other = [0u8; 32];
        assert_eq!(
            reason(&verifier.trust(&path, Some(&other))),
            Some(Reason::Changed)
        );
        // Asked once, for the file that had not changed.
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_file_that_is_not_there_is_not_trusted() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let (verifier, _) = verifier(list(), Answers::default());
        let trust = verifier.trust(&dir.path().join("gone.exe"), None);
        assert_eq!(reason(&trust), Some(Reason::NotChecked));
    }

    /// Builds a package's folder with a block map for the given files and
    /// a signature file that names it.
    fn package_folder(dir: &tempfile::TempDir, files: &[(&str, &[u8])]) -> PathBuf {
        let root = dir.path().join("Example.App_1.0.0.0_x64__0123456789abc");
        super::stand_in::package_in(&root, files).expect("a package's folder");
        root
    }

    #[test]
    fn the_files_that_describe_a_package_are_named_whole_by_its_signature() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let root = package_folder(&dir, &[("app\\main.js", b"console.log('an app');")]);
        let (verifier, _) = verifier(
            list(),
            Answers {
                package: valid(listed()),
                ..Answers::default()
            },
        );
        let catalogue = root.join("AppxMetadata").join("CodeIntegrity.cat");

        // None of the three is in the block map, and each is trusted.
        for path in [
            root.join(BLOCK_MAP_FILE),
            root.join(CONTENT_TYPES_FILE),
            catalogue.clone(),
        ] {
            assert_eq!(
                verifier.trust(&path, None),
                Trust::Trusted {
                    publisher: "Example".to_owned(),
                    route: Route::Package
                },
                "{}",
                path.display()
            );
        }

        // Changed, such a file is not the one the signature names.
        std::fs::write(&catalogue, b"another catalogue").expect("file");
        let examination = verifier.examine(&catalogue, None, false);
        assert_eq!(reason(&examination.trust), Some(Reason::Invalid));
        assert!(
            matches!(
                &examination.trust,
                Trust::NotTrusted { detail, .. }
                    if detail == "the file is not the one that the signature of its package names"
            ),
            "{:?}",
            examination.trust
        );

        // The signature file is the one file nothing vouches for.
        let examination = verifier.examine(&root.join(SIGNATURE_FILE), None, false);
        assert!(
            matches!(
                &examination.trust,
                Trust::NotTrusted { reason: Reason::Invalid, detail }
                    if detail.ends_with("a signature does not cover itself")
            ),
            "{:?}",
            examination.trust
        );
    }

    #[test]
    fn a_file_of_a_package_is_vouched_for_by_the_package() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let library = unsigned_executable();
        let root = package_folder(
            &dir,
            &[("app\\main.js", script), ("bin\\helper.dll", &library)],
        );
        let (verifier, answers) = verifier(
            list(),
            Answers {
                package: valid(listed()),
                ..Answers::default()
            },
        );

        // A file that is no executable: only the package can vouch for it.
        let examination = verifier.examine(&root.join("app").join("main.js"), None, false);
        assert_eq!(
            examination.trust,
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::Package
            }
        );
        // An executable without a signature of its own, not in any
        // catalogue: the package again.
        let trust = verifier.trust(&root.join("bin").join("helper.dll"), None);
        assert!(trust.is_trusted(), "{trust:?}");
        // The package's signature was asked about once for both files.
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 1);
    }

    thread_local! {
        /// Whether this thread has the stand-in rights on.
        static ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Rights that change nothing and keep count, and that can be told
    /// after how many times they stop letting themselves be taken on.
    struct Counted {
        left: AtomicUsize,
        taken: AtomicUsize,
        laid_down: AtomicUsize,
    }

    impl Counted {
        fn that_last(times: usize) -> Self {
            Self {
                left: AtomicUsize::new(times),
                taken: AtomicUsize::new(0),
                laid_down: AtomicUsize::new(0),
            }
        }

        /// How often they were taken on. Every time has to have been
        /// followed by laying them down.
        fn taken(&self) -> usize {
            let taken = self.taken.load(Ordering::SeqCst);
            assert_eq!(self.laid_down.load(Ordering::SeqCst), taken);
            taken
        }
    }

    impl Rights for Counted {
        fn take_on(&self) -> io::Result<()> {
            self.left
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .map_err(|_| io::Error::other("the stand-in refuses"))?;
            assert!(!ON.replace(true), "taken on twice");
            self.taken.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn lay_down(&self) {
            assert!(ON.replace(false), "laid down without being on");
            self.laid_down.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Windows as the stand-in answers for it, and one thing more: it
    /// insists on being asked with the program's own rights. The one
    /// thing that may come with the rights of a scan on is the second
    /// opening of a file, and it counts how often that did.
    struct AskedAsItself(&'static Answers, &'static AtomicUsize);

    impl Os for AskedAsItself {
        fn once_more(&self, open: &File) -> io::Result<File> {
            // The one thing that is asked with the rights of the scan
            // on, if it has any: the system looks at who is asking when
            // a file is opened.
            if ON.get() {
                self.1.fetch_add(1, Ordering::SeqCst);
            }
            self.0.once_more(open)
        }

        fn embedded(&self, file: &File) -> Found {
            assert!(!ON.get(), "Windows was asked with the rights on");
            self.0.embedded(file)
        }

        fn catalog(&self, file: &File) -> Found {
            assert!(!ON.get(), "Windows was asked with the rights on");
            self.0.catalog(file)
        }

        fn package_signature(&self, signature_file: &[u8]) -> Found {
            assert!(!ON.get(), "Windows was asked with the rights on");
            self.0.package_signature(signature_file)
        }
    }

    fn verifier_asked_as_itself(answers: Answers) -> (Verifier, &'static Answers) {
        let (verifier, answers, _) = verifier_that_counts(answers);
        (verifier, answers)
    }

    /// The same, with the count of how often a file was opened once
    /// more with the rights of a scan on.
    fn verifier_that_counts(
        answers: Answers,
    ) -> (Verifier, &'static Answers, &'static AtomicUsize) {
        let answers: &'static Answers = Box::leak(Box::new(answers));
        let with_the_rights_on: &'static AtomicUsize = Box::leak(Box::new(AtomicUsize::new(0)));
        (
            Verifier::with_os(list(), Box::new(AskedAsItself(answers, with_the_rights_on))),
            answers,
            with_the_rights_on,
        )
    }

    /// A file as a scan has it: open, and read to its end.
    fn as_a_scan_has_it(path: &Path) -> File {
        let mut open = File::open(path).expect("the file, open");
        let mut read = Vec::new();
        open.read_to_end(&mut read).expect("the file, read");
        open
    }

    fn digest(content: &[u8]) -> [u8; 32] {
        Sha256::digest(content).into()
    }

    /// The point of handing the check an open file. A scan read a
    /// file, and by the time of the check the file's path leads to
    /// another file. The check is about the file that was scanned. A
    /// check by the path, which is how it went before, finds the other
    /// file and can only say that something changed.
    #[test]
    fn a_file_that_is_open_is_checked_whatever_its_path_leads_to_by_then() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let scanned = digest(&signed_executable());
        let (verifier, answers) = verifier(
            list(),
            Answers {
                embedded: valid(listed()),
                ..Answers::default()
            },
        );
        let open = as_a_scan_has_it(&path);

        std::fs::rename(&path, dir.path().join("moved away.exe")).expect("another name");
        write(&dir, "tool.exe", &unsigned_executable());

        let by_what_is_open = verifier
            .examine_open(&open, Some(&scanned), false, ByName::AsItself(&path))
            .trust;
        assert!(by_what_is_open.is_trusted(), "{by_what_is_open:?}");
        assert_eq!(answers.opened_once_more.load(Ordering::Relaxed), 1);
        assert_eq!(
            reason(&verifier.trust(&path, Some(&scanned))),
            Some(Reason::Changed)
        );
        // And the scan's own opening is where the scan left it, on a
        // system where the second opening has a position of its own.
        #[cfg(target_os = "linux")]
        {
            let mut open = open;
            assert_eq!(
                open.stream_position().expect("a position"),
                signed_executable().len() as u64
            );
        }
    }

    /// Nothing is opened by the path of a file that is open. Here the
    /// path leads to a pipe by the time of the check, and a program
    /// waits to write to the pipe, which it can from the moment that
    /// anybody opens the pipe to read. It is still waiting when the
    /// check has answered: with a signature in the file, and with none
    /// anywhere, where every route is gone through.
    #[cfg(unix)]
    #[test]
    fn nothing_is_opened_by_the_path_of_a_file_that_is_open() {
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let scanned = digest(&signed_executable());
        let open = as_a_scan_has_it(&path);
        std::fs::remove_file(&path).expect("the file's name, gone");
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo");
        assert!(made.success());
        let (opened, was_opened) = mpsc::channel();
        let writer = {
            let path = path.clone();
            std::thread::spawn(move || {
                let open = File::options().write(true).open(path);
                let _ = opened.send(());
                open.is_ok()
            })
        };
        // Time for the program to get as far as waiting.
        assert!(was_opened.recv_timeout(Duration::from_millis(200)).is_err());

        let (signed, _) = verifier(
            list(),
            Answers {
                embedded: valid(listed()),
                ..Answers::default()
            },
        );
        let trust = signed
            .examine_open(&open, Some(&scanned), false, ByName::AsItself(&path))
            .trust;
        assert!(trust.is_trusted(), "{trust:?}");
        let (unsigned, _) = verifier(list(), Answers::default());
        for by_name in [ByName::AsItself(&path), ByName::Never] {
            let examination = unsigned.examine_open(&open, Some(&scanned), true, by_name);
            assert_eq!(examination.routes.len(), 3, "{examination:?}");
            assert!(!examination.trust.is_trusted());
        }
        assert!(
            was_opened.recv_timeout(Duration::from_millis(300)).is_err(),
            "the pipe at the file's path was opened"
        );

        // The test lets the program go: it opens the pipe itself.
        let reader = File::options()
            .read(true)
            .custom_flags(0o4000)
            .open(&path)
            .expect("the pipe, opened so that it does not wait");
        assert!(writer.join().expect("the program at the pipe"));
        drop(reader);
    }

    /// A check that may go by no name does not look for a file's
    /// package, which is found by the names of the folders above the
    /// file, and where nothing else vouches for the file it says that
    /// it did not look. That is another answer than "no package
    /// vouches for it".
    #[test]
    fn a_check_that_goes_by_no_name_looks_for_no_package_and_says_so() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let library = unsigned_executable();
        let root = package_folder(
            &dir,
            &[("app\\main.js", script), ("bin\\helper.dll", &library)],
        );
        let (verifier, answers) = verifier(
            list(),
            Answers {
                package: valid(listed()),
                ..Answers::default()
            },
        );
        let script_path = root.join("app").join("main.js");
        let library_path = root.join("bin").join("helper.dll");

        // By its names: the package vouches for both.
        for path in [&script_path, &library_path] {
            let open = as_a_scan_has_it(path);
            let trust = verifier
                .examine_open(&open, None, false, ByName::AsItself(path))
                .trust;
            assert_eq!(
                trust,
                Trust::Trusted {
                    publisher: "Example".to_owned(),
                    route: Route::Package
                },
                "{}",
                path.display()
            );
        }
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 1);

        // By no name: nobody vouches, the package was not asked about,
        // and the answer says that it was not looked for.
        for (path, said) in [
            (
                &script_path,
                "the file is no Windows executable, and a package was not looked for, because \
                 this scan goes by no name; signatures of other files are not looked for",
            ),
            (
                &library_path,
                "no signature was found in the file or in a catalogue of Windows; a package was \
                 not looked for, because this scan goes by no name",
            ),
        ] {
            let open = as_a_scan_has_it(path);
            let examination = verifier.examine_open(&open, None, true, ByName::Never);
            assert_eq!(
                examination.trust,
                Trust::NotTrusted {
                    reason: Reason::NoSignature,
                    detail: said.to_owned(),
                },
                "{}",
                path.display()
            );
            let package = examination
                .routes
                .iter()
                .find(|report| report.route == Route::Package)
                .expect("the package route, reported");
            assert_eq!(
                package.found,
                Found::NotApplicable {
                    why: NO_PACKAGE_BY_NO_NAME.to_owned()
                }
            );
        }
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 1);
    }

    /// A way to a package that says what a test tells it to, and
    /// counts how often it was asked.
    struct Told {
        says: Box<dyn Fn() -> Sought + Send + Sync>,
        asked: AtomicUsize,
        /// Which opening it was asked about last: see [`opening`].
        about: AtomicUsize,
    }

    /// The number that the system has for one opening of a file, which
    /// tells two openings of the same file apart.
    fn opening(file: &File) -> usize {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            file.as_raw_fd() as usize
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            file.as_raw_handle() as usize
        }
    }

    impl Told {
        fn saying(says: impl Fn() -> Sought + Send + Sync + 'static) -> Arc<Self> {
            Arc::new(Self {
                says: Box::new(says),
                asked: AtomicUsize::new(0),
                about: AtomicUsize::new(usize::MAX),
            })
        }

        /// The way that comes to the package in `root` for the file
        /// that is called `name` in it, and says that it is at
        /// `place`. The two files are opened by their paths: where a
        /// real way gets them from is not this crate's to test.
        fn reaching(root: &Path, name: &str, place: &str) -> Arc<Self> {
            let (root, name, place) = (root.to_path_buf(), name.to_owned(), place.to_owned());
            Self::saying(move || {
                Sought::Package(Reached {
                    signature: File::open(root.join(SIGNATURE_FILE)).expect("the signature"),
                    block_map: File::open(root.join(BLOCK_MAP_FILE)).expect("the block map"),
                    name: name.clone(),
                    place: place.clone(),
                })
            })
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::Relaxed)
        }
    }

    impl ByPlace for Told {
        fn package_of(&self, open: &File) -> Sought {
            self.asked.fetch_add(1, Ordering::Relaxed);
            self.about.store(opening(open), Ordering::Relaxed);
            (self.says)()
        }
    }

    fn of_the_package(examination: &Examination) -> &Found {
        &examination
            .routes
            .iter()
            .find(|report| report.route == Route::Package)
            .expect("the package route, reported")
            .found
    }

    #[test]
    fn a_check_that_goes_by_no_name_is_shown_a_package_by_where_the_open_file_is() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let root = package_folder(&dir, &[("app\\main.js", script)]);
        let path = root.join("app").join("main.js");
        let way = Told::reaching(&root, "app\\main.js", "where the way says the package is");
        let (verifier, answers) = verifier(
            list(),
            Answers {
                package: valid(listed()),
                ..Answers::default()
            },
        );
        let verifier = verifier.with_packages_by_place(way.clone());

        // By no name: the way is asked, what it hands over is read, and
        // the package vouches for the bytes that were scanned.
        let open = as_a_scan_has_it(&path);
        let examination = verifier.examine_open(&open, Some(&digest(script)), true, ByName::Never);
        assert_eq!(
            examination.trust,
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::Package
            }
        );
        // Where the package is, is said as the way says it: the check
        // knows no path to make it from.
        assert_eq!(
            of_the_package(&examination),
            &Found::Valid {
                signer: listed(),
                place: Some("where the way says the package is".to_owned()),
            }
        );
        assert_eq!(way.asked(), 1);
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 1);
        // The way was asked about the file as the scan handed it over,
        // and not about the second opening that the check reads
        // through: the first is the one that a scan asks where it is.
        assert_eq!(answers.opened_once_more.load(Ordering::Relaxed), 1);
        assert_eq!(way.about.load(Ordering::Relaxed), opening(&open));

        // Nothing is remembered on this way: a second file of the same
        // package is read anew, and Windows is asked again.
        let open = as_a_scan_has_it(&path);
        assert!(
            verifier
                .examine_open(&open, None, false, ByName::Never)
                .trust
                .is_trusted()
        );
        assert_eq!(way.asked(), 2);
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 2);

        // A check that may go by a name goes by the name, and the way
        // is not asked.
        let open = as_a_scan_has_it(&path);
        let by_its_name = verifier.examine_open(&open, None, true, ByName::AsItself(&path));
        assert!(by_its_name.trust.is_trusted(), "{:?}", by_its_name.trust);
        assert_eq!(way.asked(), 2);
        assert!(
            matches!(
                of_the_package(&by_its_name),
                Found::Valid { place: Some(place), .. } if place != "where the way says the package is"
            ),
            "{:?}",
            of_the_package(&by_its_name)
        );
    }

    #[test]
    fn what_a_way_by_place_comes_to_is_held_against_the_bytes_that_were_scanned() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let root = package_folder(&dir, &[("app\\main.js", script)]);
        let path = root.join("app").join("main.js");
        let checked = |way: Arc<Told>, answers: Answers, path: &Path| {
            let (verifier, answers) = verifier(list(), answers);
            let open = as_a_scan_has_it(path);
            let examination =
                verifier
                    .with_packages_by_place(way)
                    .examine_open(&open, None, true, ByName::Never);
            (examination, answers.package_asked.load(Ordering::Relaxed))
        };
        let signed = || Answers {
            package: valid(listed()),
            ..Answers::default()
        };
        let invalid = |examination: &Examination, why: &str| {
            assert!(
                matches!(
                    &examination.trust,
                    Trust::NotTrusted { reason: Reason::Invalid, detail } if detail.contains(why)
                ),
                "{:?} does not say {why:?}",
                examination.trust
            );
        };

        // The file as it is in the package: vouched for.
        let (as_it_is, _) = checked(
            Told::reaching(&root, "app\\main.js", "there"),
            signed(),
            &path,
        );
        assert!(as_it_is.trust.is_trusted(), "{:?}", as_it_is.trust);

        // Under a name that the block map does not have. The way says
        // by which names the file is reached from the package's folder,
        // and a file that lies elsewhere in it is not the one that the
        // block map describes under its own name.
        let (elsewhere, _) = checked(Told::reaching(&root, "main.js", "there"), signed(), &path);
        invalid(
            &elsewhere,
            "the block map of the file's package does not list the file",
        );

        // Other bytes than the block map has for that name.
        let other = root.join("app").join("other.js");
        std::fs::write(&other, b"console.log('not what was packed');").expect("file");
        let (changed, _) = checked(
            Told::reaching(&root, "app\\main.js", "there"),
            signed(),
            &other,
        );
        invalid(
            &changed,
            "the file is not the one that the block map of its package describes",
        );

        // A signature that Windows does not accept, and one that is
        // somebody else's.
        let (unsigned, asked) = checked(
            Told::reaching(&root, "app\\main.js", "there"),
            Answers::default(),
            &path,
        );
        invalid(&unsigned, "Windows finds no signature");
        assert_eq!(asked, 1);
        let (foreign, _) = checked(
            Told::reaching(&root, "app\\main.js", "there"),
            Answers {
                package: valid(stranger()),
                ..Answers::default()
            },
            &path,
        );
        assert_eq!(reason(&foreign.trust), Some(Reason::NotListed));

        // The files that describe the package are named whole by its
        // signature, and the signature file by nothing: as by names.
        let (block_map, _) = checked(
            Told::reaching(&root, BLOCK_MAP_FILE, "there"),
            signed(),
            &root.join(BLOCK_MAP_FILE),
        );
        assert!(block_map.trust.is_trusted(), "{:?}", block_map.trust);
        let (signature, _) = checked(
            Told::reaching(&root, SIGNATURE_FILE, "there"),
            signed(),
            &root.join(SIGNATURE_FILE),
        );
        invalid(&signature, "a signature does not cover itself");

        // A block map that is not the one that the signature names:
        // here the two files are handed over the wrong way round, so
        // the first is no signature at all, and then another file in
        // the place of the block map. Windows is asked about neither.
        let swapped = {
            let root = root.clone();
            Told::saying(move || {
                Sought::Package(Reached {
                    signature: File::open(root.join(BLOCK_MAP_FILE)).expect("a file"),
                    block_map: File::open(root.join(SIGNATURE_FILE)).expect("a file"),
                    name: "app\\main.js".to_owned(),
                    place: "there".to_owned(),
                })
            })
        };
        let (wrong_way_round, asked) = checked(swapped, signed(), &path);
        invalid(&wrong_way_round, "the package's signature cannot be read");
        assert_eq!(asked, 0);
        let another = {
            let root = root.clone();
            Told::saying(move || {
                Sought::Package(Reached {
                    signature: File::open(root.join(SIGNATURE_FILE)).expect("a file"),
                    block_map: File::open(root.join(CONTENT_TYPES_FILE)).expect("a file"),
                    name: "app\\main.js".to_owned(),
                    place: "there".to_owned(),
                })
            })
        };
        let (not_the_signed_one, asked) = checked(another, signed(), &path);
        invalid(
            &not_the_signed_one,
            "it is not the block map that the package's signature signs",
        );
        assert_eq!(asked, 0);
    }

    #[test]
    fn a_way_by_place_that_finds_no_package_or_ends_vouches_for_nothing_and_says_which() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let library = unsigned_executable();
        let root = package_folder(
            &dir,
            &[("app\\main.js", script), ("bin\\helper.dll", &library)],
        );
        let script_path = root.join("app").join("main.js");
        let library_path = root.join("bin").join("helper.dll");
        let answers = || Answers {
            package: valid(listed()),
            ..Answers::default()
        };

        // No folder above the file has both files: a package was looked
        // for and there is none. The answer does not say that none was
        // looked for.
        let none = Told::saying(|| Sought::NoPackage);
        let (verifier_, asked) = verifier(list(), answers());
        let verifier_ = verifier_.with_packages_by_place(none.clone());
        for (path, said) in [
            (
                &script_path,
                "the file is no Windows executable and no package vouches for it; signatures of \
                 other files are not looked for",
            ),
            (
                &library_path,
                "no signature was found: not in the file, not in a catalogue of Windows, and \
                 not in a package",
            ),
        ] {
            let open = as_a_scan_has_it(path);
            let examination = verifier_.examine_open(&open, None, true, ByName::Never);
            assert_eq!(
                examination.trust,
                Trust::NotTrusted {
                    reason: Reason::NoSignature,
                    detail: said.to_owned(),
                },
                "{}",
                path.display()
            );
            assert_eq!(of_the_package(&examination), &Found::Nothing);
        }
        assert_eq!(none.asked(), 2);
        assert_eq!(asked.package_asked.load(Ordering::Relaxed), 0);

        // The search ended before it came to an answer: nothing vouches
        // for the file, and the answer says why the search ended. That
        // is another answer than "no package".
        let ended = Told::saying(|| {
            Sought::Ended("a link has one of the two names in the folder above it".to_owned())
        });
        let (verifier_, asked) = verifier(list(), answers());
        let verifier_ = verifier_.with_packages_by_place(ended.clone());
        let open = as_a_scan_has_it(&script_path);
        let examination = verifier_.examine_open(&open, None, true, ByName::Never);
        assert_eq!(
            examination.trust,
            Trust::NotTrusted {
                reason: Reason::NotChecked,
                detail: "the search for the file's package ended before it came to one: a link \
                         has one of the two names in the folder above it"
                    .to_owned(),
            }
        );
        assert!(
            matches!(of_the_package(&examination), Found::Failed { .. }),
            "{:?}",
            of_the_package(&examination)
        );
        assert_eq!(ended.asked(), 1);
        assert_eq!(asked.package_asked.load(Ordering::Relaxed), 0);

        // A file that another route vouches for is not asked about on
        // this way, unless every route is to be reported.
        let never = Told::saying(|| panic!("the way to a package was asked"));
        let (verifier_, _) = verifier(
            list(),
            Answers {
                catalog: valid(listed()),
                ..Answers::default()
            },
        );
        let verifier_ = verifier_.with_packages_by_place(never);
        let open = as_a_scan_has_it(&library_path);
        let examination = verifier_.examine_open(&open, None, false, ByName::Never);
        assert_eq!(
            examination.trust,
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::WindowsCatalog
            }
        );
    }

    /// What stands in for Windows, with a file that it does not open
    /// once more: another program holds it.
    struct HeldBySomebody(&'static Answers);

    impl Os for HeldBySomebody {
        fn once_more(&self, _: &File) -> io::Result<File> {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another program holds the file back, and the check does not wait for that",
            ))
        }

        fn embedded(&self, file: &File) -> Found {
            self.0.embedded(file)
        }

        fn catalog(&self, file: &File) -> Found {
            self.0.catalog(file)
        }

        fn package_signature(&self, signature_file: &[u8]) -> Found {
            self.0.package_signature(signature_file)
        }
    }

    /// A file that cannot be opened once more is not checked another
    /// way: not through the opening that the scan has, which keeps
    /// nobody from changing the file, and not by its path. The answer
    /// is that the check could not be made, which is another one than
    /// that nobody signed the file, and Windows is not asked.
    #[test]
    fn a_file_that_cannot_be_opened_once_more_is_not_checked_another_way() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let answers: &'static Answers = Box::leak(Box::new(Answers {
            embedded: valid(listed()),
            ..Answers::default()
        }));
        let verifier = Verifier::with_os(list(), Box::new(HeldBySomebody(answers)));
        let open = as_a_scan_has_it(&path);

        for by_name in [ByName::AsItself(&path), ByName::Never] {
            let examination = verifier.examine_open(&open, None, true, by_name);
            assert_eq!(
                examination.trust,
                Trust::NotTrusted {
                    reason: Reason::NotChecked,
                    detail: "the file cannot be opened once more in a way that keeps it from \
                             changing during the check: another program holds the file back, \
                             and the check does not wait for that"
                        .to_owned(),
                },
                "{by_name:?}"
            );
            assert!(examination.routes.is_empty(), "{by_name:?}");
        }
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 0);

        // The check for somebody who names the file opens it by its
        // path, and is another matter.
        assert!(verifier.trust(&path, None).is_trusted());
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 1);
    }

    /// Stands in for a published rule: it finds something in every
    /// file, of the kind that gives way to a trusted signature.
    struct FindsSomething;

    impl warden_engine::Detector for FindsSomething {
        fn id(&self) -> &'static str {
            "stand-in"
        }

        fn needs_content(&self) -> bool {
            false
        }

        fn session(&self) -> Box<dyn warden_engine::Session + '_> {
            Box::new(self)
        }
    }

    impl warden_engine::Session for &FindsSomething {
        fn inspect(
            &mut self,
            _: &warden_engine::FileView<'_>,
        ) -> Result<Vec<warden_engine::Finding>, warden_engine::DetectorError> {
            Ok(vec![
                warden_engine::Finding::new(
                    "stand-in",
                    "Test.Published",
                    warden_engine::ThreatCategory::Malware,
                    warden_engine::Confidence::High,
                    vec!["is a file".to_owned()],
                )
                .yielding_to_trust(),
            ])
        }
    }

    /// The engine and the check together, on a file of a package with a
    /// finding that gives way to a trusted signature. Where the engine
    /// opened the file by its path, the package vouches for it and the
    /// finding is only on record. Where the file was handed over open,
    /// to a scan with the program's own rights, nothing goes by a name:
    /// the finding stands, and what is said with it is that a package
    /// was not looked for, which is another thing than that there is
    /// none.
    #[test]
    fn in_a_scan_a_package_is_looked_for_only_where_the_scan_goes_by_names() {
        use warden_engine::{Scanner, TrustAnswer, Verdict};

        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let root = package_folder(&dir, &[("app\\main.js", script)]);
        let path = root.join("app").join("main.js");
        let (verifier, answers) = verifier(
            list(),
            Answers {
                package: valid(listed()),
                ..Answers::default()
            },
        );
        let scanner = Scanner::builder()
            .detector(FindsSomething)
            .trust(verifier)
            .build();
        let mut session = scanner.session();

        let by_its_path = session.scan_file(&path).expect("the file, scanned");
        assert_eq!(by_its_path.verdict, Verdict::Clean);
        assert_eq!(
            by_its_path.trust,
            Some(TrustAnswer::Trusted {
                publisher: "Example".to_owned(),
                route: "package".into(),
                detail: "signed for Example, found in the signature of the file's package"
                    .to_owned(),
            })
        );

        let handed_over = session
            .scan_open(
                Path::new("what it is called"),
                File::open(&path).expect("the file, open"),
            )
            .expect("the file, scanned");
        assert_eq!(handed_over.verdict, Verdict::Malicious);
        assert_eq!(
            handed_over.trust,
            Some(TrustAnswer::NotTrusted {
                reason: "no_signature".into(),
                detail: "the file is no Windows executable, and a package was not looked for, \
                         because this scan goes by no name; signatures of other files are not \
                         looked for"
                    .to_owned(),
            })
        );
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 1);
    }

    /// For a scan that was handed rights, the file is opened once more
    /// with those rights on, and Windows is asked with the program's
    /// own. If the rights cannot be taken on, the file is not opened
    /// once more with the program's own instead.
    #[test]
    fn for_somebody_else_a_file_is_opened_once_more_with_their_rights() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let open = as_a_scan_has_it(&path);
        let (verifier, answers, with_the_rights_on) = verifier_that_counts(Answers {
            embedded: valid(listed()),
            ..Answers::default()
        });

        let rights = Counted::that_last(usize::MAX);
        let trust = verifier
            .examine_open(&open, None, false, ByName::As(&path, &rights))
            .trust;
        assert!(trust.is_trusted(), "{trust:?}");
        assert_eq!(rights.taken(), 1);
        assert_eq!(with_the_rights_on.load(Ordering::SeqCst), 1);
        assert_eq!(answers.opened_once_more.load(Ordering::Relaxed), 1);

        // With the program's own rights there are none to take on.
        for by_name in [ByName::AsItself(&path), ByName::Never] {
            let trust = verifier.examine_open(&open, None, false, by_name).trust;
            assert!(trust.is_trusted(), "{trust:?}");
        }
        assert_eq!(with_the_rights_on.load(Ordering::SeqCst), 1);
        assert_eq!(answers.opened_once_more.load(Ordering::Relaxed), 3);

        // Not trusted then, and not because of anything about the
        // file: it was not looked at, with nobody's rights.
        let asked_so_far = answers.embedded_asked.load(Ordering::Relaxed);
        let none = Counted::that_last(0);
        let trust = verifier
            .examine_open(&open, None, false, ByName::As(&path, &none))
            .trust;
        assert_eq!(
            trust,
            Trust::NotTrusted {
                reason: Reason::NotChecked,
                detail: "the file was not opened once more: the rights that the scan reads with \
                         could not be taken on: the stand-in refuses"
                    .to_owned(),
            }
        );
        assert_eq!(none.taken(), 0);
        assert_eq!(answers.opened_once_more.load(Ordering::Relaxed), 3);
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), asked_so_far);
    }

    #[test]
    fn for_somebody_else_a_package_is_found_and_read_with_their_rights_and_not_remembered() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let script = b"console.log('part of an app');".as_slice();
        let root = package_folder(&dir, &[("app\\main.js", script)]);
        let file = root.join("app").join("main.js");
        let (verifier, answers) = verifier_asked_as_itself(Answers {
            package: valid(listed()),
            ..Answers::default()
        });
        let rights = Counted::that_last(usize::MAX);

        // The file once more, the search for the package's folder, and
        // the two files that describe the package: four things found or
        // opened, each with the rights on.
        let open = as_a_scan_has_it(&file);
        let for_somebody = || {
            verifier
                .examine_open(&open, None, false, ByName::As(&file, &rights))
                .trust
        };
        let trust = for_somebody();
        assert!(trust.is_trusted(), "{trust:?}");
        assert_eq!(rights.taken(), 4);
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 1);

        // The next check for somebody reads the package again: what one
        // caller's rights opened is not handed to the next caller.
        let trust = for_somebody();
        assert!(trust.is_trusted(), "{trust:?}");
        assert_eq!(rights.taken(), 8);
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 2);

        // And it left nothing behind for a check with the program's own
        // rights either, which reads the package once and then remembers
        // it, as before.
        assert!(verifier.trust(&file, None).is_trusted());
        assert!(verifier.trust(&file, None).is_trusted());
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 3);
        assert_eq!(rights.taken(), 8);
    }

    #[test]
    fn a_package_that_their_rights_do_not_reach_vouches_for_nothing() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let root = package_folder(&dir, &[("app\\main.js", b"console.log('an app');")]);
        let file = root.join("app").join("main.js");
        let (verifier, answers) = verifier_asked_as_itself(Answers {
            package: valid(listed()),
            ..Answers::default()
        });
        let package_route = |examination: &Examination| {
            examination
                .routes
                .iter()
                .find(|report| report.route == Route::Package)
                .map(|report| report.found.clone())
        };

        // The rights last for the file and no further: the package's
        // folder is not looked for with the program's own instead.
        let open = as_a_scan_has_it(&file);
        let rights = Counted::that_last(1);
        let examination = verifier.examine_open(&open, None, false, ByName::As(&file, &rights));
        assert!(!examination.trust.is_trusted());
        assert_eq!(
            package_route(&examination),
            Some(Found::Failed {
                why: "the file's package was not looked for: the rights that the scan reads \
                      with could not be taken on: the stand-in refuses"
                    .to_owned(),
            })
        );

        // They last for the file and the search, and not for the
        // package's own files: those are not read.
        let rights = Counted::that_last(2);
        let examination = verifier.examine_open(&open, None, false, ByName::As(&file, &rights));
        assert!(!examination.trust.is_trusted());
        assert_eq!(
            package_route(&examination),
            Some(Found::Invalid {
                why: "the package's signature cannot be read: the rights that the scan reads \
                      with could not be taken on: the stand-in refuses"
                    .to_owned(),
            })
        );
        // Windows was not asked about a signature that was not read.
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_changed_or_added_file_in_a_package_is_not_vouched_for() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let root = package_folder(&dir, &[("app\\main.js", b"console.log('original');")]);
        let (verifier, _) = verifier(
            list(),
            Answers {
                package: valid(listed()),
                ..Answers::default()
            },
        );

        std::fs::write(
            root.join("app").join("main.js"),
            b"console.log('changed!');",
        )
        .expect("file");
        let trust = verifier.trust(&root.join("app").join("main.js"), None);
        assert_eq!(reason(&trust), Some(Reason::Invalid));

        std::fs::write(
            root.join("app").join("added.js"),
            b"// not in the block map",
        )
        .expect("file");
        let trust = verifier.trust(&root.join("app").join("added.js"), None);
        assert_eq!(reason(&trust), Some(Reason::Invalid));
    }

    #[test]
    fn a_package_whose_signature_does_not_hold_vouches_for_nothing() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let root = package_folder(&dir, &[("app\\main.js", b"console.log('x');")]);
        let file = root.join("app").join("main.js");

        let (unsigned, _) = verifier(list(), Answers::default());
        assert_eq!(reason(&unsigned.trust(&file, None)), Some(Reason::Invalid));

        let (rejected, _) = verifier(
            list(),
            Answers {
                package: Found::Invalid {
                    why: "the chain ends in a root that this machine does not trust".to_owned(),
                },
                ..Answers::default()
            },
        );
        assert_eq!(reason(&rejected.trust(&file, None)), Some(Reason::Invalid));

        let (foreign, _) = verifier(
            list(),
            Answers {
                package: valid(stranger()),
                ..Answers::default()
            },
        );
        assert_eq!(reason(&foreign.trust(&file, None)), Some(Reason::NotListed));
    }

    #[test]
    fn a_block_map_that_the_signature_does_not_name_vouches_for_nothing() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let root = package_folder(&dir, &[("app\\main.js", b"console.log('x');")]);
        // Somebody rewrites the block map to fit a file of their own.
        let mut xml = std::fs::read(root.join(BLOCK_MAP_FILE)).expect("file");
        xml.push(b'\n');
        std::fs::write(root.join(BLOCK_MAP_FILE), xml).expect("file");

        let (verifier, answers) = verifier(
            list(),
            Answers {
                package: valid(listed()),
                ..Answers::default()
            },
        );
        let trust = verifier.trust(&root.join("app").join("main.js"), None);
        assert_eq!(reason(&trust), Some(Reason::Invalid));
        // Windows was not asked about a signature that does not fit.
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn every_route_can_be_reported() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let root = package_folder(&dir, &[("tool.exe", &signed_executable())]);
        let (verifier, _) = verifier(
            list(),
            Answers {
                embedded: valid(listed()),
                package: valid(listed()),
                ..Answers::default()
            },
        );
        let examination = verifier.examine(&root.join("tool.exe"), None, true);
        assert_eq!(examination.routes.len(), 3);
        // The first route that made it trusted is the one that is named.
        assert_eq!(
            examination.trust,
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::Embedded
            }
        );
        assert!(matches!(examination.routes[2].found, Found::Valid { .. }));
    }

    /// The test list, with a second publisher that is marked as the
    /// operating system.
    fn list_with_a_system() -> TrustList {
        let system = LIST
            .replace("name = \"Example\"", "name = \"The System\"")
            .replace("\"Example Ltd\"", "\"System Maker\"")
            .replace(
                "anchor = \"microsoft-root\"",
                "anchor = \"microsoft-root\"\noperating_system = true",
            );
        TrustList::parse(&format!("{LIST}{system}")).expect("the test list with a system")
    }

    fn of_the_system() -> Signer {
        signer("System Maker", "System Maker", true)
    }

    #[test]
    fn a_file_of_the_system_is_told_by_its_signature() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "kernel.dll", &unsigned_executable());
        let (verifier, _) = verifier(
            list_with_a_system(),
            Answers {
                catalog: valid(of_the_system()),
                ..Answers::default()
            },
        );
        let (examination, origin) = verifier.origin(&path);
        assert_eq!(
            origin,
            Origin::OperatingSystem {
                publisher: "The System".to_owned(),
                route: Route::WindowsCatalog,
                revocation: Revocation::Checked,
            }
        );
        // The examination is the one the answer was read off.
        assert_eq!(examination.routes.len(), 3);
        assert!(examination.trust.is_trusted());
    }

    #[test]
    fn a_file_of_the_system_stays_one_when_its_certificates_cannot_be_looked_up() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "kernel.dll", &unsigned_executable());
        let mut unchecked = of_the_system();
        unchecked.revocation = Revocation::Unknown;
        let (verifier, _) = verifier(
            list_with_a_system(),
            Answers {
                catalog: valid(unchecked),
                ..Answers::default()
            },
        );
        let (examination, origin) = verifier.origin(&path);
        // Not enough to let a finding go …
        assert_eq!(reason(&examination.trust), Some(Reason::RevocationUnknown));
        // … and enough to leave the file where it is.
        assert_eq!(
            origin,
            Origin::OperatingSystem {
                publisher: "The System".to_owned(),
                route: Route::WindowsCatalog,
                revocation: Revocation::Unknown,
            }
        );
    }

    #[test]
    fn a_later_route_can_show_a_file_to_be_of_the_system() {
        // The file carries the signature of another listed publisher, which
        // settles trust at the first route. The package it is in belongs to
        // the system, and that is still found.
        let dir = tempfile::tempdir().expect("temporary folder");
        let root = package_folder(&dir, &[("tool.exe", &signed_executable())]);
        let (verifier, _) = verifier(
            list_with_a_system(),
            Answers {
                embedded: valid(listed()),
                package: valid(of_the_system()),
                ..Answers::default()
            },
        );
        let (examination, origin) = verifier.origin(&root.join("tool.exe"));
        assert_eq!(
            examination.trust,
            Trust::Trusted {
                publisher: "Example".to_owned(),
                route: Route::Embedded
            }
        );
        assert!(
            matches!(
                &origin,
                Origin::OperatingSystem { publisher, route: Route::Package, .. }
                    if publisher == "The System"
            ),
            "{origin:?}"
        );
    }

    #[test]
    fn other_files_are_not_of_the_system() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let signed = write(&dir, "tool.exe", &signed_executable());
        let unsigned = write(&dir, "plain.exe", &unsigned_executable());
        let text = write(&dir, "notes.txt", b"no executable at all");

        for (what, embedded) in [
            // On the list, trusted, and not marked as the system.
            ("another listed publisher", valid(listed())),
            ("a publisher that is not listed", valid(stranger())),
            // The system's names without the system's root.
            (
                "the names without the root",
                valid(signer("System Maker", "System Maker", false)),
            ),
            (
                "a signature that does not hold",
                Found::Invalid {
                    why: "the file was changed after it was signed".to_owned(),
                },
            ),
        ] {
            let (verifier, _) = verifier(
                list_with_a_system(),
                Answers {
                    embedded,
                    ..Answers::default()
                },
            );
            assert_eq!(verifier.origin(&signed).1, Origin::Elsewhere, "{what}");
        }

        let (silent, _) = verifier(list_with_a_system(), Answers::default());
        assert_eq!(silent.origin(&unsigned).1, Origin::Elsewhere);
        assert_eq!(silent.origin(&text).1, Origin::Elsewhere);

        // A list that marks nobody leaves nothing alone.
        let (unmarked, _) = verifier(
            list(),
            Answers {
                embedded: valid(listed()),
                ..Answers::default()
            },
        );
        assert_eq!(unmarked.origin(&signed).1, Origin::Elsewhere);
    }

    #[test]
    fn what_could_not_be_checked_is_unknown_and_not_a_no() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "kernel.dll", &unsigned_executable());
        let (deaf, _) = verifier(
            list_with_a_system(),
            Answers {
                catalog: Found::Failed {
                    why: "the catalogues could not be opened".to_owned(),
                },
                ..Answers::default()
            },
        );
        assert_eq!(
            deaf.origin(&path).1,
            Origin::Unknown {
                why: "the catalogues could not be opened".to_owned()
            }
        );

        // A route that failed does not hide what another route found.
        let root = package_folder(&dir, &[("bin\\helper.dll", &unsigned_executable())]);
        let (half_deaf, _) = verifier(
            list_with_a_system(),
            Answers {
                catalog: Found::Failed {
                    why: "the catalogues could not be opened".to_owned(),
                },
                package: valid(of_the_system()),
                ..Answers::default()
            },
        );
        assert!(matches!(
            half_deaf.origin(&root.join("bin").join("helper.dll")).1,
            Origin::OperatingSystem {
                route: Route::Package,
                ..
            }
        ));

        // A file that cannot be read.
        let (silent, _) = verifier(list_with_a_system(), Answers::default());
        let (examination, origin) = silent.origin(&dir.path().join("not-there.dll"));
        assert!(examination.routes.is_empty());
        assert!(matches!(origin, Origin::Unknown { .. }), "{origin:?}");
    }

    #[test]
    fn a_system_that_cannot_check_signatures_trusts_nothing() {
        struct Nowhere;
        impl Os for Nowhere {
            fn available(&self) -> bool {
                false
            }
            fn once_more(&self, _: &File) -> io::Result<File> {
                unreachable!("not asked")
            }
            fn embedded(&self, _: &File) -> Found {
                unreachable!("not asked")
            }
            fn catalog(&self, _: &File) -> Found {
                unreachable!("not asked")
            }
            fn package_signature(&self, _: &[u8]) -> Found {
                unreachable!("not asked")
            }
        }
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let verifier = Verifier::with_os(list(), Box::new(Nowhere));
        assert!(!verifier.available());
        assert_eq!(
            reason(&verifier.trust(&path, None)),
            Some(Reason::Unavailable)
        );
        // And it cannot tell a file of the system either, which is
        // another answer than "it is none".
        assert_eq!(verifier.origin(&path).1, Origin::Unavailable);
    }
}
