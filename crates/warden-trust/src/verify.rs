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

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use sha2::{Digest, Sha256};
use warden_engine::Rights;
use warden_engine::rights;

use crate::list::{Anchor, TrustList};
use crate::package::{self, BlockMap, PackageDigests, PackageFiles};
use crate::sigarea::{self, SignatureArea};
use crate::signature::{
    Examination, Found, Origin, Reason, Revocation, Route, RouteReport, Signer, Trust, hex,
};

/// How many packages are remembered. A survey goes through a package file
/// by file, and reading its block map once is enough.
const PACKAGES_REMEMBERED: usize = 16;

/// What Windows is asked. Everything else in the check is arithmetic and
/// the same on every system, which is what lets it be tested anywhere.
pub(crate) trait Os: Send + Sync {
    /// Whether signatures can be checked at all on this system.
    fn available(&self) -> bool {
        true
    }

    /// Asks about the signature inside an executable. `file` is open and
    /// cannot change.
    fn embedded(&self, path: &Path, file: &File) -> Found;

    /// Looks the file up in the catalogues of Windows and asks about the
    /// signature of a catalogue that lists it.
    fn catalog(&self, path: &Path, file: &File) -> Found;

    /// Asks about the signature of a package, given the bytes of the
    /// package's signature file.
    fn package_signature(&self, signature_file: &[u8]) -> Found;
}

/// How a check is to go about its work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Whether Windows may ask a certificate authority over the network
    /// if a certificate was revoked. Without it, only what Windows has
    /// stored from earlier checks is used, and a certificate that is not
    /// in that store counts as unknown.
    pub network: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { network: true }
    }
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
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Verifier")
            .field("publishers", &self.list.len())
            .field("available", &self.os.available())
            .finish()
    }
}

impl Verifier {
    /// Creates a verifier for this system that trusts the publishers on
    /// `list`.
    #[must_use]
    pub fn new(list: TrustList, options: Options) -> Self {
        Self::with_os(list, crate::system(options))
    }

    pub(crate) fn with_os(list: TrustList, os: Box<dyn Os>) -> Self {
        Self {
            list,
            os,
            packages: Mutex::new(HashMap::new()),
        }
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

    /// Checks one file and stops at the first route that makes it trusted.
    ///
    /// `scanned` is the SHA-256 the file had when it was scanned. If the
    /// file has another one now, it is not trusted: the answer would be
    /// about other bytes than the finding it is asked for.
    #[must_use]
    pub fn trust(&self, path: &Path, scanned: Option<&[u8; 32]>) -> Trust {
        self.examine(path, scanned, false).trust
    }

    /// [`trust`](Self::trust) on behalf of somebody who has fewer rights
    /// than the program: see [`examine_as`](Self::examine_as).
    #[must_use]
    pub fn trust_as(
        &self,
        path: &Path,
        scanned: Option<&[u8; 32]>,
        rights: Option<&dyn Rights>,
    ) -> Trust {
        self.examine_as(path, scanned, false, rights).trust
    }

    /// Checks one file and reports what each route found. With
    /// `every_route`, a route is tried even when an earlier one has
    /// already made the file trusted.
    #[must_use]
    pub fn examine(
        &self,
        path: &Path,
        scanned: Option<&[u8; 32]>,
        every_route: bool,
    ) -> Examination {
        self.examine_as(path, scanned, every_route, None)
    }

    /// [`examine`](Self::examine), with `rights` in place of the
    /// program's own wherever the check finds or opens something by its
    /// name: the file itself, and for a file in a package's folder the
    /// two files that describe the package. A service that checks for a
    /// caller hands in the caller's.
    ///
    /// Windows is asked with the program's own rights, about the file as
    /// it was opened and about bytes that were read. What a package is
    /// worth is not remembered from one such check to the next: what one
    /// caller's rights opened is not handed to another.
    #[must_use]
    pub fn examine_as(
        &self,
        path: &Path,
        scanned: Option<&[u8; 32]>,
        every_route: bool,
        rights: Option<&dyn Rights>,
    ) -> Examination {
        if !self.os.available() {
            return refused(
                None,
                Reason::Unavailable,
                "signatures can only be checked on Windows".to_owned(),
            );
        }
        let opened = match rights::with(rights, || open_for_check(path)) {
            Ok(opened) => opened,
            Err(error) => {
                return refused(
                    None,
                    Reason::NotChecked,
                    format!("the file was not opened: {}", package::not_taken_on(&error)),
                );
            }
        };
        let mut file = match opened {
            Ok(file) => file,
            Err(error) => {
                return refused(
                    None,
                    Reason::NotChecked,
                    format!(
                        "the file cannot be opened in a way that keeps it from changing during the check: {error}"
                    ),
                );
            }
        };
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
                    SignatureArea::Tidy => self.os.embedded(path, &file),
                },
                Route::WindowsCatalog => match &area {
                    SignatureArea::NoTable => self.os.catalog(path, &file),
                    SignatureArea::NotExecutable => Found::NotApplicable {
                        why: "the file is no Windows executable, and only those are looked up in the catalogues".to_owned(),
                    },
                    SignatureArea::Tidy | SignatureArea::Untidy(_) => Found::NotApplicable {
                        why: "the file has a signature table, which the hash in a catalogue does not cover".to_owned(),
                    },
                },
                // Where the package's folder is, is asked of the system
                // by name, so with the rights of whoever this is for.
                Route::Package => match rights::with(rights, || package::locate(path)) {
                    Ok(Some((folder, name))) => {
                        self.in_package(&folder, &name, &mut file, &sha256, rights)
                    }
                    Ok(None) => Found::Nothing,
                    Err(error) => Found::Failed {
                        why: format!(
                            "the file's package was not looked for: {}",
                            package::not_taken_on(&error)
                        ),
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

        let trust = trusted.unwrap_or_else(|| self.why_not(&area, &routes));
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
    #[must_use]
    pub fn origin(&self, path: &Path) -> (Examination, Origin) {
        let examination = self.examine(path, None, true);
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

    /// Says why no route made the file trusted, by the route that came
    /// closest.
    fn why_not(&self, area: &SignatureArea, routes: &[RouteReport]) -> Trust {
        let signed = routes.iter().filter_map(|report| match &report.found {
            Found::Valid { signer, .. } => Some((report.route, signer)),
            _ => None,
        });
        let mut not_listed = None;
        for (route, signer) in signed {
            if self.list.publisher_of(signer).is_some() {
                // On the list, so what kept it from counting is revocation.
                return Trust::NotTrusted {
                    reason: Reason::RevocationUnknown,
                    detail: format!(
                        "signed for {}, which is on the trust list, but it could not be found out whether a certificate of the chain was revoked",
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
        let detail = if *area == SignatureArea::NotExecutable {
            "the file is no Windows executable and no package vouches for it; signatures of other files are not looked for"
        } else {
            "no signature was found: not in the file, not in a catalogue of Windows, and not in a package"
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
    ) -> Found {
        let package = match rights {
            // Read afresh, with the rights at hand, and not kept: what
            // is remembered was opened with somebody's rights, and those
            // are not everybody's.
            Some(_) => Arc::new(self.read_package(folder, rights)),
            None => self.package(folder),
        };
        let (signer, digests, block_map) = match &*package {
            Package::Unusable(found) => return found.clone(),
            Package::Signed {
                signer,
                digests,
                block_map,
            } => (signer, digests, block_map),
        };
        let vouched_for = || Found::Valid {
            signer: signer.clone(),
            // The folder as it is written for people: the file was
            // found by the form of its path that a scan walks by.
            place: Some(warden_path::shown(folder).display().to_string()),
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

    /// What a package's folder is worth, looked up once and remembered.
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
        let files = match PackageFiles::read_as(folder, rights) {
            Ok(files) => files,
            Err(error) => {
                return Package::Unusable(Found::Invalid {
                    why: error.to_string(),
                });
            }
        };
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
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{Os, Verifier};
    use crate::list::TrustList;
    use crate::signature::{Certificate, Found, Revocation, Signer};

    /// The answers to give, and how often each question was asked.
    #[derive(Debug)]
    pub struct Answers {
        /// What the embedded route finds.
        pub embedded: Found,
        /// What the catalogue route finds.
        pub catalog: Found,
        /// What the signature of any package is worth.
        pub package: Found,
        /// How often the embedded route was asked.
        pub embedded_asked: AtomicUsize,
        /// How often the catalogue route was asked.
        pub catalog_asked: AtomicUsize,
        /// How often a package's signature was asked about.
        pub package_asked: AtomicUsize,
    }

    impl Default for Answers {
        fn default() -> Self {
            Self {
                embedded: Found::Nothing,
                catalog: Found::Nothing,
                package: Found::Nothing,
                embedded_asked: AtomicUsize::new(0),
                catalog_asked: AtomicUsize::new(0),
                package_asked: AtomicUsize::new(0),
            }
        }
    }

    impl Os for &'static Answers {
        fn embedded(&self, _: &Path, _: &File) -> Found {
            self.embedded_asked.fetch_add(1, Ordering::Relaxed);
            self.embedded.clone()
        }

        fn catalog(&self, _: &Path, _: &File) -> Found {
            self.catalog_asked.fetch_add(1, Ordering::Relaxed);
            self.catalog.clone()
        }

        fn package_signature(&self, _: &[u8]) -> Found {
            self.package_asked.fetch_add(1, Ordering::Relaxed);
            self.package.clone()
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
                },
                Certificate {
                    subject: "A root".to_owned(),
                    sha256: "22".repeat(32),
                },
            ],
            microsoft_root,
            revocation: Revocation::Checked,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::Engine as _;

    use super::stand_in::{Answers, signer, valid, verifier};
    use super::*;
    use crate::package::{
        BLOCK_BYTES, BLOCK_MAP_FILE, CONTENT_TYPES_FILE, SIGNATURE_FILE, unsigned_signature_file,
    };
    use crate::sigarea::{executable_with_table, table_with_signature};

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
        std::fs::create_dir_all(&root).expect("folder");
        let mut xml = String::from(
            "<BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" \
             HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\">",
        );
        for (name, content) in files {
            let path = root.join(name.replace('\\', "/"));
            std::fs::create_dir_all(path.parent().expect("inside the folder")).expect("folder");
            std::fs::write(&path, content).expect("file");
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
        std::fs::write(root.join(BLOCK_MAP_FILE), &xml).expect("file");
        // The two other files that describe a package, which the block map
        // does not list.
        std::fs::write(root.join(CONTENT_TYPES_FILE), CONTENT_TYPES).expect("file");
        std::fs::create_dir_all(root.join("AppxMetadata")).expect("folder");
        std::fs::write(
            root.join("AppxMetadata").join("CodeIntegrity.cat"),
            CATALOGUE,
        )
        .expect("file");
        let mut digests = b"APPX".to_vec();
        for (name, content) in [
            (b"AXCT", CONTENT_TYPES),
            (b"AXBM", xml.as_bytes()),
            (b"AXCI", CATALOGUE),
        ] {
            digests.extend_from_slice(name);
            digests.extend_from_slice(&Sha256::digest(content));
        }
        std::fs::write(root.join(SIGNATURE_FILE), unsigned_signature_file(&digests)).expect("file");
        root
    }

    const CONTENT_TYPES: &[u8] = b"<Types xmlns=\"http://example.test/content-types\"/>";
    const CATALOGUE: &[u8] = b"stands in for a catalogue of the package's executables";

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
    /// insists on being asked with the program's own rights.
    struct AskedAsItself(&'static Answers);

    impl Os for AskedAsItself {
        fn embedded(&self, path: &Path, file: &File) -> Found {
            assert!(!ON.get(), "Windows was asked with the rights on");
            self.0.embedded(path, file)
        }

        fn catalog(&self, path: &Path, file: &File) -> Found {
            assert!(!ON.get(), "Windows was asked with the rights on");
            self.0.catalog(path, file)
        }

        fn package_signature(&self, signature_file: &[u8]) -> Found {
            assert!(!ON.get(), "Windows was asked with the rights on");
            self.0.package_signature(signature_file)
        }
    }

    fn verifier_asked_as_itself(answers: Answers) -> (Verifier, &'static Answers) {
        let answers: &'static Answers = Box::leak(Box::new(answers));
        (
            Verifier::with_os(list(), Box::new(AskedAsItself(answers))),
            answers,
        )
    }

    #[test]
    fn for_somebody_else_the_file_is_opened_with_their_rights() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let (verifier, answers) = verifier_asked_as_itself(Answers {
            embedded: valid(listed()),
            ..Answers::default()
        });
        let rights = Counted::that_last(usize::MAX);

        let trust = verifier.trust_as(&path, None, Some(&rights));
        assert!(trust.is_trusted(), "{trust:?}");
        // One opening by name, and that with the rights on. Windows was
        // asked about the open file, with the program's own: the
        // stand-in for it checks that.
        assert_eq!(rights.taken(), 1);
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn without_their_rights_nothing_is_opened_for_somebody_else() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let path = write(&dir, "tool.exe", &signed_executable());
        let (verifier, answers) = verifier_asked_as_itself(Answers {
            embedded: valid(listed()),
            ..Answers::default()
        });
        let rights = Counted::that_last(0);

        // Not trusted, and not because of anything about the file: it
        // was not looked at, with nobody's rights.
        let trust = verifier.trust_as(&path, None, Some(&rights));
        assert_eq!(
            trust,
            Trust::NotTrusted {
                reason: Reason::NotChecked,
                detail: "the file was not opened: the rights that the scan reads with could not \
                         be taken on: the stand-in refuses"
                    .to_owned(),
            }
        );
        assert_eq!(rights.taken(), 0);
        assert_eq!(answers.embedded_asked.load(Ordering::Relaxed), 0);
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

        // The file, the search for the package's folder, and the two
        // files that describe the package: four things found or opened
        // by name, each with the rights on.
        let trust = verifier.trust_as(&file, None, Some(&rights));
        assert!(trust.is_trusted(), "{trust:?}");
        assert_eq!(rights.taken(), 4);
        assert_eq!(answers.package_asked.load(Ordering::Relaxed), 1);

        // The next check for somebody reads the package again: what one
        // caller's rights opened is not handed to the next caller.
        let trust = verifier.trust_as(&file, None, Some(&rights));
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
        let rights = Counted::that_last(1);
        let examination = verifier.examine_as(&file, None, false, Some(&rights));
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
        let examination = verifier.examine_as(&file, None, false, Some(&rights));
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
            fn embedded(&self, _: &Path, _: &File) -> Found {
                unreachable!("not asked")
            }
            fn catalog(&self, _: &Path, _: &File) -> Found {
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
