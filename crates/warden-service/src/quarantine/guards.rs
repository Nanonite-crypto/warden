//! A last look at a file before the service takes it.
//!
//! Taking the wrong file can be undone, unless the file is one that
//! the computer needs in order to start. So two guards look at every
//! file that is about to go, and each can say that it should stay:
//!
//! - a file that is part of the operating system, known by who signed
//!   it;
//! - a driver that Windows loads while it starts, whoever made it,
//!   known by what the registry says.
//!
//! They are the guards of `warden quarantine`, with one difference:
//! each is handed the file open, and answers for what is held. Nothing
//! is opened by a name for a guard here, and nothing is asked by one.
//! Each has a word with which a caller waves a file past it, as today.
//!
//! The check of who signed a file asks nobody over the network, on
//! purpose: a file of Windows whose certificates cannot be looked up is
//! still a file of Windows. Where it cannot be found out, the file
//! stays: not knowing is no reason to take it.

use std::fmt;
use std::fs::File;
use std::path::Path;

use warden_engine::ByName;
use warden_ipc::Past;
use warden_trust::{Origin, Verifier};

/// Which guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Which {
    /// The one for files that are part of the operating system.
    SystemFiles,
    /// The one for drivers that Windows loads while it starts.
    BootDrivers,
}

impl Which {
    /// The word that takes a file past this guard, as the command line
    /// has it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::SystemFiles => "--even-if-signed-by-windows",
            Self::BootDrivers => "--even-if-loaded-at-boot",
        }
    }

    /// Whether a caller who waves a file past `past` waves it past this
    /// guard.
    #[must_use]
    pub const fn is_waved(self, past: Past) -> bool {
        match self {
            Self::SystemFiles => past.system_files,
            Self::BootDrivers => past.boot_drivers,
        }
    }
}

/// What a guard says about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing speaks against taking the file.
    Take {
        /// SHA-256 of the content that the guard read, if it read the
        /// file: the file is taken only if this is the content that
        /// gets copied.
        sha256: Option<[u8; 32]>,
    },
    /// The file should stay where it is: why, in words that go after
    /// "was left where it is:".
    Leave(String),
}

/// A guard of the service's quarantine.
pub trait Guard: Send + Sync + fmt::Debug {
    /// Which one it is.
    fn which(&self) -> Which;

    /// Looks at the file that is held as `open`, which really lies at
    /// `written`: the place as the system said it of the open file,
    /// written for a person.
    ///
    /// The guard may read through `open`, and leaves its place in the
    /// file wherever the reading ended.
    fn look_at(&self, open: &File, written: &Path) -> Verdict;
}

/// The guard for files that are part of the operating system: a file
/// with a signature of a publisher that the trust list marks so stays
/// where it is.
pub struct SystemFiles {
    verifier: Verifier,
}

impl fmt::Debug for SystemFiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemFiles").finish_non_exhaustive()
    }
}

impl SystemFiles {
    /// The guard, asking `verifier`, which is to be one that asks
    /// nobody over the network. It is asked in the way that goes by no
    /// name: nothing is opened by a name for this guard.
    #[must_use]
    pub fn asking(verifier: Verifier) -> Self {
        Self { verifier }
    }
}

impl Guard for SystemFiles {
    fn which(&self) -> Which {
        Which::SystemFiles
    }

    fn look_at(&self, open: &File, _written: &Path) -> Verdict {
        let (examination, origin) = self.verifier.origin_held(open, ByName::Never);
        match origin {
            Origin::OperatingSystem {
                publisher, route, ..
            } => Verdict::Leave(format!(
                "it is part of the operating system (signed for {publisher}, found in {})",
                route.in_words()
            )),
            // Not knowing is no reason to take the file: where Windows
            // cannot be asked, every file of Windows would pass.
            Origin::Unknown { why } => Verdict::Leave(format!(
                "it could not be checked whether it is part of the operating system ({why})"
            )),
            // On a system without such signatures there is nothing to
            // guard, and nothing was read.
            Origin::Elsewhere | Origin::Unavailable => Verdict::Take {
                sha256: examination.sha256_bytes(),
            },
        }
    }
}

/// The guard for drivers that Windows loads while it starts: such a
/// file stays where it is, whoever made it.
///
/// Which files those are is in the registry, which every user can
/// read. It is read anew for every file, with the service's own
/// rights, and nothing is changed. What it says is compared with where
/// the held file really is, as the system writes that place: in its
/// full names. A driver whose key writes its path in the short names
/// of an older Windows is not known by this comparison, and telling
/// would take a question by a name, which is not asked here.
#[derive(Debug, Clone, Copy, Default)]
pub struct BootDrivers;

impl Guard for BootDrivers {
    fn which(&self) -> Which {
        Which::BootDrivers
    }

    fn look_at(&self, _open: &File, written: &Path) -> Verdict {
        let (drivers, problems) = warden_autostart::boot_drivers_here();
        // A registry that could not be read is no list of drivers: the
        // file stays, as with the first guard.
        if let Some(problem) = problems.first() {
            return Verdict::Leave(format!(
                "it could not be checked whether Windows loads it while it starts ({problem})"
            ));
        }
        let file = warden_autostart::Spellings::new([written.to_string_lossy().into_owned()]);
        match drivers.iter().find(|driver| driver.is_file(&file)) {
            Some(driver) => Verdict::Leave(format!(
                "Windows loads it as the driver {} while it starts",
                driver.name
            )),
            // Nothing was read, so there is no content to hold the file
            // to.
            None => Verdict::Take { sha256: None },
        }
    }
}

/// The guards that the service has on the computer that it runs on:
/// both, in the order in which the command line asks them.
///
/// The first asks a check of who signed a file that is made here: one
/// that asks nobody over the network, and that looks for no package of
/// the file. A package is found by the folders above a file and
/// vouched for by two files in it, and those would have to be opened
/// by a name, or with the service's own rights: neither is done for
/// the quarantine. So a file that only its package says is part of
/// the operating system is not known to this guard. A file that
/// carries its signature, and one that a catalog of Windows names, is.
///
/// # Errors
///
/// If the list of publishers that is part of the program cannot be
/// read, which a test guards against.
pub fn of_this_computer() -> Result<Vec<std::sync::Arc<dyn Guard>>, String> {
    let list = warden_trust::TrustList::builtin()
        .map_err(|error| format!("the built-in trust list is broken: {error}"))?;
    let verifier = Verifier::new(list, warden_trust::Options { network: false });
    Ok(vec![
        std::sync::Arc::new(BootDrivers),
        std::sync::Arc::new(SystemFiles::asking(verifier)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_guard_has_the_word_that_the_command_line_has_for_it() {
        assert_eq!(Which::SystemFiles.word(), "--even-if-signed-by-windows");
        assert_eq!(Which::BootDrivers.word(), "--even-if-loaded-at-boot");
        let neither = Past::default();
        let first = Past {
            system_files: true,
            boot_drivers: false,
        };
        let second = Past {
            system_files: false,
            boot_drivers: true,
        };
        assert!(!Which::SystemFiles.is_waved(neither));
        assert!(!Which::BootDrivers.is_waved(neither));
        assert!(Which::SystemFiles.is_waved(first));
        assert!(!Which::BootDrivers.is_waved(first));
        assert!(!Which::SystemFiles.is_waved(second));
        assert!(Which::BootDrivers.is_waved(second));
    }

    #[test]
    fn the_guards_of_this_computer_are_both_and_the_one_for_drivers_is_asked_first() {
        let guards = of_this_computer().unwrap();
        let which: Vec<Which> = guards.iter().map(|guard| guard.which()).collect();
        assert_eq!(which, [Which::BootDrivers, Which::SystemFiles]);
        // A file of the tests is no part of any operating system. On
        // Windows the check reads it, and the file is held to what was
        // read; elsewhere there is nothing to check.
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("plain.txt");
        std::fs::write(&path, b"content").unwrap();
        let open = File::open(&path).unwrap();
        let said = guards[1].look_at(&open, &path);
        if cfg!(windows) {
            assert_eq!(
                said,
                Verdict::Take {
                    sha256: Some(warden_engine::sha256(b"content"))
                }
            );
        } else {
            assert_eq!(said, Verdict::Take { sha256: None });
        }
    }

    #[test]
    fn where_nothing_starts_with_the_computer_the_guard_for_drivers_takes_every_file() {
        // On Windows the registry of the machine that runs the tests
        // answers, and a file in a folder of the tests is no driver of
        // it. Elsewhere there are no such drivers.
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("no-driver.sys");
        std::fs::write(&path, b"content").unwrap();
        let open = File::open(&path).unwrap();
        assert_eq!(
            BootDrivers.look_at(&open, &path),
            Verdict::Take { sha256: None }
        );
    }
}
