//! The check as the scan engine asks for it.

use std::fs::File;

use warden_engine::{ByName, NetworkUse, Sha256, TrustAnswer, TrustCheck, TrustCheckInfo};

use crate::signature::Trust;
use crate::verify::{Network, Verifier};

/// The way of using the network in the engine's words, which name no
/// system.
impl From<Network> for NetworkUse {
    fn from(network: Network) -> Self {
        match network {
            Network::Never => Self::Never,
            Network::AboutListed => Self::ListedSigners,
            Network::AsWindowsSeesFit => Self::AsTheSystemSeesFit,
        }
    }
}

impl TrustCheck for Verifier {
    fn describe(&self) -> TrustCheckInfo {
        TrustCheckInfo {
            available: self.available(),
            trust_list: self.list().digest().to_owned(),
            publishers: self.list().len() as u64,
            network: self.network().into(),
        }
    }

    /// Checks the file that is open and stops at the first route that
    /// makes it trusted. A file that has other content now than
    /// `sha256` says is not trusted.
    fn check(&self, open: &File, sha256: &Sha256, by_name: ByName<'_>) -> TrustAnswer {
        self.check_while(open, sha256, by_name, &|| false)
    }

    /// The same for a scan that can be stopped. A check that asks an
    /// authority about a certificate waits for no answer once `stopped`
    /// says that its scan was.
    fn check_while(
        &self,
        open: &File,
        sha256: &Sha256,
        by_name: ByName<'_>,
        stopped: &dyn Fn() -> bool,
    ) -> TrustAnswer {
        match self
            .examine_open_while(open, Some(sha256), false, by_name, stopped)
            .trust
        {
            Trust::Trusted { publisher, route } => TrustAnswer::Trusted {
                detail: format!("signed for {publisher}, found in {}", route.in_words()),
                publisher,
                route: route.as_str().into(),
            },
            Trust::NotTrusted { reason, detail } => TrustAnswer::NotTrusted {
                reason: reason.as_str().into(),
                detail,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::list::TrustList;
    use crate::sigarea::executable_with_table;
    use crate::verify::stand_in::{Answers, signer, valid, verifier};

    fn signed_by_microsoft() -> Answers {
        Answers {
            catalog: valid(signer(
                "Microsoft Corporation",
                "Microsoft Corporation",
                true,
            )),
            ..Answers::default()
        }
    }

    #[test]
    fn the_engine_gets_the_answer_in_its_own_terms() {
        let dir = tempfile::tempdir().expect("a temporary folder");
        let path = dir.path().join("tool.exe");
        let content = executable_with_table(&[]);
        std::fs::write(&path, &content).expect("writing a file");
        let scanned: [u8; 32] = Sha256::digest(&content).into();

        // As a scan has the file: open, read to its end.
        let open = std::fs::File::open(&path).expect("the file, open");
        let by_name = ByName::AsItself(&path);

        let list = TrustList::builtin().expect("the built-in list");
        let (signed, answers) = verifier(list, signed_by_microsoft());
        assert_eq!(
            signed.check(&open, &scanned, by_name),
            TrustAnswer::Trusted {
                publisher: "Microsoft Corporation".to_owned(),
                route: "windows_catalog".into(),
                detail: "signed for Microsoft Corporation, found in a catalogue of Windows"
                    .to_owned(),
            }
        );

        // The file was opened once more for it, from the open file.
        assert_eq!(
            answers
                .opened_once_more
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        // The answer has to be about the content that was scanned.
        let other = [0u8; 32];
        let answer = signed.check(&open, &other, by_name);
        assert!(
            matches!(&answer, TrustAnswer::NotTrusted { reason, .. } if reason == "changed"),
            "{answer:?}"
        );

        // Nobody on an empty list is trusted, whatever the signature.
        let (nobody, _) = verifier(TrustList::empty(), signed_by_microsoft());
        let answer = nobody.check(&open, &scanned, by_name);
        assert!(
            matches!(
                &answer,
                TrustAnswer::NotTrusted { reason, detail }
                    if reason == "not_listed" && detail.contains("Microsoft Corporation")
            ),
            "{answer:?}"
        );
    }

    #[test]
    fn the_description_names_the_list() {
        let list = TrustList::builtin().expect("the built-in list");
        let digest = list.digest().to_owned();
        let publishers = list.len() as u64;
        let (verifier, _) = verifier(list, Answers::default());
        let info = verifier.describe();
        assert!(info.available);
        assert_eq!(info.trust_list, digest);
        assert_eq!(info.publishers, publishers);
        assert_eq!(info.trust_list.len(), 64);

        // The real thing says whether it can work on this system.
        let real = Verifier::new(
            TrustList::builtin().expect("the built-in list"),
            crate::Options::default(),
        );
        assert_eq!(real.describe().available, cfg!(windows));
    }

    /// A report has to say whom its check asked: a check that asks
    /// nobody vouches for fewer files than one that asks, on the same
    /// computer and on the same day.
    #[test]
    fn the_description_says_whom_the_check_asks() {
        for (network, says) in [
            (Network::Never, NetworkUse::Never),
            (Network::AboutListed, NetworkUse::ListedSigners),
            (Network::AsWindowsSeesFit, NetworkUse::AsTheSystemSeesFit),
        ] {
            let real = Verifier::new(
                TrustList::builtin().expect("the built-in list"),
                crate::Options { network },
            );
            assert_eq!(real.network(), network);
            assert_eq!(real.describe().network, says);
        }
        // What a program gets when it names no way is Windows' own.
        assert_eq!(crate::Options::default().network, Network::AsWindowsSeesFit);

        // A stand-in for the system asks nobody, and one that is made
        // to ask about listed signers says that.
        let list = || TrustList::builtin().expect("the built-in list");
        let (stands_in, _) = verifier(list(), Answers::default());
        assert_eq!(stands_in.describe().network, NetworkUse::Never);
        let asks = stands_in.asking_about_listed(crate::asking::Asking::new());
        assert_eq!(asks.describe().network, NetworkUse::ListedSigners);
    }
}
