//! When a check asks an authority whether a certificate was revoked.
//!
//! A check that goes [the second of the three ways](crate::Network)
//! asks Windows about a signature with what Windows has stored. Only
//! where that finds a signature of a listed publisher to hold, and
//! Windows cannot say whether a certificate of its chain was revoked,
//! is anybody asked over the network: the authority that issued each
//! certificate of the signer's chain, about that certificate. Windows
//! stores what comes back, and is then asked once more, without the
//! network, and what it says is the answer.
//!
//! This module is the middle of that: who is asked when, by rules that
//! are the same on every system. It asks nobody itself. A question is a
//! function that it is handed, and what Windows makes of an answer is
//! not its business.
//!
//! - **One question at a time.** A check that needs one waits for its
//!   turn, and stops waiting when its scan is stopped.
//! - **A certificate is asked about once in a quarter of an hour**,
//!   whatever came of it.
//! - **One address that is dead rests its own certificate.** Nothing is
//!   asked of anybody for a minute only after two questions in a row,
//!   about certificates of different issuers, each waited a second or
//!   more for nothing: that is a computer without a network.
//! - **A question whose scan was stopped has no result.** It is not an
//!   answer and not the lack of one, and nothing is remembered of it.
//! - **Windows is asked once more** only if every certificate of the
//!   chain has an answer and one of those answers is newer than the
//!   file's first question to Windows. So a file that waited while
//!   another file's question fetched what both need hears what Windows
//!   knows now, and a file that Windows could tell nothing new is not
//!   asked about twice.
//!
//! And **which computers may be asked** is the trust list's to say:
//! [`may_ask`] holds the addresses that Windows would use for a
//! certificate against the computers that the publisher's entry names.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::signature::Certificate;

/// How long it is remembered what came of a question about a
/// certificate. It is not asked about again before.
pub(crate) const REMEMBERED_FOR: Duration = Duration::from_secs(15 * 60);

/// How long nothing is asked of anybody, after two questions in a row
/// that waited for nothing.
pub(crate) const REST: Duration = Duration::from_secs(60);

/// From how long on a question without an answer is one that waited. A
/// computer that says at once that it has nothing costs no time.
pub(crate) const WAITED: Duration = Duration::from_secs(1);

/// How long a question about one certificate may take, for all of the
/// certificate's addresses together.
pub(crate) const LIMIT: Duration = Duration::from_secs(6);

/// About how many certificates it is remembered what came of a
/// question.
const REMEMBERED: usize = 1_000;

/// How often a check that waits for its turn looks whether its scan
/// was stopped.
const LOOK: Duration = Duration::from_millis(50);

/// What a check is told when its scan was stopped.
const STOPPED: &str = "the scan was stopped before the authority was asked";

/// What came of a question about one certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// The authority says that the certificate is not revoked.
    NotRevoked,
    /// The authority says that it is revoked. What that means for a
    /// signature is Windows' to say, which knows when it was made.
    Revoked,
    /// Nothing can be asked about this certificate: it names no place
    /// to ask, or a computer that the list does not name. With why.
    NothingToAsk(String),
    /// No answer came. With why.
    NoAnswer(String),
    /// The scan was stopped while the question was out. It has no
    /// result.
    Stopped,
}

/// What a check does after its questions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Every certificate of the chain has an answer, and one of them
    /// is newer than the file's first question to Windows: Windows is
    /// to be asked once more.
    AskWindowsAgain,
    /// Windows is not asked again, and what it said stands. With why,
    /// for a person to read.
    Stays(String),
}

/// A clock that does not jump: how long it has run.
pub(crate) trait Clock: Send + Sync {
    /// The time since the clock began.
    fn now(&self) -> Duration;
}

/// The computer's own count of time, which no setting of its clock
/// moves.
struct Running(Instant);

impl Clock for Running {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// What came of the last question about a certificate.
#[derive(Debug, Clone)]
enum Came {
    /// An answer, with its number among all answers.
    Answer(u64),
    /// No answer, or nothing to ask. With why.
    Nothing(String),
}

/// A certificate and its issuer, each by its SHA-256. One certificate
/// can be handed over with two issuers, and a question is about both.
type Key = (String, String);

#[derive(Default)]
struct State {
    /// Whether a question is out.
    asking: bool,
    /// How many answers there have been.
    answers: u64,
    remembered: HashMap<Key, (Duration, Came)>,
    /// The keys of what is remembered, the oldest first.
    oldest_first: VecDeque<Key>,
    /// The issuer of the last question that waited for nothing, if
    /// nothing was answered since.
    waited_for_nothing: Option<String>,
    /// Until when nothing is asked of anybody.
    rests_until: Option<Duration>,
}

impl State {
    fn remember(&mut self, key: Key, at: Duration, came: Came) {
        if self.remembered.insert(key.clone(), (at, came)).is_none() {
            self.oldest_first.push_back(key);
            if self.oldest_first.len() > REMEMBERED
                && let Some(oldest) = self.oldest_first.pop_front()
            {
                self.remembered.remove(&oldest);
            }
        }
    }
}

/// The check's memory of what it asked, and the turn to ask.
pub(crate) struct Asking {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    turn: Condvar,
}

impl std::fmt::Debug for Asking {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.lock();
        formatter
            .debug_struct("Asking")
            .field("answers", &state.answers)
            .field("remembered", &state.remembered.len())
            .finish()
    }
}

impl Asking {
    /// By the computer's own count of time.
    pub(crate) fn new() -> Self {
        Self::by(Arc::new(Running(Instant::now())))
    }

    /// By a clock that it is handed.
    pub(crate) fn by(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            state: Mutex::new(State::default()),
            turn: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many answers there have been. A check notes this before its
    /// first question to Windows about a file, and hands it back with
    /// its questions: see [`about`](Self::about).
    pub(crate) fn answers(&self) -> u64 {
        self.lock().answers
    }

    /// Asks about every certificate of `chain` below its last, each
    /// with the one after it as its issuer, where the rules allow a
    /// question, and says whether Windows is to be asked once more.
    ///
    /// `since` is the count of answers before the file's first question
    /// to Windows. `stopped` says whether the scan was stopped, and
    /// `ask` puts one question: it is called with nothing held, one
    /// call at a time over all threads.
    pub(crate) fn about(
        &self,
        chain: &[Certificate],
        since: u64,
        stopped: &dyn Fn() -> bool,
        ask: &dyn Fn(&Certificate, &Certificate) -> Asked,
    ) -> Outcome {
        if chain.len() < 2 {
            return Outcome::Stays(
                "the chain has no certificate above the signer's to ask about it with".to_owned(),
            );
        }
        let Some(turn) = self.take_turn(stopped) else {
            return Outcome::Stays(STOPPED.to_owned());
        };
        let mut newest = 0;
        for pair in chain.windows(2) {
            match turn.one(&pair[0], &pair[1], stopped, ask) {
                Ok(number) => newest = newest.max(number),
                // The first certificate without an answer ends it: the
                // chain cannot be known then, whatever the others say.
                Err(why) => return Outcome::Stays(why),
            }
        }
        drop(turn);
        if newest > since {
            Outcome::AskWindowsAgain
        } else {
            Outcome::Stays(
                "the authority had answered before this file was looked at, and Windows does not know all the same"
                    .to_owned(),
            )
        }
    }

    /// Waits until no question is out, and takes the turn. `None` if
    /// the scan was stopped first: whoever has the turn is left alone.
    fn take_turn(&self, stopped: &dyn Fn() -> bool) -> Option<Turn<'_>> {
        let mut state = self.lock();
        loop {
            if stopped() {
                return None;
            }
            if !state.asking {
                state.asking = true;
                return Some(Turn(self));
            }
            state = self
                .turn
                .wait_timeout(state, LOOK)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// The turn to ask. It is given back when this is dropped, also when a
/// question does not come back as it should.
struct Turn<'a>(&'a Asking);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.lock().asking = false;
        self.0.turn.notify_all();
    }
}

impl Turn<'_> {
    /// One certificate: what is remembered of it, or a question. The
    /// number of its answer among all answers, or why there is none.
    fn one(
        &self,
        certificate: &Certificate,
        issuer: &Certificate,
        stopped: &dyn Fn() -> bool,
        ask: &dyn Fn(&Certificate, &Certificate) -> Asked,
    ) -> Result<u64, String> {
        let asking = self.0;
        let key = (certificate.sha256.clone(), issuer.sha256.clone());
        let began = {
            let state = asking.lock();
            let now = asking.clock.now();
            if let Some((at, came)) = state.remembered.get(&key)
                && now.saturating_sub(*at) < REMEMBERED_FOR
            {
                return match came {
                    Came::Answer(number) => Ok(*number),
                    Came::Nothing(why) => Err(format!(
                        "{why}; that was {} ago, and a certificate is asked about once in a quarter of an hour",
                        in_words(now.saturating_sub(*at))
                    )),
                };
            }
            if state.rests_until.is_some_and(|until| now < until) {
                return Err(
                    "two questions in a row waited for nothing, and nobody is asked for a minute after that"
                        .to_owned(),
                );
            }
            now
        };
        if stopped() {
            return Err(STOPPED.to_owned());
        }
        // With nothing held: a question can take its whole limit.
        let came = ask(certificate, issuer);
        let mut state = asking.lock();
        let now = asking.clock.now();
        match came {
            // Nobody's answer, and nothing to remember: whoever comes
            // next asks for itself.
            Asked::Stopped => Err(STOPPED.to_owned()),
            Asked::NotRevoked | Asked::Revoked => {
                state.answers += 1;
                let number = state.answers;
                state.remember(key, now, Came::Answer(number));
                state.waited_for_nothing = None;
                Ok(number)
            }
            Asked::NothingToAsk(why) => {
                state.remember(key, now, Came::Nothing(why.clone()));
                Err(why)
            }
            Asked::NoAnswer(why) => {
                state.remember(key, now, Came::Nothing(why.clone()));
                if now.saturating_sub(began) >= WAITED {
                    match state.waited_for_nothing.take() {
                        // The second in a row, and of another issuer:
                        // this is no single authority that is down.
                        Some(other) if other != issuer.sha256 => {
                            state.rests_until = Some(now + REST);
                        }
                        _ => state.waited_for_nothing = Some(issuer.sha256.clone()),
                    }
                }
                Err(why)
            }
        }
    }
}

/// A length of time for a sentence: seconds below a minute, minutes
/// from there.
fn in_words(time: Duration) -> String {
    match time.as_secs() {
        0 => "a moment".to_owned(),
        1 => "a second".to_owned(),
        seconds @ 2..=59 => format!("{seconds} seconds"),
        60..=119 => "a minute".to_owned(),
        seconds => format!("{} minutes", seconds / 60),
    }
}

/// One address that Windows would use for a question about a
/// certificate, taken apart by Windows' own reader of addresses.
// Windows' side of a question brings the addresses, with the next
// step of this piece. Until then only the tests have any.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Address {
    /// As it stands in the certificate.
    pub text: String,
    /// What Windows read it as. `None` if it could not.
    pub parts: Option<Parts>,
}

/// The parts of an address that decide whether it may be called.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Parts {
    /// Whether it is an address for plain HTTP. Nothing else is called.
    pub http: bool,
    /// The computer's name.
    pub computer: String,
    /// The port.
    pub port: u16,
    /// Whether a name or a password stands in front of the computer.
    pub login: bool,
}

/// Whether a certificate may be asked about: whether every address
/// that Windows would use for it is at a computer that the publisher's
/// entry on the trust list names.
///
/// An entry names a computer by its full name, with a port where it is
/// not 80. The name is compared whole, with no regard for upper and
/// lower case, and nothing stands for "any".
///
/// # Errors
///
/// With why not, for a person to read.
#[allow(dead_code)]
pub(crate) fn may_ask(addresses: &[Address], computers: &[String]) -> Result<(), String> {
    if computers.is_empty() {
        return Err(
            "the trust list names no computer that may be asked about this publisher's certificates"
                .to_owned(),
        );
    }
    if addresses.is_empty() {
        return Err("the certificate names no place to ask".to_owned());
    }
    for address in addresses {
        let shown = shorten(&address.text);
        let Some(parts) = &address.parts else {
            return Err(format!(
                "the certificate names {shown}, which cannot be read as an address"
            ));
        };
        if !parts.http {
            return Err(format!(
                "the certificate names {shown}, and only an address for plain HTTP is called"
            ));
        }
        if parts.login {
            return Err(format!(
                "the certificate names {shown}, which has a name or a password in it"
            ));
        }
        let named = computers.iter().any(|entry| {
            let (name, port) = match entry.rsplit_once(':') {
                Some((name, port)) => (name, port.parse().unwrap_or(0)),
                None => (entry.as_str(), 80),
            };
            parts.port == port && parts.computer.eq_ignore_ascii_case(name)
        });
        if !named {
            return Err(format!(
                "the certificate names {shown}, and the trust list does not name that computer for this publisher"
            ));
        }
    }
    Ok(())
}

/// An address for a sentence: cut short, and without what a terminal
/// would act on.
#[allow(dead_code)]
fn shorten(text: &str) -> String {
    let mut short: String = text
        .chars()
        .take(120)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    if text.chars().count() > 120 {
        short.push('…');
    }
    short
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc;

    use super::*;
    use crate::signature::Encoded;

    /// A clock that a test turns.
    #[derive(Default)]
    pub(crate) struct Turned(AtomicU64);

    impl Turned {
        pub(crate) fn forward(&self, by: Duration) {
            self.0.fetch_add(by.as_millis() as u64, Ordering::SeqCst);
        }
    }

    impl Clock for Turned {
        fn now(&self) -> Duration {
            Duration::from_millis(self.0.load(Ordering::SeqCst))
        }
    }

    fn certificate(name: &str) -> Certificate {
        Certificate {
            subject: name.to_owned(),
            sha256: name.to_owned(),
            encoded: Encoded::default(),
        }
    }

    /// A chain by the names of its certificates, the signer's first.
    fn chain(names: &[&str]) -> Vec<Certificate> {
        names.iter().map(|name| certificate(name)).collect()
    }

    fn never() -> bool {
        false
    }

    fn asking() -> (Asking, Arc<Turned>) {
        let clock = Arc::new(Turned::default());
        (Asking::by(clock.clone()), clock)
    }

    fn stays(outcome: &Outcome) -> &str {
        match outcome {
            Outcome::Stays(why) => why,
            Outcome::AskWindowsAgain => panic!("Windows is to be asked again"),
        }
    }

    #[test]
    fn every_certificate_below_the_last_is_asked_about_with_the_one_above_it() {
        let (asking, _) = asking();
        let asked = Mutex::new(Vec::new());
        let outcome = asking.about(
            &chain(&["signer", "authority", "root"]),
            asking.answers(),
            &never,
            &|certificate, issuer| {
                asked
                    .lock()
                    .unwrap()
                    .push((certificate.subject.clone(), issuer.subject.clone()));
                Asked::NotRevoked
            },
        );
        assert_eq!(outcome, Outcome::AskWindowsAgain);
        assert_eq!(
            *asked.lock().unwrap(),
            [
                ("signer".to_owned(), "authority".to_owned()),
                ("authority".to_owned(), "root".to_owned()),
            ]
        );
        // Nobody can be asked about a certificate that stands alone.
        let outcome = asking.about(&chain(&["alone"]), 0, &never, &|_, _| {
            panic!("nobody is asked")
        });
        assert!(
            stays(&outcome).contains("no certificate above"),
            "{outcome:?}"
        );
    }

    #[test]
    fn an_authority_that_calls_a_certificate_revoked_has_answered() {
        // What a revoked certificate means for a signature is Windows'
        // to say, so Windows is asked again.
        let (asking, _) = asking();
        let outcome = asking.about(&chain(&["signer", "root"]), 0, &never, &|_, _| {
            Asked::Revoked
        });
        assert_eq!(outcome, Outcome::AskWindowsAgain);
    }

    #[test]
    fn the_first_certificate_without_an_answer_ends_the_questions_about_its_chain() {
        let (asking, _) = asking();
        let asked = AtomicUsize::new(0);
        let outcome = asking.about(
            &chain(&["signer", "authority", "root"]),
            0,
            &never,
            &|_, _| {
                asked.fetch_add(1, Ordering::SeqCst);
                Asked::NoAnswer("the authority did not answer".to_owned())
            },
        );
        assert_eq!(stays(&outcome), "the authority did not answer");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_certificate_is_asked_about_once_in_a_quarter_of_an_hour_whatever_came_of_it() {
        let (asking, clock) = asking();
        let asked = AtomicUsize::new(0);
        let answer = |_: &Certificate, _: &Certificate| {
            asked.fetch_add(1, Ordering::SeqCst);
            Asked::NotRevoked
        };
        let chain = chain(&["signer", "root"]);

        let since = asking.answers();
        assert_eq!(
            asking.about(&chain, since, &never, &answer),
            Outcome::AskWindowsAgain
        );
        // Ten thousand more files of that publisher, in the same
        // quarter of an hour: nobody is asked again. Each of them
        // began after the answer, so Windows is not asked twice
        // about any of them either.
        for _ in 0..10_000 {
            let since = asking.answers();
            let outcome = asking.about(&chain, since, &never, &answer);
            assert!(
                stays(&outcome).contains("had answered before"),
                "{outcome:?}"
            );
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);

        clock.forward(REMEMBERED_FOR - Duration::from_secs(1));
        let _ = asking.about(&chain, asking.answers(), &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        clock.forward(Duration::from_secs(1));
        assert_eq!(
            asking.about(&chain, asking.answers(), &never, &answer),
            Outcome::AskWindowsAgain
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2);

        // And the same for a question that nobody answered.
        let silent = [certificate("another"), certificate("root")];
        let unanswered = AtomicUsize::new(0);
        let nothing = |_: &Certificate, _: &Certificate| {
            unanswered.fetch_add(1, Ordering::SeqCst);
            Asked::NoAnswer("no answer".to_owned())
        };
        assert_eq!(
            stays(&asking.about(&silent, 0, &never, &nothing)),
            "no answer"
        );
        clock.forward(Duration::from_secs(5 * 60));
        let again = asking.about(&silent, 0, &never, &nothing);
        assert!(
            stays(&again).starts_with("no answer; that was 5 minutes ago"),
            "{again:?}"
        );
        assert_eq!(unanswered.load(Ordering::SeqCst), 1);
        clock.forward(Duration::from_secs(10 * 60));
        let _ = asking.about(&silent, 0, &never, &nothing);
        assert_eq!(unanswered.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_certificate_is_remembered_with_its_issuer() {
        // One certificate can come with two issuers, and a question is
        // about both.
        let (asking, _) = asking();
        let asked = AtomicUsize::new(0);
        let answer = |_: &Certificate, _: &Certificate| {
            asked.fetch_add(1, Ordering::SeqCst);
            Asked::NotRevoked
        };
        let _ = asking.about(&chain(&["signer", "one root"]), 0, &never, &answer);
        let _ = asking.about(&chain(&["signer", "another root"]), 0, &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn what_another_chain_already_asked_is_not_asked_again() {
        let (asking, _) = asking();
        let asked = Mutex::new(Vec::new());
        let answer = |certificate: &Certificate, _: &Certificate| {
            asked.lock().unwrap().push(certificate.subject.clone());
            Asked::NotRevoked
        };
        let _ = asking.about(
            &chain(&["one publisher", "authority", "root"]),
            0,
            &never,
            &answer,
        );
        // Another publisher of the same authority: only its own
        // certificate is new, and Windows is asked again for it.
        let since = asking.answers();
        let outcome = asking.about(
            &chain(&["another publisher", "authority", "root"]),
            since,
            &never,
            &answer,
        );
        assert_eq!(outcome, Outcome::AskWindowsAgain);
        assert_eq!(
            *asked.lock().unwrap(),
            ["one publisher", "authority", "another publisher"]
        );
    }

    #[test]
    fn one_dead_address_rests_its_own_certificate_and_nobody_else() {
        let (asking, clock) = asking();
        let slow = |_: &Certificate, _: &Certificate| {
            clock.forward(Duration::from_secs(3));
            Asked::NoAnswer("its address did not answer in time".to_owned())
        };
        let outcome = asking.about(&chain(&["old program", "old authority"]), 0, &never, &slow);
        assert_eq!(stays(&outcome), "its address did not answer in time");

        // Another publisher's file, right after: it is asked about.
        let outcome = asking.about(
            &chain(&["a program", "an authority"]),
            asking.answers(),
            &never,
            &|_, _| Asked::NotRevoked,
        );
        assert_eq!(outcome, Outcome::AskWindowsAgain);
    }

    #[test]
    fn two_slow_questions_in_a_row_about_different_issuers_rest_everybody_for_a_minute() {
        let (asking, clock) = asking();
        let asked = AtomicUsize::new(0);
        let slow = |_: &Certificate, _: &Certificate| {
            asked.fetch_add(1, Ordering::SeqCst);
            clock.forward(Duration::from_secs(3));
            Asked::NoAnswer("no answer in time".to_owned())
        };
        let _ = asking.about(&chain(&["one", "an authority"]), 0, &never, &slow);
        let _ = asking.about(&chain(&["two", "another authority"]), 0, &never, &slow);
        assert_eq!(asked.load(Ordering::SeqCst), 2);

        // A computer without a network: the third is not asked about,
        // and nothing is remembered of it.
        let outcome = asking.about(&chain(&["three", "a third authority"]), 0, &never, &slow);
        assert!(
            stays(&outcome).contains("nobody is asked for a minute"),
            "{outcome:?}"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2);

        clock.forward(REST - Duration::from_secs(1));
        let _ = asking.about(&chain(&["three", "a third authority"]), 0, &never, &slow);
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        clock.forward(Duration::from_secs(1));
        let _ = asking.about(&chain(&["three", "a third authority"]), 0, &never, &slow);
        assert_eq!(asked.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn two_slow_questions_about_one_issuer_are_one_authority_that_is_down() {
        let (asking, clock) = asking();
        let slow = |_: &Certificate, _: &Certificate| {
            clock.forward(Duration::from_secs(3));
            Asked::NoAnswer("no answer in time".to_owned())
        };
        let _ = asking.about(&chain(&["one", "an authority"]), 0, &never, &slow);
        let _ = asking.about(&chain(&["two", "an authority"]), 0, &never, &slow);
        let outcome = asking.about(
            &chain(&["three", "another authority"]),
            asking.answers(),
            &never,
            &|_, _| Asked::NotRevoked,
        );
        assert_eq!(outcome, Outcome::AskWindowsAgain);
    }

    #[test]
    fn an_answer_in_between_ends_the_row() {
        let (asking, clock) = asking();
        let slow = |_: &Certificate, _: &Certificate| {
            clock.forward(Duration::from_secs(3));
            Asked::NoAnswer("no answer in time".to_owned())
        };
        let _ = asking.about(&chain(&["one", "an authority"]), 0, &never, &slow);
        let _ = asking.about(&chain(&["good", "a good authority"]), 0, &never, &|_, _| {
            Asked::NotRevoked
        });
        let _ = asking.about(&chain(&["two", "another authority"]), 0, &never, &slow);
        // Not two in a row: somebody is asked.
        let outcome = asking.about(
            &chain(&["three", "a third authority"]),
            asking.answers(),
            &never,
            &|_, _| Asked::NotRevoked,
        );
        assert_eq!(outcome, Outcome::AskWindowsAgain);
    }

    #[test]
    fn a_question_that_fails_at_once_rests_nobody() {
        // "No such list", bytes that are no list, a list whose time is
        // over: they come back at once, and cost nothing.
        let (asking, clock) = asking();
        let at_once = |_: &Certificate, _: &Certificate| {
            clock.forward(Duration::from_millis(999));
            Asked::NoAnswer("its address has no such list".to_owned())
        };
        for name in ["one", "two", "three", "four"] {
            let authority = format!("the authority of {name}");
            let outcome = asking.about(&chain(&[name, &authority]), 0, &never, &at_once);
            assert_eq!(stays(&outcome), "its address has no such list");
        }
        let outcome = asking.about(
            &chain(&["good", "a good authority"]),
            asking.answers(),
            &never,
            &|_, _| Asked::NotRevoked,
        );
        assert_eq!(outcome, Outcome::AskWindowsAgain);
    }

    #[test]
    fn a_certificate_with_nothing_to_ask_is_remembered_and_rests_nobody() {
        let (asking, clock) = asking();
        let asked = AtomicUsize::new(0);
        let nothing = |_: &Certificate, _: &Certificate| {
            asked.fetch_add(1, Ordering::SeqCst);
            // However long it took to find out.
            clock.forward(Duration::from_secs(2));
            Asked::NothingToAsk("the certificate names no place to ask".to_owned())
        };
        for _ in 0..3 {
            let outcome = asking.about(&chain(&["one", "an authority"]), 0, &never, &nothing);
            assert!(
                stays(&outcome).starts_with("the certificate names no place to ask"),
                "{outcome:?}"
            );
        }
        let _ = asking.about(&chain(&["two", "another authority"]), 0, &never, &nothing);
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        let outcome = asking.about(
            &chain(&["good", "a good authority"]),
            asking.answers(),
            &never,
            &|_, _| Asked::NotRevoked,
        );
        assert_eq!(outcome, Outcome::AskWindowsAgain);
    }

    #[test]
    fn no_more_than_a_thousand_certificates_are_remembered() {
        let (asking, _) = asking();
        let asked = AtomicUsize::new(0);
        let answer = |_: &Certificate, _: &Certificate| {
            asked.fetch_add(1, Ordering::SeqCst);
            Asked::NotRevoked
        };
        for number in 0..=REMEMBERED {
            let _ = asking.about(
                &chain(&[&format!("signer {number}"), "root"]),
                0,
                &never,
                &answer,
            );
        }
        assert_eq!(asking.lock().remembered.len(), REMEMBERED);
        assert_eq!(asking.lock().oldest_first.len(), REMEMBERED);
        // The first one was let go, and is asked about anew. The last
        // one is still there.
        let before = asked.load(Ordering::SeqCst);
        let _ = asking.about(&chain(&["signer 0", "root"]), 0, &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), before + 1);
        let _ = asking.about(
            &chain(&[&format!("signer {REMEMBERED}"), "root"]),
            0,
            &never,
            &answer,
        );
        assert_eq!(asked.load(Ordering::SeqCst), before + 1);
    }

    #[test]
    fn a_file_that_waited_while_anothers_question_was_out_hears_what_windows_knows_now() {
        // Two files of one publisher, checked at the same time. Both
        // were told "not known" by Windows. The first asks. The second
        // waits for its turn, finds nothing left to ask, and is to ask
        // Windows again all the same: the answers are newer than its
        // first question to Windows.
        let asking = Arc::new(Asking::new());
        let chain = Arc::new(chain(&["signer", "authority", "root"]));
        let asked = Arc::new(AtomicUsize::new(0));
        let (out, is_out) = mpsc::channel();
        let (answer, answered) = mpsc::channel::<()>();
        let answered = Arc::new(Mutex::new(answered));

        // Both note the count before anybody has asked.
        let since = asking.answers();
        let first = {
            let (asking, chain, asked, answered) = (
                asking.clone(),
                chain.clone(),
                asked.clone(),
                answered.clone(),
            );
            std::thread::spawn(move || {
                asking.about(&chain, since, &never, &|_, _| {
                    asked.fetch_add(1, Ordering::SeqCst);
                    let _ = out.send(());
                    // The question is out until the test says so.
                    let _ = answered.lock().unwrap().recv();
                    Asked::NotRevoked
                })
            })
        };
        is_out.recv().expect("the first question is out");
        let second = {
            let (asking, chain) = (asking.clone(), chain.clone());
            std::thread::spawn(move || {
                asking.about(&chain, since, &never, &|_, _| {
                    panic!("the second file has nothing left to ask")
                })
            })
        };
        // The second one waits: its turn has not come.
        std::thread::sleep(Duration::from_millis(150));
        assert!(!second.is_finished());
        answer.send(()).unwrap();
        answer.send(()).unwrap();
        assert_eq!(first.join().unwrap(), Outcome::AskWindowsAgain);
        assert_eq!(second.join().unwrap(), Outcome::AskWindowsAgain);
        assert_eq!(asked.load(Ordering::SeqCst), 2);

        // A third file, which begins now and is told "not known" by
        // Windows all the same: nothing is newer than its beginning.
        let outcome = asking.about(&chain, asking.answers(), &never, &|_, _| {
            panic!("nobody is asked")
        });
        assert!(
            stays(&outcome).contains("had answered before"),
            "{outcome:?}"
        );
    }

    #[test]
    fn many_files_at_once_ask_about_each_certificate_once_and_all_ask_windows_again() {
        let asking = Arc::new(Asking::new());
        let chain = Arc::new(chain(&["signer", "authority", "root"]));
        let asked = Arc::new(AtomicUsize::new(0));
        let since = asking.answers();
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (asking, chain, asked) = (asking.clone(), chain.clone(), asked.clone());
                std::thread::spawn(move || {
                    asking.about(&chain, since, &never, &|_, _| {
                        asked.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        Asked::NotRevoked
                    })
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), Outcome::AskWindowsAgain);
        }
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn one_question_is_out_at_a_time() {
        let asking = Arc::new(Asking::new());
        let out = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|number| {
                let (asking, out, most) = (asking.clone(), out.clone(), most.clone());
                std::thread::spawn(move || {
                    let chain = chain(&[&format!("signer {number}"), "root"]);
                    asking.about(&chain, 0, &never, &|_, _| {
                        let now = out.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(10));
                        out.fetch_sub(1, Ordering::SeqCst);
                        Asked::NotRevoked
                    })
                })
            })
            .collect();
        for thread in threads {
            let _ = thread.join().unwrap();
        }
        assert_eq!(most.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_question_whose_scan_was_stopped_is_nobodys_answer() {
        // One scan asks, and is stopped while its question is out.
        // Another scan waits for the same certificate. The stopped
        // question counts for nothing: the other one asks for itself.
        let asking = Arc::new(Asking::new());
        let chain = Arc::new(chain(&["signer", "root"]));
        let (out, is_out) = mpsc::channel();
        let (end, ended) = mpsc::channel::<()>();
        let stopped_scan = {
            let (asking, chain) = (asking.clone(), chain.clone());
            std::thread::spawn(move || {
                asking.about(&chain, 0, &never, &|_, _| {
                    let _ = out.send(());
                    let _ = ended.recv();
                    Asked::Stopped
                })
            })
        };
        is_out.recv().expect("the first question is out");
        let asked = Arc::new(AtomicUsize::new(0));
        let other_scan = {
            let (asking, chain, asked) = (asking.clone(), chain.clone(), asked.clone());
            std::thread::spawn(move || {
                asking.about(&chain, 0, &never, &|_, _| {
                    asked.fetch_add(1, Ordering::SeqCst);
                    Asked::NotRevoked
                })
            })
        };
        std::thread::sleep(Duration::from_millis(150));
        end.send(()).unwrap();
        let outcome = stopped_scan.join().unwrap();
        assert!(
            stays(&outcome).contains("the scan was stopped"),
            "{outcome:?}"
        );
        assert_eq!(other_scan.join().unwrap(), Outcome::AskWindowsAgain);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_stopped_question_is_not_one_of_two_that_waited_for_nothing() {
        // Somebody who starts scans and stops them cannot bring about
        // the rest for everybody.
        let (asking, clock) = asking();
        for name in ["one", "two", "three"] {
            let authority = format!("the authority of {name}");
            let outcome = asking.about(&chain(&[name, &authority]), 0, &never, &|_, _| {
                clock.forward(Duration::from_secs(3));
                Asked::Stopped
            });
            assert!(
                stays(&outcome).contains("the scan was stopped"),
                "{outcome:?}"
            );
        }
        assert_eq!(asking.lock().remembered.len(), 0);
        let outcome = asking.about(
            &chain(&["one", "the authority of one"]),
            0,
            &never,
            &|_, _| Asked::NotRevoked,
        );
        assert_eq!(outcome, Outcome::AskWindowsAgain);
    }

    #[test]
    fn a_scan_that_is_stopped_while_it_waits_leaves_the_question_alone() {
        // The other direction: one scan asks, another waits and is
        // stopped. The one that waits is back at once, and the question
        // goes on.
        let asking = Arc::new(Asking::new());
        let (out, is_out) = mpsc::channel();
        let (answer, answered) = mpsc::channel::<()>();
        let asks = {
            let asking = asking.clone();
            std::thread::spawn(move || {
                asking.about(&chain(&["signer", "root"]), 0, &never, &|_, _| {
                    let _ = out.send(());
                    let _ = answered.recv();
                    Asked::NotRevoked
                })
            })
        };
        is_out.recv().expect("the question is out");

        let stop = Arc::new(AtomicBool::new(false));
        let waits = {
            let (asking, stop) = (asking.clone(), stop.clone());
            std::thread::spawn(move || {
                let began = Instant::now();
                let outcome = asking.about(
                    &chain(&["another", "root"]),
                    0,
                    &|| stop.load(Ordering::SeqCst),
                    &|_, _| panic!("a scan that was stopped asks nobody"),
                );
                (outcome, began.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(150));
        assert!(!waits.is_finished());
        stop.store(true, Ordering::SeqCst);
        let (outcome, waited) = waits.join().unwrap();
        assert!(
            stays(&outcome).contains("the scan was stopped"),
            "{outcome:?}"
        );
        assert!(waited < Duration::from_secs(2), "{waited:?}");
        // The question is still out, and is answered.
        assert!(!asks.is_finished());
        answer.send(()).unwrap();
        assert_eq!(asks.join().unwrap(), Outcome::AskWindowsAgain);
    }

    #[test]
    fn a_scan_that_was_stopped_asks_nobody() {
        let (asking, _) = asking();
        let outcome = asking.about(&chain(&["signer", "root"]), 0, &|| true, &|_, _| {
            panic!("a scan that was stopped asks nobody")
        });
        assert!(
            stays(&outcome).contains("the scan was stopped"),
            "{outcome:?}"
        );
        assert_eq!(asking.lock().remembered.len(), 0);
    }

    #[test]
    fn a_question_that_does_not_come_back_as_it_should_gives_the_turn_back() {
        let asking = Arc::new(Asking::new());
        let panics = {
            let asking = asking.clone();
            std::thread::spawn(move || {
                asking.about(&chain(&["signer", "root"]), 0, &never, &|_, _| {
                    panic!("the question went wrong")
                })
            })
        };
        assert!(panics.join().is_err());
        let outcome = asking.about(&chain(&["signer", "root"]), 0, &never, &|_, _| {
            Asked::NotRevoked
        });
        assert_eq!(outcome, Outcome::AskWindowsAgain);
    }

    fn address(text: &str, http: bool, computer: &str, port: u16) -> Address {
        Address {
            text: text.to_owned(),
            parts: Some(Parts {
                http,
                computer: computer.to_owned(),
                port,
                login: false,
            }),
        }
    }

    fn computers(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn a_certificate_is_asked_about_only_if_the_list_names_every_computer_that_it_names() {
        let list = computers(&["www.example.test", "lists.example.test"]);
        let one = address(
            "http://www.example.test/a.crl",
            true,
            "www.example.test",
            80,
        );
        let other = address(
            "http://LISTS.example.test/a.crl",
            true,
            "LISTS.example.test",
            80,
        );
        assert_eq!(may_ask(std::slice::from_ref(&one), &list), Ok(()));
        // Upper and lower case are one name.
        assert_eq!(may_ask(&[one.clone(), other], &list), Ok(()));

        // One address elsewhere is enough: Windows may call any of
        // them.
        let elsewhere = address(
            "http://lists.example.org/a.crl",
            true,
            "lists.example.org",
            80,
        );
        let why = may_ask(&[one.clone(), elsewhere], &list).unwrap_err();
        assert!(
            why.contains("http://lists.example.org/a.crl") && why.contains("does not name"),
            "{why}"
        );

        // A name is compared whole: no part of one, and nothing that
        // ends in one.
        for computer in [
            "example.test",
            "evil-www.example.test",
            "www.example.test.evil.example",
            "www.example.tes",
            "www",
        ] {
            let text = format!("http://{computer}/a.crl");
            assert!(
                may_ask(&[address(&text, true, computer, 80)], &list).is_err(),
                "{computer}"
            );
        }
    }

    #[test]
    fn an_entry_without_a_port_means_the_usual_one_and_no_other() {
        let list = computers(&["www.example.test", "127.0.0.1:47913"]);
        let usual = address(
            "http://www.example.test/a.crl",
            true,
            "www.example.test",
            80,
        );
        let unusual = address(
            "http://www.example.test:8080/a.crl",
            true,
            "www.example.test",
            8080,
        );
        assert_eq!(may_ask(&[usual], &list), Ok(()));
        assert!(may_ask(&[unusual], &list).is_err());

        let named = address("http://127.0.0.1:47913/a.crl", true, "127.0.0.1", 47913);
        let another = address("http://127.0.0.1:47914/a.crl", true, "127.0.0.1", 47914);
        let usual = address("http://127.0.0.1/a.crl", true, "127.0.0.1", 80);
        assert_eq!(may_ask(&[named], &list), Ok(()));
        assert!(may_ask(&[another], &list).is_err());
        assert!(may_ask(&[usual], &list).is_err());
    }

    #[test]
    fn nothing_but_an_address_for_plain_http_without_a_login_is_called() {
        let list = computers(&["www.example.test"]);
        let secure = address(
            "https://www.example.test/a.crl",
            false,
            "www.example.test",
            443,
        );
        let why = may_ask(&[secure], &list).unwrap_err();
        assert!(why.contains("only an address for plain HTTP"), "{why}");

        let directory = address(
            "ldap://www.example.test/cn=a",
            false,
            "www.example.test",
            389,
        );
        assert!(may_ask(&[directory], &list).is_err());

        let mut login = address(
            "http://somebody:secret@www.example.test/a.crl",
            true,
            "www.example.test",
            80,
        );
        login.parts.as_mut().unwrap().login = true;
        let why = may_ask(&[login], &list).unwrap_err();
        assert!(why.contains("a name or a password"), "{why}");

        let unread = Address {
            text: "not an address".to_owned(),
            parts: None,
        };
        let why = may_ask(&[unread], &list).unwrap_err();
        assert!(why.contains("cannot be read as an address"), "{why}");
    }

    #[test]
    fn an_entry_that_names_no_computer_lets_nobody_be_asked() {
        let address = address(
            "http://www.example.test/a.crl",
            true,
            "www.example.test",
            80,
        );
        let why = may_ask(std::slice::from_ref(&address), &[]).unwrap_err();
        assert!(why.contains("names no computer"), "{why}");
        // And a certificate that names no address has nobody to ask.
        let why = may_ask(&[], &computers(&["www.example.test"])).unwrap_err();
        assert_eq!(why, "the certificate names no place to ask");
    }

    #[test]
    fn an_address_in_a_sentence_is_cut_short_and_harmless() {
        let long = format!("http://www.example.test/{}", "a".repeat(500));
        let why = may_ask(
            &[address(&long, true, "elsewhere.example.test", 80)],
            &computers(&["www.example.test"]),
        )
        .unwrap_err();
        assert!(why.chars().count() < 300, "{}", why.chars().count());
        let bell = address(
            "http://www.example.test/\u{7}\u{1b}[2J",
            true,
            "elsewhere.example.test",
            80,
        );
        let why = may_ask(&[bell], &computers(&["www.example.test"])).unwrap_err();
        assert!(!why.contains('\u{7}') && !why.contains('\u{1b}'), "{why:?}");
    }

    #[test]
    fn a_length_of_time_in_words() {
        assert_eq!(in_words(Duration::from_millis(400)), "a moment");
        assert_eq!(in_words(Duration::from_secs(1)), "a second");
        assert_eq!(in_words(Duration::from_secs(59)), "59 seconds");
        assert_eq!(in_words(Duration::from_secs(60)), "a minute");
        assert_eq!(in_words(Duration::from_secs(119)), "a minute");
        assert_eq!(in_words(Duration::from_secs(120)), "2 minutes");
        assert_eq!(in_words(Duration::from_secs(14 * 60 + 59)), "14 minutes");
    }
}
