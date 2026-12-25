//! When a check asks an authority whether a certificate was revoked.
//!
//! A check that goes [the second of the three ways](crate::Network)
//! asks Windows about a signature with what Windows has stored. Only
//! where that finds a signature of a listed publisher to hold, and
//! Windows cannot say whether a certificate of its chain was revoked,
//! is anybody asked over the network: for each certificate of the
//! signer's chain below the root, the list of revoked certificates
//! that its issuer keeps is fetched, and Windows says whether the
//! certificate is on it.
//!
//! This module is the middle of that: who is asked when, and what is
//! made of the answers, by rules that are the same on every system. It
//! asks nobody itself. A question is a function that it is handed.
//!
//! - **One question at a time.** A check that needs one waits for its
//!   turn, and stops waiting when its scan is stopped. A chain of which
//!   everything is remembered needs none, and waits for nobody.
//! - **What came of a question is remembered for a quarter of an
//!   hour**, and "not revoked" no longer than the list that said so is
//!   in its time. Within that, the answer serves every file, and
//!   nobody is asked again.
//! - **A chain counts as not revoked only if every certificate of it
//!   below the root has that answer.** One that is revoked makes the
//!   chain revoked, and one without an answer leaves the chain as
//!   Windows had it: not known.
//! - **One address that is dead rests its own certificate.** Nothing is
//!   asked of anybody for a minute only after two questions in a row,
//!   about certificates of different issuers, each waited a second or
//!   more for nothing: that is a computer without a network.
//! - **A question that was not asked, or whose scan was stopped, has
//!   no result.** It is not an answer and not the lack of one, nothing
//!   is remembered of it, and whoever comes next asks for itself.
//! - **Six seconds for a chain**, all of its certificates together.
//!
//! Which computers may be asked is the trust list's to say, and is
//! looked after where a question is put: see `authority`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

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

/// How long the questions about one chain may take, all of them
/// together.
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
    /// The certificate is not on its issuer's list. With the day on
    /// which that list runs out, where the list says one.
    NotRevoked(Option<SystemTime>),
    /// The certificate is on its issuer's list.
    Revoked,
    /// Nothing can be asked about this certificate: it names no place
    /// to ask, or no computer that the trust list names. With why.
    NothingToAsk(String),
    /// No answer came, or none that can be used. With why.
    NoAnswer(String),
    /// Nobody was asked just now, for a reason that has nothing to do
    /// with this certificate. With why.
    NotNow(String),
    /// The scan was stopped while the question was out.
    Stopped,
}

/// That every certificate of a chain below its last was found not to
/// be on its issuer's list, each by an answer of its own. Nothing
/// outside this module can make one, and the module makes it in one
/// place, at the end of the walk through a chain: a check that is
/// handed this has not been told so by anybody else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EveryOne(());

/// What the questions about a chain came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Every certificate of the chain below its last is not on its
    /// issuer's list.
    NotRevoked(EveryOne),
    /// One of them is on its issuer's list. With who it is for.
    Revoked(String),
    /// Neither is known, and what Windows said stands. With why, for a
    /// person to read.
    Stays(String),
}

/// A clock for what is remembered: one that only runs, and the day.
pub(crate) trait Clock: Send + Sync {
    /// How long the clock has run. No setting of the computer's time
    /// moves this.
    fn now(&self) -> Duration;

    /// The time of the calendar, as the computer has it. A list says
    /// in that time when it runs out.
    fn today(&self) -> SystemTime;
}

/// The computer's own count of time, and its own calendar.
struct Running(Instant);

impl Clock for Running {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }

    fn today(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// What is remembered of the last question about a certificate.
#[derive(Debug, Clone)]
enum Came {
    /// Not on its issuer's list, which runs out then, if it says so.
    NotRevoked(Option<SystemTime>),
    /// On its issuer's list.
    Revoked,
    /// No answer, or nothing to ask. With why.
    Nothing(String),
}

/// What one certificate adds to the outcome for its chain.
enum One {
    NotRevoked,
    Revoked,
    /// Nothing is known of it. With why.
    Nothing(String),
}

/// A certificate and its issuer, each by its SHA-256. One certificate
/// can be handed over with two issuers, and a question is about both.
type Key = (String, String);

#[derive(Default)]
struct State {
    /// Whether a question is out.
    asking: bool,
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
        formatter
            .debug_struct("Asking")
            .field("remembered", &self.lock().remembered.len())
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

    /// Finds out about every certificate of `chain` below its last,
    /// each with the one after it as its issuer: by what is remembered,
    /// and by a question where the rules allow one.
    ///
    /// `stopped` says whether the scan was stopped. `ask` puts one
    /// question, about a certificate and its issuer, and is told how
    /// much of the chain's time is left: it is called with nothing
    /// held, one call at a time over all threads.
    pub(crate) fn about(
        &self,
        chain: &[Certificate],
        stopped: &dyn Fn() -> bool,
        ask: &dyn Fn(&Certificate, &Certificate, Duration) -> Asked,
    ) -> Outcome {
        if chain.len() < 2 {
            return Outcome::Stays(
                "the chain has no certificate above the signer's to ask about it with".to_owned(),
            );
        }
        // What is remembered comes first, and takes no turn: a chain
        // that is known does not stand behind somebody else's question
        // to a computer that does not answer.
        if let Some(known) = self.known(chain) {
            return known;
        }
        let Some(turn) = self.take_turn(stopped) else {
            return Outcome::Stays(STOPPED.to_owned());
        };
        let began = self.clock.now();
        self.through(chain, &mut |certificate, issuer| {
            let left = LIMIT.saturating_sub(self.clock.now().saturating_sub(began));
            Some(turn.one(certificate, issuer, left, stopped, ask))
        })
        // With the turn, something is said of every certificate.
        .unwrap_or_else(|| Outcome::Stays("nothing came of the questions".to_owned()))
    }

    /// What a chain comes to, by what `one` says of each certificate
    /// below its last, in their order. `None` as soon as `one` has
    /// nothing to say of a certificate.
    ///
    /// The one place where a chain is called "not revoked": after every
    /// certificate below the last was found not to be, each by an
    /// answer of its own.
    fn through(
        &self,
        chain: &[Certificate],
        one: &mut dyn FnMut(&Certificate, &Certificate) -> Option<One>,
    ) -> Option<Outcome> {
        for pair in chain.windows(2) {
            match one(&pair[0], &pair[1])? {
                One::NotRevoked => {}
                // One is enough, whatever the others say.
                One::Revoked => return Some(Outcome::Revoked(pair[0].subject.clone())),
                // And the first of which nothing is known ends it as
                // well: the chain cannot be known then.
                One::Nothing(why) => return Some(Outcome::Stays(why)),
            }
        }
        Some(Outcome::NotRevoked(EveryOne(())))
    }

    /// What a chain comes to by what is remembered alone, if that
    /// settles it without a question.
    fn known(&self, chain: &[Certificate]) -> Option<Outcome> {
        let state = self.lock();
        let now = self.clock.now();
        self.through(chain, &mut |certificate, issuer| {
            self.remembered(
                &state,
                &(certificate.sha256.clone(), issuer.sha256.clone()),
                now,
            )
        })
    }

    /// What is remembered of a certificate, where that settles it
    /// without a question: an answer that is fresh, or the rest that
    /// everybody has after two questions in a row that waited for
    /// nothing.
    fn remembered(&self, state: &State, key: &Key, now: Duration) -> Option<One> {
        if let Some((at, came)) = state.remembered.get(key)
            && now.saturating_sub(*at) < REMEMBERED_FOR
        {
            match came {
                Came::Revoked => return Some(One::Revoked),
                // A list says by the calendar when it runs out, so it
                // is held against the calendar, each time that what it
                // said is used.
                Came::NotRevoked(until) if until.is_none_or(|until| self.clock.today() < until) => {
                    return Some(One::NotRevoked);
                }
                // The list has run out since: asked anew.
                Came::NotRevoked(_) => {}
                Came::Nothing(why) => {
                    return Some(One::Nothing(format!(
                        "{why}; that was {} ago, and a certificate is asked about once in a quarter of an hour",
                        in_words(now.saturating_sub(*at))
                    )));
                }
            }
        }
        if state.rests_until.is_some_and(|until| now < until) {
            return Some(One::Nothing(
                "two questions in a row waited for nothing, and nobody is asked for a minute after that"
                    .to_owned(),
            ));
        }
        None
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
    /// One certificate: what is remembered of it, or a question.
    fn one(
        &self,
        certificate: &Certificate,
        issuer: &Certificate,
        left: Duration,
        stopped: &dyn Fn() -> bool,
        ask: &dyn Fn(&Certificate, &Certificate, Duration) -> Asked,
    ) -> One {
        let asking = self.0;
        let key = (certificate.sha256.clone(), issuer.sha256.clone());
        let began = {
            // Looked at once more, with the turn: whoever had it before
            // may have asked about this very certificate.
            let state = asking.lock();
            let now = asking.clock.now();
            if let Some(one) = asking.remembered(&state, &key, now) {
                return one;
            }
            now
        };
        if left.is_zero() {
            return One::Nothing(format!(
                "the questions about this chain took their {} seconds before this certificate's turn came",
                LIMIT.as_secs()
            ));
        }
        if stopped() {
            return One::Nothing(STOPPED.to_owned());
        }
        // With nothing held: a question can take all the time it has.
        let came = ask(certificate, issuer, left);
        let mut state = asking.lock();
        let now = asking.clock.now();
        match came {
            // Nobody's answer, and nothing to remember: whoever comes
            // next asks for itself.
            Asked::Stopped => One::Nothing(STOPPED.to_owned()),
            Asked::NotNow(why) => One::Nothing(why),
            Asked::NotRevoked(until) => {
                state.remember(key, now, Came::NotRevoked(until));
                state.waited_for_nothing = None;
                One::NotRevoked
            }
            Asked::Revoked => {
                state.remember(key, now, Came::Revoked);
                state.waited_for_nothing = None;
                One::Revoked
            }
            Asked::NothingToAsk(why) => {
                state.remember(key, now, Came::Nothing(why.clone()));
                One::Nothing(why)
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
                One::Nothing(why)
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

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc;

    use super::*;
    use crate::signature::Encoded;

    /// A clock that a test turns: how long it has run, and the day.
    pub(crate) struct Turned {
        ran: AtomicU64,
        /// Seconds since the day that the calendar counts from.
        today: AtomicU64,
    }

    impl Default for Turned {
        fn default() -> Self {
            Self {
                ran: AtomicU64::new(0),
                today: AtomicU64::new(1_800_000_000),
            }
        }
    }

    impl Turned {
        /// Time passes: on the clock that runs, and in the calendar.
        pub(crate) fn forward(&self, by: Duration) {
            self.ran.fetch_add(by.as_millis() as u64, Ordering::SeqCst);
            self.today.fetch_add(by.as_secs(), Ordering::SeqCst);
        }

        /// Somebody sets the computer's time: the calendar moves, and
        /// the clock that runs does not.
        pub(crate) fn set_calendar_forward(&self, by: Duration) {
            self.today.fetch_add(by.as_secs(), Ordering::SeqCst);
        }

        /// The calendar's time in `after` from now.
        pub(crate) fn day_in(&self, after: Duration) -> SystemTime {
            self.today() + after
        }
    }

    impl Clock for Turned {
        fn now(&self) -> Duration {
            Duration::from_millis(self.ran.load(Ordering::SeqCst))
        }

        fn today(&self) -> SystemTime {
            SystemTime::UNIX_EPOCH + Duration::from_secs(self.today.load(Ordering::SeqCst))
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
            other => panic!("it does not stay as it was: {other:?}"),
        }
    }

    /// An authority that says "not revoked" of everything.
    fn good(_: &Certificate, _: &Certificate, _: Duration) -> Asked {
        Asked::NotRevoked(None)
    }

    #[test]
    fn every_certificate_below_the_last_is_asked_about_with_the_one_above_it() {
        let (asking, _) = asking();
        let asked = Mutex::new(Vec::new());
        let outcome = asking.about(
            &chain(&["signer", "authority", "root"]),
            &never,
            &|certificate, issuer, left| {
                asked.lock().unwrap().push((
                    certificate.subject.clone(),
                    issuer.subject.clone(),
                    left,
                ));
                Asked::NotRevoked(None)
            },
        );
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
        assert_eq!(
            *asked.lock().unwrap(),
            [
                ("signer".to_owned(), "authority".to_owned(), LIMIT),
                ("authority".to_owned(), "root".to_owned(), LIMIT),
            ]
        );
        // Nobody can be asked about a certificate that stands alone.
        let outcome = asking.about(&chain(&["alone"]), &never, &|_, _, _| {
            panic!("nobody is asked")
        });
        assert!(
            stays(&outcome).contains("no certificate above"),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_chain_is_not_revoked_only_if_every_certificate_of_it_has_that_answer() {
        // Each place in a chain of three, with each thing that can come
        // of a question there: only "not revoked" three times over is
        // "not revoked".
        let others = [
            Asked::Revoked,
            Asked::NothingToAsk("nothing to ask".to_owned()),
            Asked::NoAnswer("no answer".to_owned()),
            Asked::NotNow("not now".to_owned()),
            Asked::Stopped,
        ];
        let names = ["signer", "authority", "another authority", "root"];
        for at in 0..3 {
            for other in &others {
                let (asking, _) = asking();
                let outcome = asking.about(&chain(&names), &never, &|certificate, _, _| {
                    if certificate.subject == names[at] {
                        other.clone()
                    } else {
                        Asked::NotRevoked(None)
                    }
                });
                match other {
                    Asked::Revoked => {
                        assert_eq!(outcome, Outcome::Revoked(names[at].to_owned()));
                    }
                    _ => assert!(matches!(outcome, Outcome::Stays(_)), "{outcome:?}"),
                }
            }
        }
        let (asking, _) = asking();
        assert_eq!(
            asking.about(&chain(&names), &never, &good),
            Outcome::NotRevoked(EveryOne(()))
        );
    }

    #[test]
    fn a_revoked_certificate_is_remembered_as_revoked_and_makes_every_file_of_it_so() {
        // Two files with the same certificate, and its authority says
        // "revoked". Both are revoked, and the second without a new
        // question: what is remembered says which answer it was.
        let (first, _) = asking();
        let asked = AtomicUsize::new(0);
        let revoked = |certificate: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            if certificate.subject == "signer" {
                Asked::Revoked
            } else {
                Asked::NotRevoked(None)
            }
        };
        let chain = chain(&["signer", "authority", "root"]);
        for _ in 0..3 {
            assert_eq!(
                first.about(&chain, &never, &revoked),
                Outcome::Revoked("signer".to_owned())
            );
        }
        // The first certificate ended it: its authority's own was
        // never asked about.
        assert_eq!(asked.load(Ordering::SeqCst), 1);

        // And one further up: the signer's is good, the authority's
        // own is revoked.
        let (second, _) = asking();
        let outcome = second.about(&chain, &never, &|certificate, _, _| {
            if certificate.subject == "authority" {
                Asked::Revoked
            } else {
                Asked::NotRevoked(None)
            }
        });
        assert_eq!(outcome, Outcome::Revoked("authority".to_owned()));
        assert_eq!(
            second.about(&chain, &never, &|_, _, _| panic!("nobody is asked")),
            Outcome::Revoked("authority".to_owned())
        );
    }

    #[test]
    fn the_first_certificate_without_an_answer_ends_the_questions_about_its_chain() {
        let (asking, _) = asking();
        let asked = AtomicUsize::new(0);
        let outcome = asking.about(
            &chain(&["signer", "authority", "root"]),
            &never,
            &|_, _, _| {
                asked.fetch_add(1, Ordering::SeqCst);
                Asked::NoAnswer("the authority did not answer".to_owned())
            },
        );
        assert_eq!(stays(&outcome), "the authority did not answer");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn what_came_of_a_question_serves_every_file_for_a_quarter_of_an_hour() {
        let (asking, clock) = asking();
        let asked = AtomicUsize::new(0);
        let answer = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            Asked::NotRevoked(None)
        };
        let publisher = chain(&["signer", "root"]);

        // Ten thousand files of that publisher in the same quarter of
        // an hour: one question, and all of them are not revoked.
        for _ in 0..10_000 {
            assert_eq!(
                asking.about(&publisher, &never, &answer),
                Outcome::NotRevoked(EveryOne(()))
            );
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);

        clock.forward(REMEMBERED_FOR - Duration::from_secs(1));
        let _ = asking.about(&publisher, &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        clock.forward(Duration::from_secs(1));
        assert_eq!(
            asking.about(&publisher, &never, &answer),
            Outcome::NotRevoked(EveryOne(()))
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2);

        // And the same for a question that nobody answered.
        let silent = [certificate("another"), certificate("root")];
        let unanswered = AtomicUsize::new(0);
        let nothing = |_: &Certificate, _: &Certificate, _: Duration| {
            unanswered.fetch_add(1, Ordering::SeqCst);
            Asked::NoAnswer("no answer".to_owned())
        };
        assert_eq!(stays(&asking.about(&silent, &never, &nothing)), "no answer");
        clock.forward(Duration::from_secs(5 * 60));
        let again = asking.about(&silent, &never, &nothing);
        assert!(
            stays(&again).starts_with("no answer; that was 5 minutes ago"),
            "{again:?}"
        );
        assert_eq!(unanswered.load(Ordering::SeqCst), 1);
        clock.forward(Duration::from_secs(10 * 60));
        let _ = asking.about(&silent, &never, &nothing);
        assert_eq!(unanswered.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn not_revoked_is_remembered_no_longer_than_its_list_is_in_its_time() {
        let publisher = chain(&["signer", "root"]);
        let asked = AtomicUsize::new(0);

        // A list that runs out in five minutes.
        let (asking, clock) = asking();
        let runs_out = clock.day_in(Duration::from_secs(5 * 60));
        let answer = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            Asked::NotRevoked(Some(runs_out))
        };
        assert_eq!(
            asking.about(&publisher, &never, &answer),
            Outcome::NotRevoked(EveryOne(()))
        );
        clock.forward(Duration::from_secs(5 * 60 - 1));
        assert_eq!(
            asking.about(&publisher, &never, &answer),
            Outcome::NotRevoked(EveryOne(()))
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        // The list has run out: its answer is not used any more, and
        // the authority is asked for a newer one.
        clock.forward(Duration::from_secs(1));
        let _ = asking.about(&publisher, &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_day_on_which_a_list_runs_out_is_one_of_the_calendar() {
        let publisher = chain(&["signer", "root"]);

        // Where the computer's time is set forward past that day, the
        // answer is not used, though the clock that runs has not moved.
        let (asking, clock) = asking();
        let runs_out = clock.day_in(Duration::from_secs(3 * 24 * 3600));
        let asked = AtomicUsize::new(0);
        let answer = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            Asked::NotRevoked(Some(runs_out))
        };
        let _ = asking.about(&publisher, &never, &answer);
        let _ = asking.about(&publisher, &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        clock.set_calendar_forward(Duration::from_secs(4 * 24 * 3600));
        let _ = asking.about(&publisher, &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), 2);

        // And a list that runs for thirty years is remembered for a
        // quarter of an hour all the same.
        let (long, clock) = super::tests::asking();
        let runs_out = clock.day_in(Duration::from_secs(30 * 365 * 24 * 3600));
        let asked = AtomicUsize::new(0);
        let answer = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            Asked::NotRevoked(Some(runs_out))
        };
        let _ = long.about(&publisher, &never, &answer);
        clock.forward(REMEMBERED_FOR);
        let _ = long.about(&publisher, &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_certificate_is_remembered_with_its_issuer() {
        // One certificate can come with two issuers, and a question is
        // about both.
        let (asking, _) = asking();
        let asked = AtomicUsize::new(0);
        let answer = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            Asked::NotRevoked(None)
        };
        let _ = asking.about(&chain(&["signer", "one root"]), &never, &answer);
        let _ = asking.about(&chain(&["signer", "another root"]), &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn what_another_chain_already_asked_is_not_asked_again() {
        let (asking, _) = asking();
        let asked = Mutex::new(Vec::new());
        let answer = |certificate: &Certificate, _: &Certificate, _: Duration| {
            asked.lock().unwrap().push(certificate.subject.clone());
            Asked::NotRevoked(None)
        };
        let _ = asking.about(
            &chain(&["one publisher", "authority", "root"]),
            &never,
            &answer,
        );
        // Another publisher of the same authority: only its own
        // certificate is new.
        let outcome = asking.about(
            &chain(&["another publisher", "authority", "root"]),
            &never,
            &answer,
        );
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
        assert_eq!(
            *asked.lock().unwrap(),
            ["one publisher", "authority", "another publisher"]
        );
    }

    #[test]
    fn the_questions_about_one_chain_have_one_limit_together() {
        let (asking, clock) = asking();
        let lefts = Mutex::new(Vec::new());
        let slow_but_there = |_: &Certificate, _: &Certificate, left: Duration| {
            lefts.lock().unwrap().push(left);
            clock.forward(Duration::from_millis(2_500));
            Asked::NotRevoked(None)
        };
        let names = ["signer", "authority", "another authority", "root"];
        let outcome = asking.about(&chain(&names), &never, &slow_but_there);
        // The third certificate's turn came with a second left, and it
        // was told so.
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
        assert_eq!(
            *lefts.lock().unwrap(),
            [
                LIMIT,
                LIMIT - Duration::from_millis(2_500),
                LIMIT - Duration::from_millis(5_000)
            ]
        );

        // One certificate more, and the time is over before its turn:
        // it is not asked about, nothing is remembered of it, and the
        // next file asks about it.
        let asked = AtomicUsize::new(0);
        let names = ["a", "b", "c", "d", "root"];
        let slower = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            clock.forward(Duration::from_millis(2_500));
            Asked::NotRevoked(None)
        };
        let outcome = asking.about(&chain(&names), &never, &slower);
        assert!(
            stays(&outcome).contains("took their 6 seconds"),
            "{outcome:?}"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 3);
        assert_eq!(
            asking.about(&chain(&names), &never, &slower),
            Outcome::NotRevoked(EveryOne(()))
        );
        assert_eq!(asked.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn one_dead_address_rests_its_own_certificate_and_nobody_else() {
        let (asking, clock) = asking();
        let slow = |_: &Certificate, _: &Certificate, _: Duration| {
            clock.forward(Duration::from_secs(3));
            Asked::NoAnswer("its address did not answer in time".to_owned())
        };
        let outcome = asking.about(&chain(&["old program", "old authority"]), &never, &slow);
        assert_eq!(stays(&outcome), "its address did not answer in time");

        // Another publisher's file, right after: it is asked about.
        let outcome = asking.about(&chain(&["a program", "an authority"]), &never, &good);
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
    }

    #[test]
    fn two_slow_questions_in_a_row_about_different_issuers_rest_everybody_for_a_minute() {
        let (asking, clock) = asking();
        let asked = AtomicUsize::new(0);
        let slow = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            clock.forward(Duration::from_secs(3));
            Asked::NoAnswer("no answer in time".to_owned())
        };
        let _ = asking.about(&chain(&["one", "an authority"]), &never, &slow);
        let _ = asking.about(&chain(&["two", "another authority"]), &never, &slow);
        assert_eq!(asked.load(Ordering::SeqCst), 2);

        // A computer without a network: the third is not asked about,
        // and nothing is remembered of it.
        let outcome = asking.about(&chain(&["three", "a third authority"]), &never, &slow);
        assert!(
            stays(&outcome).contains("nobody is asked for a minute"),
            "{outcome:?}"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2);

        clock.forward(REST - Duration::from_secs(1));
        let _ = asking.about(&chain(&["three", "a third authority"]), &never, &slow);
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        clock.forward(Duration::from_secs(1));
        let _ = asking.about(&chain(&["three", "a third authority"]), &never, &slow);
        assert_eq!(asked.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn two_slow_questions_about_one_issuer_are_one_authority_that_is_down() {
        let (asking, clock) = asking();
        let slow = |_: &Certificate, _: &Certificate, _: Duration| {
            clock.forward(Duration::from_secs(3));
            Asked::NoAnswer("no answer in time".to_owned())
        };
        let _ = asking.about(&chain(&["one", "an authority"]), &never, &slow);
        let _ = asking.about(&chain(&["two", "an authority"]), &never, &slow);
        let outcome = asking.about(&chain(&["three", "another authority"]), &never, &good);
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
    }

    #[test]
    fn an_answer_in_between_ends_the_row() {
        let (asking, clock) = asking();
        let slow = |_: &Certificate, _: &Certificate, _: Duration| {
            clock.forward(Duration::from_secs(3));
            Asked::NoAnswer("no answer in time".to_owned())
        };
        let _ = asking.about(&chain(&["one", "an authority"]), &never, &slow);
        let _ = asking.about(&chain(&["good", "a good authority"]), &never, &good);
        let _ = asking.about(&chain(&["two", "another authority"]), &never, &slow);
        // Not two in a row: somebody is asked.
        let outcome = asking.about(&chain(&["three", "a third authority"]), &never, &good);
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
    }

    #[test]
    fn a_question_that_fails_at_once_rests_nobody() {
        // "No such list", bytes that are no list, a list whose time is
        // over: they come back at once, and cost nothing.
        let (asking, clock) = asking();
        let at_once = |_: &Certificate, _: &Certificate, _: Duration| {
            clock.forward(Duration::from_millis(999));
            Asked::NoAnswer("its address has no such list".to_owned())
        };
        for name in ["one", "two", "three", "four"] {
            let authority = format!("the authority of {name}");
            let outcome = asking.about(&chain(&[name, &authority]), &never, &at_once);
            assert_eq!(stays(&outcome), "its address has no such list");
        }
        let outcome = asking.about(&chain(&["good", "a good authority"]), &never, &good);
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
    }

    #[test]
    fn a_certificate_with_nothing_to_ask_is_remembered_and_rests_nobody() {
        let (asking, clock) = asking();
        let asked = AtomicUsize::new(0);
        let nothing = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            // However long it took to find out.
            clock.forward(Duration::from_secs(2));
            Asked::NothingToAsk("the certificate names no place to ask".to_owned())
        };
        for _ in 0..3 {
            let outcome = asking.about(&chain(&["one", "an authority"]), &never, &nothing);
            assert!(
                stays(&outcome).starts_with("the certificate names no place to ask"),
                "{outcome:?}"
            );
        }
        let _ = asking.about(&chain(&["two", "another authority"]), &never, &nothing);
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        let outcome = asking.about(&chain(&["good", "a good authority"]), &never, &good);
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
    }

    #[test]
    fn a_question_that_was_not_asked_is_nobodys_answer_and_is_asked_the_next_time() {
        // A request that was given up is still out, so no other is
        // made: that says nothing about this certificate. It is not
        // remembered, it is no "waited for nothing", and the next file
        // asks at once.
        let (asking, clock) = asking();
        let asked = AtomicUsize::new(0);
        let busy = AtomicBool::new(true);
        let answer = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            if busy.load(Ordering::SeqCst) {
                clock.forward(Duration::from_secs(3));
                Asked::NotNow("an earlier request has not ended yet".to_owned())
            } else {
                Asked::NotRevoked(None)
            }
        };
        for name in ["one", "two", "three"] {
            let authority = format!("the authority of {name}");
            let outcome = asking.about(&chain(&[name, &authority]), &never, &answer);
            assert_eq!(stays(&outcome), "an earlier request has not ended yet");
        }
        assert_eq!(asking.lock().remembered.len(), 0);
        busy.store(false, Ordering::SeqCst);
        let outcome = asking.about(&chain(&["one", "the authority of one"]), &never, &answer);
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
        assert_eq!(asked.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn no_more_than_a_thousand_certificates_are_remembered() {
        let (asking, _) = asking();
        let asked = AtomicUsize::new(0);
        let answer = |_: &Certificate, _: &Certificate, _: Duration| {
            asked.fetch_add(1, Ordering::SeqCst);
            Asked::NotRevoked(None)
        };
        for number in 0..=REMEMBERED {
            let _ = asking.about(
                &chain(&[&format!("signer {number}"), "root"]),
                &never,
                &answer,
            );
        }
        assert_eq!(asking.lock().remembered.len(), REMEMBERED);
        assert_eq!(asking.lock().oldest_first.len(), REMEMBERED);
        // The first one was let go, and is asked about anew. The last
        // one is still there.
        let before = asked.load(Ordering::SeqCst);
        let _ = asking.about(&chain(&["signer 0", "root"]), &never, &answer);
        assert_eq!(asked.load(Ordering::SeqCst), before + 1);
        let _ = asking.about(
            &chain(&[&format!("signer {REMEMBERED}"), "root"]),
            &never,
            &answer,
        );
        assert_eq!(asked.load(Ordering::SeqCst), before + 1);
    }

    #[test]
    fn two_files_at_the_same_time_are_both_answered_by_one_question() {
        // Two files of one publisher, checked at the same time. The
        // first asks. The second waits for its turn, and finds the
        // answer there.
        let asking = Arc::new(Asking::new());
        let chain = Arc::new(chain(&["signer", "authority", "root"]));
        let asked = Arc::new(AtomicUsize::new(0));
        let (out, is_out) = mpsc::channel();
        let (answer, answered) = mpsc::channel::<()>();
        let first = {
            let (asking, chain, asked) = (asking.clone(), chain.clone(), asked.clone());
            std::thread::spawn(move || {
                asking.about(&chain, &never, &|_, _, _| {
                    asked.fetch_add(1, Ordering::SeqCst);
                    let _ = out.send(());
                    // The question is out until the test says so.
                    let _ = answered.recv();
                    Asked::NotRevoked(None)
                })
            })
        };
        is_out.recv().expect("the first question is out");
        let second = {
            let (asking, chain) = (asking.clone(), chain.clone());
            std::thread::spawn(move || {
                asking.about(&chain, &never, &|_, _, _| {
                    panic!("the second file has nothing left to ask")
                })
            })
        };
        // The second one waits: its turn has not come.
        std::thread::sleep(Duration::from_millis(150));
        assert!(!second.is_finished());
        answer.send(()).unwrap();
        answer.send(()).unwrap();
        assert_eq!(first.join().unwrap(), Outcome::NotRevoked(EveryOne(())));
        assert_eq!(second.join().unwrap(), Outcome::NotRevoked(EveryOne(())));
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn many_files_at_once_ask_about_each_certificate_once() {
        let asking = Arc::new(Asking::new());
        let chain = Arc::new(chain(&["signer", "authority", "root"]));
        let asked = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (asking, chain, asked) = (asking.clone(), chain.clone(), asked.clone());
                std::thread::spawn(move || {
                    asking.about(&chain, &never, &|_, _, _| {
                        asked.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        Asked::NotRevoked(None)
                    })
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), Outcome::NotRevoked(EveryOne(())));
        }
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_chain_that_is_remembered_does_not_wait_behind_somebody_elses_question() {
        // One publisher's chain is known. Another publisher's question
        // is out, to a computer that takes its time. A file of the
        // first publisher is answered at once, from what is remembered,
        // and so is one whose certificate is remembered as revoked, and
        // one of which it is remembered that no answer came.
        let asking = Arc::new(Asking::new());
        let known = chain(&["known", "authority", "root"]);
        assert_eq!(
            asking.about(&known, &never, &good),
            Outcome::NotRevoked(EveryOne(()))
        );
        let revoked = chain(&["revoked", "root"]);
        let _ = asking.about(&revoked, &never, &|_, _, _| Asked::Revoked);
        let silent = chain(&["silent", "root"]);
        let _ = asking.about(&silent, &never, &|_, _, _| {
            Asked::NoAnswer("no answer".to_owned())
        });

        let (out, is_out) = mpsc::channel();
        let (answer, answered) = mpsc::channel::<()>();
        let slow = {
            let asking = asking.clone();
            std::thread::spawn(move || {
                asking.about(&chain(&["another", "root"]), &never, &|_, _, _| {
                    let _ = out.send(());
                    let _ = answered.recv();
                    Asked::NotRevoked(None)
                })
            })
        };
        is_out.recv().expect("the other question is out");

        let began = Instant::now();
        let nobody = |_: &Certificate, _: &Certificate, _: Duration| -> Asked {
            panic!("nobody is asked about what is remembered")
        };
        assert_eq!(
            asking.about(&known, &never, &nobody),
            Outcome::NotRevoked(EveryOne(()))
        );
        assert_eq!(
            asking.about(&revoked, &never, &nobody),
            Outcome::Revoked("revoked".to_owned())
        );
        assert!(stays(&asking.about(&silent, &never, &nobody)).starts_with("no answer"));
        assert!(
            began.elapsed() < Duration::from_secs(1),
            "{:?}",
            began.elapsed()
        );
        // The other question was out all the while.
        assert!(!slow.is_finished());
        answer.send(()).unwrap();
        assert_eq!(slow.join().unwrap(), Outcome::NotRevoked(EveryOne(())));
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
                    asking.about(&chain, &never, &|_, _, _| {
                        let now = out.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(10));
                        out.fetch_sub(1, Ordering::SeqCst);
                        Asked::NotRevoked(None)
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
                asking.about(&chain, &never, &|_, _, _| {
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
                asking.about(&chain, &never, &|_, _, _| {
                    asked.fetch_add(1, Ordering::SeqCst);
                    Asked::NotRevoked(None)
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
        assert_eq!(
            other_scan.join().unwrap(),
            Outcome::NotRevoked(EveryOne(()))
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_stopped_question_is_not_one_of_two_that_waited_for_nothing() {
        // Somebody who starts scans and stops them cannot bring about
        // the rest for everybody.
        let (asking, clock) = asking();
        for name in ["one", "two", "three"] {
            let authority = format!("the authority of {name}");
            let outcome = asking.about(&chain(&[name, &authority]), &never, &|_, _, _| {
                clock.forward(Duration::from_secs(3));
                Asked::Stopped
            });
            assert!(
                stays(&outcome).contains("the scan was stopped"),
                "{outcome:?}"
            );
        }
        assert_eq!(asking.lock().remembered.len(), 0);
        let outcome = asking.about(&chain(&["one", "the authority of one"]), &never, &good);
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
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
                asking.about(&chain(&["signer", "root"]), &never, &|_, _, _| {
                    let _ = out.send(());
                    let _ = answered.recv();
                    Asked::NotRevoked(None)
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
                    &|| stop.load(Ordering::SeqCst),
                    &|_, _, _| panic!("a scan that was stopped asks nobody"),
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
        assert_eq!(asks.join().unwrap(), Outcome::NotRevoked(EveryOne(())));
    }

    #[test]
    fn a_scan_that_was_stopped_asks_nobody() {
        let (asking, _) = asking();
        let outcome = asking.about(&chain(&["signer", "root"]), &|| true, &|_, _, _| {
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
                asking.about(&chain(&["signer", "root"]), &never, &|_, _, _| {
                    panic!("the question went wrong")
                })
            })
        };
        assert!(panics.join().is_err());
        let outcome = asking.about(&chain(&["signer", "root"]), &never, &good);
        assert_eq!(outcome, Outcome::NotRevoked(EveryOne(())));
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
