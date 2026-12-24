//! The scans that run, by number.
//!
//! A scan gets a number when it starts, and that number is how another
//! connection cancels it. The numbers count up for as long as the service
//! runs and are never given out twice. At most a fixed count of scans run
//! at a time: each brings its own worker threads, and a service that
//! starts as many as it is asked for is one that anybody can bring to its
//! knees.
//!
//! # A scan belongs to whoever asked for it
//!
//! Each scan is the scan of one user. That user may stop it and is told
//! that it runs, and so is a caller with an administrator's rights.
//! Anybody else gets the answer that fits a scan that is not there: the
//! service does not say whose scans run. It does not hide that scans
//! run, though: the numbers count up for everybody, and whoever is given
//! number 7 after number 4 knows of two scans in between. And a caller
//! can be told that the service is busy by scans that it is not told
//! of.
//!
//! A scan that was asked for with an administrator's rights is the
//! administrators' alone. The same user's programs without those rights
//! are not told of it and cannot stop it. On Windows one user has both
//! kinds of program at a time, and what runs without the rights is where
//! a program runs that the user did not mean to start. If such a program
//! could stop the scan that its user asked for from a terminal with
//! administrator rights, the service would do for it what Windows itself
//! does not let it do to that terminal.
//!
//! # A share of the scans
//!
//! Of the scans that may run at a time, one user may have only so many.
//! Without that, one user's long scans are everybody's "busy". A scan
//! that was asked for with an administrator's rights is not held to the
//! share and is not counted in it: whoever has those rights can stop any
//! scan anyway, and is held only to what the service runs at a time.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use warden_engine::CancelToken;
use warden_ipc::Identity;

/// Why a scan was not started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// As many scans run as may run at a time.
    Busy {
        /// How many that is.
        limit: usize,
    },
    /// As many scans of this user run as one user may have at a time.
    Share {
        /// How many that is.
        limit: usize,
    },
    /// The service is on its way out and starts nothing new.
    Closing,
}

/// The scans that run.
#[derive(Debug)]
pub struct Jobs {
    state: Mutex<State>,
    /// Told whenever a scan ends.
    ended: Condvar,
    limit: usize,
    /// How many of them may be one user's.
    share: usize,
}

#[derive(Debug)]
struct State {
    next: u64,
    running: BTreeMap<u64, Running>,
    finished: u64,
    /// How many scans have ended that each user asked for without an
    /// administrator's rights. One entry for each user who ever had
    /// one, which is as many as the machine has users.
    finished_of: HashMap<String, u64>,
    closing: bool,
}

/// A scan that runs, as the registry has it.
#[derive(Debug)]
struct Running {
    cancel: CancelToken,
    /// The user it belongs to.
    owner: String,
    /// Whether it was asked for without an administrator's rights. Only
    /// then is it the user's to see and to stop without them, and only
    /// then does it count in that user's share.
    shared: bool,
    /// Whether a schedule started it. Such a scan has a place of its
    /// own, and takes none of the callers'.
    scheduled: bool,
}

/// A scan that runs. When this is dropped, the scan has ended, however it
/// ended.
#[derive(Debug)]
pub struct Job<'a> {
    jobs: &'a Jobs,
    number: u64,
    cancel: CancelToken,
}

/// Whether a scan is this caller's to see and to stop: any scan for a
/// caller with an administrator's rights, and for one without them the
/// scans that the same user asked for without them.
fn may_see(who: &Identity, scan: &Running) -> bool {
    who.administrator || (scan.shared && who.user == scan.owner)
}

impl Jobs {
    /// A registry that lets `limit` scans run at a time, and at least one.
    /// All of them may be one user's, unless
    /// [`with_share`](Self::with_share) says otherwise.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        let limit = limit.max(1);
        Self {
            state: Mutex::new(State {
                next: 1,
                running: BTreeMap::new(),
                finished: 0,
                finished_of: HashMap::new(),
                closing: false,
            }),
            ended: Condvar::new(),
            limit,
            share: limit,
        }
    }

    /// The same, with at most `share` scans of one user at a time, and at
    /// least one.
    #[must_use]
    pub fn with_share(mut self, share: usize) -> Self {
        self.share = share.max(1);
        self
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is numbers and flags that are whole after every
        // statement, so a thread that panicked while holding the lock
        // left nothing half done.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers a scan that is about to start, for the caller `who`. It
    /// is the scan of that caller's user.
    ///
    /// # Errors
    ///
    /// If too many scans run already, in all or of this user, or the
    /// service is on its way out.
    pub fn start(&self, who: &Identity) -> Result<Job<'_>, Refusal> {
        let mut state = self.lock();
        if state.closing {
            return Err(Refusal::Closing);
        }
        // A scan that a schedule started has a place of its own, and
        // does not take one of these.
        let of_callers = state
            .running
            .values()
            .filter(|scan| !scan.scheduled)
            .count();
        if of_callers >= self.limit {
            return Err(Refusal::Busy { limit: self.limit });
        }
        let shared = !who.administrator;
        if shared {
            let has = state
                .running
                .values()
                .filter(|scan| scan.shared && scan.owner == who.user)
                .count();
            if has >= self.share {
                return Err(Refusal::Share { limit: self.share });
            }
        }
        let number = state.next;
        state.next += 1;
        let cancel = CancelToken::new();
        state.running.insert(
            number,
            Running {
                cancel: cancel.clone(),
                owner: who.user.clone(),
                shared,
                scheduled: false,
            },
        );
        Ok(Job {
            jobs: self,
            number,
            cancel,
        })
    }

    /// Registers a scan that a schedule starts, for the service itself
    /// as `service` names it.
    ///
    /// It has a place of its own beside the callers'. It does not
    /// count towards how many scans run at a time or towards anybody's
    /// share, so no caller is told "busy" for a scan that the caller
    /// cannot see, and callers who hold every place cannot hold up the
    /// night. One such scan runs at a time. It is for a caller with an
    /// administrator's rights to see and to stop, and for nobody else.
    ///
    /// # Errors
    ///
    /// If a scan that a schedule started runs already, or the service
    /// is on its way out.
    pub fn start_scheduled(&self, service: &str) -> Result<Job<'_>, Refusal> {
        let mut state = self.lock();
        if state.closing {
            return Err(Refusal::Closing);
        }
        if state.running.values().any(|scan| scan.scheduled) {
            return Err(Refusal::Busy { limit: 1 });
        }
        let number = state.next;
        state.next += 1;
        // Nobody waits for such a scan, so the service watches over it:
        // its token knows which files the scan is at.
        let cancel = CancelToken::watched();
        state.running.insert(
            number,
            Running {
                cancel: cancel.clone(),
                owner: service.to_owned(),
                shared: false,
                scheduled: true,
            },
        );
        Ok(Job {
            jobs: self,
            number,
            cancel,
        })
    }

    /// How many steps the scan with the number `number` has taken, if
    /// it runs: what a watch over a scan compares between two looks
    /// ([`CancelToken::steps`]).
    #[must_use]
    pub fn steps_of(&self, number: u64) -> Option<u64> {
        self.lock()
            .running
            .get(&number)
            .map(|scan| scan.cancel.steps())
    }

    /// Gives up the scan with the number `number` that a schedule
    /// started, for a service that has watched it not move: the scan
    /// is told to stop, and its place is free from now on, whether or
    /// not its threads ever come back. It is counted among the scans
    /// that ended. When the [`Job`] of such a scan is dropped at last,
    /// nothing more comes of that. Returns whether there was such a
    /// scan.
    pub fn give_up_scheduled(&self, number: u64) -> bool {
        let mut state = self.lock();
        if !state
            .running
            .get(&number)
            .is_some_and(|scan| scan.scheduled)
        {
            return false;
        }
        if let Some(scan) = state.running.remove(&number) {
            scan.cancel.cancel();
        }
        state.finished += 1;
        drop(state);
        self.ended.notify_all();
        true
    }

    /// The number of the scan that a schedule started and that runs,
    /// if one does.
    #[must_use]
    pub fn scheduled(&self) -> Option<u64> {
        self.lock()
            .running
            .iter()
            .find(|(_, scan)| scan.scheduled)
            .map(|(&number, _)| number)
    }

    /// Asks the scan with this number to stop, on behalf of `who`. Returns
    /// whether a scan that is `who`'s to stop was running. One that has
    /// just ended is not there any more, and that is no fault; and a scan
    /// of somebody else is, for this caller, not there either, as is one
    /// that the same user asked for with an administrator's rights, for
    /// a caller without them.
    pub fn cancel(&self, number: u64, who: &Identity) -> bool {
        match self.lock().running.get(&number) {
            Some(scan) if may_see(who, scan) => {
                scan.cancel.cancel();
                true
            }
            _ => false,
        }
    }

    /// Lets no further scan start and asks every scan that runs to stop.
    pub fn close(&self) {
        let mut state = self.lock();
        state.closing = true;
        for scan in state.running.values() {
            scan.cancel.cancel();
        }
    }

    /// The numbers of the scans that run, lowest first.
    #[must_use]
    pub fn running(&self) -> Vec<u64> {
        self.lock().running.keys().copied().collect()
    }

    /// The numbers of the scans that run and are `who`'s to see, lowest
    /// first.
    #[must_use]
    pub fn running_of(&self, who: &Identity) -> Vec<u64> {
        self.lock()
            .running
            .iter()
            .filter(|(_, scan)| may_see(who, scan))
            .map(|(&number, _)| number)
            .collect()
    }

    /// How many scans have ended since the service started, cancelled and
    /// failed ones included.
    #[must_use]
    pub fn finished(&self) -> u64 {
        self.lock().finished
    }

    /// How many of the scans that have ended were `who`'s to see.
    #[must_use]
    pub fn finished_of(&self, who: &Identity) -> u64 {
        let state = self.lock();
        if who.administrator {
            state.finished
        } else {
            state.finished_of.get(&who.user).copied().unwrap_or(0)
        }
    }

    /// Waits until no scan runs, for at most `patience`. Returns whether
    /// that came about.
    #[must_use]
    pub fn wait_until_idle(&self, patience: Duration) -> bool {
        let deadline = Instant::now() + patience;
        let mut state = self.lock();
        while !state.running.is_empty() {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            state = self
                .ended
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }
}

impl Job<'_> {
    /// The scan's number.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.number
    }

    /// The flag that stops the scan. The engine is handed this one.
    #[must_use]
    pub fn cancel_token(&self) -> &CancelToken {
        &self.cancel
    }
}

impl Drop for Job<'_> {
    fn drop(&mut self) {
        let mut state = self.jobs.lock();
        // A scan that was given up has no place any more, and was
        // counted when it was given up.
        let Some(scan) = state.running.remove(&self.number) else {
            return;
        };
        if scan.shared {
            *state.finished_of.entry(scan.owner).or_insert(0) += 1;
        }
        state.finished += 1;
        drop(state);
        self.jobs.ended.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    fn user(name: &str) -> Identity {
        Identity {
            user: name.to_owned(),
            administrator: false,
        }
    }

    fn administrator(name: &str) -> Identity {
        Identity {
            user: name.to_owned(),
            administrator: true,
        }
    }

    fn ann() -> Identity {
        user("ann")
    }

    #[test]
    fn numbers_count_up_and_are_not_given_out_twice() {
        let jobs = Jobs::new(2);
        let first = jobs.start(&ann()).unwrap();
        let second = jobs.start(&ann()).unwrap();
        assert_eq!((first.number(), second.number()), (1, 2));
        assert_eq!(jobs.running(), [1, 2]);
        drop(first);
        let third = jobs.start(&ann()).unwrap();
        assert_eq!(third.number(), 3);
        assert_eq!(jobs.running(), [2, 3]);
        assert_eq!(jobs.finished(), 1);
    }

    #[test]
    fn no_more_scans_start_than_may_run() {
        let jobs = Jobs::new(1);
        let running = jobs.start(&ann()).unwrap();
        assert_eq!(jobs.start(&ann()).unwrap_err(), Refusal::Busy { limit: 1 });
        drop(running);
        assert!(jobs.start(&ann()).is_ok());
    }

    #[test]
    fn a_limit_of_nothing_still_lets_one_scan_run() {
        let jobs = Jobs::new(0);
        assert!(jobs.start(&ann()).is_ok());
    }

    #[test]
    fn cancel_reaches_the_scan_it_names_and_no_other() {
        let jobs = Jobs::new(2);
        let first = jobs.start(&ann()).unwrap();
        let second = jobs.start(&ann()).unwrap();
        assert!(jobs.cancel(first.number(), &ann()));
        assert!(first.cancel_token().is_cancelled());
        assert!(!second.cancel_token().is_cancelled());
        // A scan that is not there: one that ended, or one that never was.
        let number = first.number();
        drop(first);
        assert!(!jobs.cancel(number, &ann()));
        assert!(!jobs.cancel(99, &ann()));
    }

    #[test]
    fn a_scan_is_its_owners_and_an_administrators_and_nobody_elses() {
        let jobs = Jobs::new(4);
        let of_ann = jobs.start(&ann()).unwrap();
        let bob = user("bob");
        let of_bob = jobs.start(&bob).unwrap();
        let root = administrator("root");

        // Each sees the own one, an administrator sees both.
        assert_eq!(jobs.running_of(&ann()), [of_ann.number()]);
        assert_eq!(jobs.running_of(&bob), [of_bob.number()]);
        assert_eq!(jobs.running_of(&root), [of_ann.number(), of_bob.number()]);

        // To stop the other's scan is to stop a scan that is not there,
        // and it goes on.
        assert!(!jobs.cancel(of_ann.number(), &bob));
        assert!(!of_ann.cancel_token().is_cancelled());
        assert!(jobs.cancel(of_bob.number(), &bob));
        assert!(of_bob.cancel_token().is_cancelled());
        // An administrator stops anybody's.
        assert!(jobs.cancel(of_ann.number(), &root));
        assert!(of_ann.cancel_token().is_cancelled());

        // And what has ended is counted the same way.
        drop(of_ann);
        assert_eq!(jobs.finished_of(&ann()), 1);
        assert_eq!(jobs.finished_of(&bob), 0);
        assert_eq!(jobs.finished_of(&root), 1);
        drop(of_bob);
        assert_eq!(jobs.finished_of(&bob), 1);
        assert_eq!(jobs.finished_of(&root), 2);
        assert_eq!(jobs.finished(), 2);
    }

    #[test]
    fn what_was_asked_for_with_an_administrators_rights_is_not_the_same_users_without_them() {
        // On Windows one user has programs with an administrator's
        // rights and programs without at a time. Ann asks for one scan
        // from each.
        let jobs = Jobs::new(4);
        let with_rights = jobs.start(&administrator("ann")).unwrap();
        let without = jobs.start(&ann()).unwrap();

        // Without the rights she is told of the one, with them of both.
        assert_eq!(jobs.running_of(&ann()), [without.number()]);
        assert_eq!(
            jobs.running_of(&administrator("ann")),
            [with_rights.number(), without.number()]
        );

        // And without them she cannot stop the other: for that caller
        // it is a scan that is not there, and it goes on.
        assert!(!jobs.cancel(with_rights.number(), &ann()));
        assert!(!with_rights.cancel_token().is_cancelled());
        // It is the administrators', and not hers with the rights:
        // another administrator is told of it and stops it.
        let root = administrator("root");
        assert_eq!(
            jobs.running_of(&root),
            [with_rights.number(), without.number()]
        );
        assert!(jobs.cancel(with_rights.number(), &root));
        assert!(with_rights.cancel_token().is_cancelled());
        // And so can she, with the rights, as she can stop the one that
        // she asked for without them.
        assert!(jobs.cancel(with_rights.number(), &administrator("ann")));
        assert!(jobs.cancel(without.number(), &administrator("ann")));

        // What has ended is counted the same way.
        drop(with_rights);
        assert_eq!(jobs.finished_of(&ann()), 0);
        assert_eq!(jobs.finished_of(&administrator("ann")), 1);
        drop(without);
        assert_eq!(jobs.finished_of(&ann()), 1);
        assert_eq!(jobs.finished_of(&administrator("ann")), 2);
    }

    #[test]
    fn one_user_has_only_a_share_of_the_scans() {
        let jobs = Jobs::new(3).with_share(1);
        let of_ann = jobs.start(&ann()).unwrap();
        // One more of hers is one too many, and that is said as what it
        // is: not that the service is full.
        assert_eq!(jobs.start(&ann()).unwrap_err(), Refusal::Share { limit: 1 });
        // Somebody else's is not.
        let of_bob = jobs.start(&user("bob")).unwrap();

        // With an administrator's rights she is not held to the share,
        // and what she starts that way does not count in it: the scan
        // that she has without them is still her one.
        let as_administrator = jobs.start(&administrator("ann")).unwrap();
        // The three that may run, run.
        assert_eq!(jobs.start(&ann()).unwrap_err(), Refusal::Busy { limit: 3 });
        drop(of_ann);
        let again = jobs.start(&ann()).unwrap();
        assert_eq!(again.number(), 4);

        // What the service runs at a time holds for everybody.
        assert_eq!(
            jobs.start(&administrator("ann")).unwrap_err(),
            Refusal::Busy { limit: 3 }
        );
        drop((of_bob, as_administrator, again));
    }

    #[test]
    fn a_share_of_nothing_is_a_share_of_one() {
        let jobs = Jobs::new(2).with_share(0);
        assert!(jobs.start(&ann()).is_ok());
    }

    #[test]
    fn a_scan_that_a_schedule_started_has_a_place_of_its_own() {
        // One place for callers, and it is taken.
        let jobs = Jobs::new(1);
        let of_a_caller = jobs.start(&ann()).unwrap();
        assert_eq!(jobs.scheduled(), None);
        // A schedule's scan starts all the same, in the same row of
        // numbers.
        let scheduled = jobs.start_scheduled("the service").unwrap();
        assert_eq!(scheduled.number(), 2);
        assert_eq!(jobs.scheduled(), Some(2));
        assert_eq!(jobs.running(), [1, 2]);
        // One at a time.
        assert_eq!(
            jobs.start_scheduled("the service").unwrap_err(),
            Refusal::Busy { limit: 1 }
        );
        // It takes no caller's place: with the caller's scan over, the
        // next caller has that place, while the schedule's scan runs.
        drop(of_a_caller);
        let next = jobs.start(&ann()).unwrap();
        assert_eq!(jobs.start(&ann()).unwrap_err(), Refusal::Busy { limit: 1 });
        // Nor anybody's share.
        let shared = Jobs::new(4).with_share(1);
        let _scheduled = shared.start_scheduled("ann").unwrap();
        let _ann = shared.start(&ann()).unwrap();

        // It is an administrator's to see and to stop, and no user's:
        // not even one that the system writes as it writes the service.
        assert_eq!(jobs.running_of(&administrator("root")), [2, next.number()]);
        assert_eq!(jobs.running_of(&ann()), [next.number()]);
        assert!(!jobs.cancel(2, &user("the service")));
        assert!(!scheduled.cancel_token().is_cancelled());
        assert!(jobs.cancel(2, &administrator("root")));
        assert!(scheduled.cancel_token().is_cancelled());

        // When it has ended, the next one can start, and it is counted
        // among the scans that ended, for an administrator.
        drop(scheduled);
        assert_eq!(jobs.scheduled(), None);
        assert_eq!(jobs.finished_of(&administrator("root")), 2);
        assert_eq!(jobs.finished_of(&ann()), 1);
        assert_eq!(jobs.finished_of(&user("the service")), 0);
        let again = jobs.start_scheduled("the service").unwrap();
        assert_eq!(again.number(), 4);

        // A service on its way out starts none, and stops the one that
        // runs.
        jobs.close();
        assert!(again.cancel_token().is_cancelled());
        drop(again);
        assert_eq!(
            jobs.start_scheduled("the service").unwrap_err(),
            Refusal::Closing
        );
    }

    #[test]
    fn a_scan_that_is_given_up_leaves_its_place_before_its_threads_come_back() {
        let jobs = Jobs::new(1);
        let of_a_caller = jobs.start(&ann()).unwrap();
        let scheduled = jobs.start_scheduled("the service").unwrap();
        // A scan on a schedule is watched over: its token keeps the
        // files that the scan is at. A caller's does not.
        assert!(!jobs.give_up_scheduled(of_a_caller.number()));
        assert!(!jobs.give_up_scheduled(7));
        assert!(!of_a_caller.cancel_token().is_cancelled());
        assert_eq!(jobs.finished_of(&administrator("root")), 0);

        // Whoever watches reads the steps of a scan by its number.
        assert_eq!(jobs.steps_of(scheduled.number()), Some(0));
        scheduled.cancel_token().step();
        assert_eq!(jobs.steps_of(scheduled.number()), Some(1));
        assert_eq!(jobs.steps_of(7), None);

        assert!(jobs.give_up_scheduled(scheduled.number()));
        assert_eq!(jobs.steps_of(scheduled.number()), None);
        // It is told to stop, it has no place, and it is counted as
        // ended, once.
        assert!(scheduled.cancel_token().is_cancelled());
        assert_eq!(jobs.scheduled(), None);
        assert_eq!(
            jobs.running_of(&administrator("root")),
            [of_a_caller.number()]
        );
        assert_eq!(jobs.finished_of(&administrator("root")), 1);
        assert!(!jobs.give_up_scheduled(scheduled.number()));
        // The next one starts while the threads of that one are still
        // somewhere.
        let next = jobs.start_scheduled("the service").unwrap();
        assert_eq!(jobs.scheduled(), Some(next.number()));
        // And when they come back, nothing comes of it: the place of
        // the next one is the next one's, and nothing is counted twice.
        drop(scheduled);
        assert_eq!(jobs.scheduled(), Some(next.number()));
        assert_eq!(jobs.finished_of(&administrator("root")), 1);
        drop(next);
        drop(of_a_caller);
        assert_eq!(jobs.finished_of(&administrator("root")), 3);
        assert!(jobs.wait_until_idle(Duration::ZERO));
    }

    #[test]
    fn closing_stops_what_runs_and_starts_nothing_new() {
        let jobs = Jobs::new(2);
        let running = jobs.start(&ann()).unwrap();
        jobs.close();
        assert!(running.cancel_token().is_cancelled());
        assert_eq!(jobs.start(&ann()).unwrap_err(), Refusal::Closing);
    }

    #[test]
    fn waiting_ends_when_the_last_scan_does() {
        let jobs = Arc::new(Jobs::new(1));
        assert!(jobs.wait_until_idle(Duration::ZERO));

        let job = jobs.start(&ann()).unwrap();
        assert!(!jobs.wait_until_idle(Duration::from_millis(20)));
        let waiter = {
            let jobs = Arc::clone(&jobs);
            thread::spawn(move || jobs.wait_until_idle(Duration::from_secs(30)))
        };
        drop(job);
        assert!(waiter.join().unwrap());
    }
}
