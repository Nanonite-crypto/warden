//! The scans that run, by number.
//!
//! A scan gets a number when it starts, and that number is how another
//! connection cancels it. The numbers count up for as long as the service
//! runs and are never given out twice. At most a fixed count of scans run
//! at a time: each brings its own worker threads, and a service that
//! starts as many as it is asked for is one that anybody can bring to its
//! knees.

use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use warden_engine::CancelToken;

/// Why a scan was not started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// As many scans run as may run at a time.
    Busy {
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
}

#[derive(Debug)]
struct State {
    next: u64,
    running: BTreeMap<u64, CancelToken>,
    finished: u64,
    closing: bool,
}

/// A scan that runs. When this is dropped, the scan has ended, however it
/// ended.
#[derive(Debug)]
pub struct Job<'a> {
    jobs: &'a Jobs,
    number: u64,
    cancel: CancelToken,
}

impl Jobs {
    /// A registry that lets `limit` scans run at a time, and at least one.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(State {
                next: 1,
                running: BTreeMap::new(),
                finished: 0,
                closing: false,
            }),
            ended: Condvar::new(),
            limit: limit.max(1),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is numbers and flags that are whole after every
        // statement, so a thread that panicked while holding the lock
        // left nothing half done.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers a scan that is about to start.
    ///
    /// # Errors
    ///
    /// If too many scans run already, or the service is on its way out.
    pub fn start(&self) -> Result<Job<'_>, Refusal> {
        let mut state = self.lock();
        if state.closing {
            return Err(Refusal::Closing);
        }
        if state.running.len() >= self.limit {
            return Err(Refusal::Busy { limit: self.limit });
        }
        let number = state.next;
        state.next += 1;
        let cancel = CancelToken::new();
        state.running.insert(number, cancel.clone());
        Ok(Job {
            jobs: self,
            number,
            cancel,
        })
    }

    /// Asks the scan with this number to stop. Returns whether such a scan
    /// was running: one that has just ended is not there any more, and
    /// that is no fault.
    pub fn cancel(&self, number: u64) -> bool {
        match self.lock().running.get(&number) {
            Some(cancel) => {
                cancel.cancel();
                true
            }
            None => false,
        }
    }

    /// Lets no further scan start and asks every scan that runs to stop.
    pub fn close(&self) {
        let mut state = self.lock();
        state.closing = true;
        for cancel in state.running.values() {
            cancel.cancel();
        }
    }

    /// The numbers of the scans that run, lowest first.
    #[must_use]
    pub fn running(&self) -> Vec<u64> {
        self.lock().running.keys().copied().collect()
    }

    /// How many scans have ended since the service started, cancelled and
    /// failed ones included.
    #[must_use]
    pub fn finished(&self) -> u64 {
        self.lock().finished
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
        state.running.remove(&self.number);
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

    #[test]
    fn numbers_count_up_and_are_not_given_out_twice() {
        let jobs = Jobs::new(2);
        let first = jobs.start().unwrap();
        let second = jobs.start().unwrap();
        assert_eq!((first.number(), second.number()), (1, 2));
        assert_eq!(jobs.running(), [1, 2]);
        drop(first);
        let third = jobs.start().unwrap();
        assert_eq!(third.number(), 3);
        assert_eq!(jobs.running(), [2, 3]);
        assert_eq!(jobs.finished(), 1);
    }

    #[test]
    fn no_more_scans_start_than_may_run() {
        let jobs = Jobs::new(1);
        let running = jobs.start().unwrap();
        assert_eq!(jobs.start().unwrap_err(), Refusal::Busy { limit: 1 });
        drop(running);
        assert!(jobs.start().is_ok());
    }

    #[test]
    fn a_limit_of_nothing_still_lets_one_scan_run() {
        let jobs = Jobs::new(0);
        assert!(jobs.start().is_ok());
    }

    #[test]
    fn cancel_reaches_the_scan_it_names_and_no_other() {
        let jobs = Jobs::new(2);
        let first = jobs.start().unwrap();
        let second = jobs.start().unwrap();
        assert!(jobs.cancel(first.number()));
        assert!(first.cancel_token().is_cancelled());
        assert!(!second.cancel_token().is_cancelled());
        // A scan that is not there: one that ended, or one that never was.
        let number = first.number();
        drop(first);
        assert!(!jobs.cancel(number));
        assert!(!jobs.cancel(99));
    }

    #[test]
    fn closing_stops_what_runs_and_starts_nothing_new() {
        let jobs = Jobs::new(2);
        let running = jobs.start().unwrap();
        jobs.close();
        assert!(running.cancel_token().is_cancelled());
        assert_eq!(jobs.start().unwrap_err(), Refusal::Closing);
    }

    #[test]
    fn waiting_ends_when_the_last_scan_does() {
        let jobs = Arc::new(Jobs::new(1));
        assert!(jobs.wait_until_idle(Duration::ZERO));

        let job = jobs.start().unwrap();
        assert!(!jobs.wait_until_idle(Duration::from_millis(20)));
        let waiter = {
            let jobs = Arc::clone(&jobs);
            thread::spawn(move || jobs.wait_until_idle(Duration::from_secs(30)))
        };
        drop(job);
        assert!(waiter.join().unwrap());
    }
}
