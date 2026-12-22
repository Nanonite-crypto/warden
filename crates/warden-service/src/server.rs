//! The service's side of a conversation.
//!
//! [`Server`] is what all connections share: the scanner, the scans that
//! run, and the limits. [`Server::handle`] is one connection from its
//! `hello` to its end, on the thread that calls it.
//!
//! # A caller cannot hold up a scan
//!
//! While a scan runs, what it has to say goes into a queue, and a second
//! thread writes the queue to the caller. If the caller reads slowly, the
//! queue fills and what does not fit is dropped: progress is out of date a
//! moment later anyway, and every detection is in the report again. If the
//! caller is gone, the scan is cancelled, because nobody is left to run it
//! for. Either way the scan itself never waits for its caller, so it can
//! always be cancelled, and it frees its place when it ends.
//!
//! The report at the end is written when the scan has ended and has given
//! back its place. The caller has a time to take each part of it in.
//!
//! # A caller cannot hold on to the service either
//!
//! Every caller takes one of a limited number of places, and a thread. A
//! caller that connects and says nothing, that begins a message and does
//! not end it, or that asks for a report and does not read it, would keep
//! both for as long as it liked, and enough of them would keep everybody
//! else out. So every wait for a caller has an end, [`Patience`] says
//! which, and a caller that is not heard from or does not listen in that
//! time is told so, if it still listens, and let go. A new connection
//! can be made at once.
//!
//! What this does not stop is a caller that keeps asking. For that, one
//! user can be held to a share of the places and of the scans that run
//! at a time: see [`Config`]. The service in a terminal has one user and
//! uses neither.
//!
//! # With whose rights a scan reads
//!
//! [`ScansAs`] says. A service that is its user's own program scans with
//! its own rights, which are its callers'. A service that has more
//! rights than its callers asks each connection for the caller's, once,
//! when the caller has connected, and every scan of that conversation
//! lists and opens with them: see [`Known::rights`]. A caller whose
//! connection has none to give is still a caller. It is told so when it
//! asks for a scan, and nothing is scanned with the service's rights in
//! their place.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use warden_engine::text::printable;
use warden_engine::{
    Detection, ENGINE_VERSION, Finding, PartialScan, Progress, Recorded, Rights, ScanError,
    ScanObserver, ScanReport, Scanner, Skipped,
};
use warden_ipc::{
    ClientMessage, Connection, Error, ErrorCode, MAX_ENTRY, PART_BYTES, PROTOCOL, ReportList,
    ServerMessage, Status, Timeouts,
};

use crate::jobs::{Jobs, Refusal};
use crate::request;
use crate::who::{BelowOrdinary, Identity, Known, Withheld};

/// The service's version, as it names it in `hello` and `status`.
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// How many messages of a running scan wait for a caller that reads
/// slowly before the next ones are dropped.
const EVENT_QUEUE: usize = 1024;

/// How many bytes of such messages wait at most. A detection can be large,
/// and a thousand large ones are more than a caller that does not read is
/// worth.
const EVENT_QUEUE_BYTES: usize = 4 * 1024 * 1024;

/// What a progress message counts as, in bytes, against that limit.
const PROGRESS_BYTES: usize = 128;

/// How much of a text that came from a caller is put into one line of the
/// log.
const LOGGED_CHARS: usize = 300;

/// How long a service that was stopped waits for its scans to end.
pub(crate) const STOP_PATIENCE: Duration = Duration::from_secs(10);

/// How long the service waits for a caller, at each point where it does.
///
/// When one of these times runs out, the caller is told, with the error
/// code `timeout`, and its connection is ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Patience {
    /// For `hello`, from the moment a caller has connected.
    pub hello: Duration,
    /// For the next request of a caller that has said `hello` and has
    /// nothing under way.
    pub idle: Duration,
    /// For the whole of a message, from its first byte.
    pub message: Duration,
    /// For the caller to take one message of the service's.
    pub answer: Duration,
}

impl Default for Patience {
    fn default() -> Self {
        Self {
            hello: Duration::from_secs(10),
            idle: Duration::from_secs(10 * 60),
            message: Duration::from_secs(10),
            answer: Duration::from_secs(30),
        }
    }
}

/// With whose rights a scan lists folders and opens files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScansAs {
    /// The service's own. Right for a service that has no more rights
    /// than its callers: the one in a terminal, which is its user's own
    /// program.
    #[default]
    Itself,
    /// The caller's, as the connection hands them over. For a service
    /// that has more rights than its callers. A caller whose connection
    /// hands over none gets no scan, and is told why.
    Caller,
}

/// The limits of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// How many scans run at a time. One more is turned away as "busy".
    pub max_scans: usize,
    /// How many of them may be one user's. One more of that user's is
    /// turned away as "busy", whatever else runs. The default is all of
    /// them: a service in a terminal has one user. A scan that was asked
    /// for with an administrator's rights is not held to this and does
    /// not count in it.
    pub max_scans_per_user: usize,
    /// How many callers are connected at a time. One more is told "busy"
    /// and let go.
    pub max_connections: usize,
    /// How many of them may be one user's. One more of that user's is
    /// told "busy" and let go, whoever else is connected. The default is
    /// all of them: a service in a terminal has one user. A caller with
    /// an administrator's rights is not held to this and does not count
    /// in it.
    pub max_connections_per_user: usize,
    /// How many of the places are kept for callers with an
    /// administrator's rights, so that a service that is full of others
    /// can still be asked how it is and told to stop a scan. None by
    /// default.
    pub kept_for_administrators: usize,
    /// With whose rights a scan reads.
    pub scans_as: ScansAs,
    /// How long a caller is waited for.
    pub patience: Patience,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_scans: 2,
            max_scans_per_user: 2,
            max_connections: 32,
            max_connections_per_user: 32,
            kept_for_administrators: 0,
            scans_as: ScansAs::default(),
            patience: Patience::default(),
        }
    }
}

impl Config {
    /// The limits of a service that is installed for a whole computer
    /// and runs with more rights than its callers.
    ///
    /// It reads with each caller's rights and never with its own. And
    /// every user is held to a share, of the places for callers and of
    /// the scans that run at a time, so that one user cannot keep the
    /// others out by asking often enough; some places are kept for
    /// administrators, who have to get through to a service that is
    /// full. The numbers are a judgment: four scans, each with a worker
    /// for every processor, are as much as a computer does well at a
    /// time, and half of them is the most that one user gets.
    #[must_use]
    pub fn installed() -> Self {
        Self {
            max_scans: 4,
            max_scans_per_user: 2,
            max_connections: 32,
            max_connections_per_user: 8,
            kept_for_administrators: 2,
            scans_as: ScansAs::Caller,
            patience: Patience::default(),
        }
    }
}

/// Whether `count` is 1, 10, 100 and so on: the counts at which
/// something that can happen very often is still written down.
fn is_a_power_of_ten(mut count: u64) -> bool {
    if count == 0 {
        return false;
    }
    while count.is_multiple_of(10) {
        count /= 10;
    }
    count == 1
}

/// A time as a message to a caller says it: "10 s", "10 min".
fn in_words(time: Duration) -> String {
    let seconds = time.as_secs();
    if seconds >= 120 && seconds.is_multiple_of(60) {
        format!("{} min", seconds / 60)
    } else if time.subsec_millis() == 0 {
        format!("{seconds} s")
    } else {
        format!("{:.1} s", time.as_secs_f64())
    }
}

/// Where the service writes what it does, one line at a time.
pub type Log = dyn Fn(&str) + Send + Sync;

/// The places that callers without an administrator's rights have taken,
/// once the service knows who they are. A caller with those rights is
/// held to the number of connections and to nothing else, and is not in
/// these counts: the same user's programs without them must not be able
/// to take its place, and they are the same user to the system.
#[derive(Debug, Default)]
struct Seats {
    /// How many each user has.
    of: HashMap<String, usize>,
    /// How many that is in all.
    common: usize,
}

/// What all connections of a service share.
pub struct Server {
    scanner: Scanner,
    jobs: Jobs,
    config: Config,
    connections: AtomicUsize,
    seats: Mutex<Seats>,
    stopping: AtomicBool,
    /// How long whoever serves waits for the scans once the service
    /// was stopped, in thousandths of a second.
    stop_millis: AtomicU64,
    /// How many callers were let go because they run below the level
    /// of an ordinary program.
    below_ordinary: AtomicU64,
    /// How many callers were let go because the connection did not
    /// say who they are.
    unnamed: AtomicU64,
    started: Instant,
    log: Box<Log>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("jobs", &self.jobs)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// With what a caller's scans read: settled once, when the caller has
/// connected, and the same for every scan of the conversation.
enum Reading {
    /// With the service's own rights.
    AsItself,
    /// With the caller's.
    As(Arc<dyn Rights>),
    /// Not at all: the service scans with its callers' rights, and this
    /// caller's are not to be had. What the caller is told when it asks
    /// for a scan.
    Refused(ErrorCode, String),
}

/// The caller is gone, or the connection is of no more use.
struct Gone;

impl From<Error> for Gone {
    fn from(_: Error) -> Self {
        Self
    }
}

impl Server {
    /// A service that scans with `scanner`, within the limits of `config`,
    /// and says what it does to `log`.
    #[must_use]
    pub fn new(scanner: Scanner, config: Config, log: Box<Log>) -> Self {
        Self {
            scanner,
            jobs: Jobs::new(config.max_scans).with_share(config.max_scans_per_user),
            config,
            connections: AtomicUsize::new(0),
            seats: Mutex::new(Seats::default()),
            stopping: AtomicBool::new(false),
            stop_millis: AtomicU64::new(
                u64::try_from(STOP_PATIENCE.as_millis()).unwrap_or(u64::MAX),
            ),
            below_ordinary: AtomicU64::new(0),
            unnamed: AtomicU64::new(0),
            started: Instant::now(),
            log,
        }
    }

    /// The scans that run.
    #[must_use]
    pub fn jobs(&self) -> &Jobs {
        &self.jobs
    }

    /// The limits this service was given.
    #[must_use]
    pub fn config(&self) -> Config {
        self.config
    }

    /// How many places callers of `user` have at this moment: its
    /// connections, from the moment each was made, without those that
    /// came with an administrator's rights, which are in no user's
    /// share.
    #[must_use]
    pub fn places_of(&self, user: &str) -> usize {
        self.seats().of.get(user).copied().unwrap_or(0)
    }

    /// Begins the end: no scan starts from here on, and every scan that
    /// runs is asked to stop. Each still sends its report, which says that
    /// it was cut short.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.jobs.close();
    }

    /// [`stop`](Self::stop), and how long whoever serves is to wait for
    /// the scans to end. The shortest time that is ever asked for
    /// holds.
    pub(crate) fn stop_within(&self, patience: Duration) {
        let millis = u64::try_from(patience.as_millis()).unwrap_or(u64::MAX);
        self.stop_millis.fetch_min(millis, Ordering::SeqCst);
        self.stop();
    }

    /// How long to wait for the scans of a service that was stopped.
    pub(crate) fn stop_patience(&self) -> Duration {
        Duration::from_millis(self.stop_millis.load(Ordering::SeqCst))
    }

    /// Writes a line to the service's log, for the parts of the service
    /// that are not a conversation.
    pub(crate) fn note(&self, line: &str) {
        (self.log)(line);
    }

    /// Whether [`stop`](Self::stop) was called.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Counts a caller in, if there is room for one more. The caller is
    /// counted out again when what this returns is dropped.
    pub(crate) fn admit(self: &Arc<Self>) -> Option<Admitted> {
        let limit = self.config.max_connections.max(1);
        self.connections
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
                (now < limit).then_some(now + 1)
            })
            .ok()
            .map(|_| Admitted(Arc::clone(self)))
    }

    fn seats(&self) -> std::sync::MutexGuard<'_, Seats> {
        // Counts that are whole after every statement.
        self.seats.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives a caller its place, now that the service knows who it is.
    /// The place is given back when what this returns is dropped.
    ///
    /// # Errors
    ///
    /// Why there is none, as a sentence for the caller: its user has as
    /// many as one user may have, or the places that are not kept for
    /// administrators are taken. Neither is said to a caller with an
    /// administrator's rights. An administrator's programs without those
    /// rights are the same user as the ones with them, so a share that
    /// counted both would let the first keep the second out of the very
    /// places that are kept for it.
    fn seat(&self, who: &Identity) -> Result<Seat<'_>, String> {
        if who.administrator {
            return Ok(Seat {
                server: self,
                counted: None,
            });
        }
        let per_user = self.config.max_connections_per_user.max(1);
        let all = self.config.max_connections.max(1);
        // At least one place is anybody's, whatever is kept.
        let common = all
            .saturating_sub(self.config.kept_for_administrators)
            .max(1);
        let mut seats = self.seats();
        let has = seats.of.get(&who.user).copied().unwrap_or(0);
        if has >= per_user {
            return Err(format!(
                "this user has {has} connections to the service, which is as many as one user may have"
            ));
        }
        if seats.common >= common {
            return Err(format!(
                "the {common} places for callers without administrator rights are taken"
            ));
        }
        seats.common += 1;
        *seats.of.entry(who.user.clone()).or_insert(0) += 1;
        Ok(Seat {
            server: self,
            counted: Some(who.user.clone()),
        })
    }

    /// Tells a caller for whom there is no room that the service is busy.
    /// The caller's `hello` is not waited for: a caller that says nothing
    /// would keep everybody behind it waiting.
    pub(crate) fn turn_away<S: Read + Write + Timeouts>(&self, stream: S) {
        let mut caller = Line::new(stream, self.config.patience.answer);
        // Whether it arrives is the caller's business.
        let _ = caller.say(&ServerMessage::Error {
            id: 0,
            code: ErrorCode::Busy,
            message: format!(
                "the service has {} callers connected, which is as many as it takes",
                self.config.max_connections.max(1)
            ),
        });
    }

    /// Talks to one caller until the caller leaves, says something that
    /// ends the conversation, or is not heard from for longer than the
    /// service waits.
    pub fn handle<S: Read + Write + Send + Timeouts + Known>(&self, stream: S) {
        let mut caller = Line::new(stream, self.config.patience.answer);
        let Ok((who, reading, _seat)) = self.greet(&mut caller) else {
            return;
        };
        // Every way out of this loop is the end of the conversation, and
        // gives the caller's place back.
        while self.answer_one(&mut caller, &who, &reading).is_ok() {}
    }

    /// With what the scans of the caller at `stream` read.
    fn reading<S: Known>(&self, stream: &mut S) -> Reading {
        if self.config.scans_as == ScansAs::Itself {
            return Reading::AsItself;
        }
        match stream.rights() {
            Ok(rights) => Reading::As(rights),
            Err(Withheld::ByTheCaller) => Reading::Refused(
                ErrorCode::NotAllowed,
                "this service scans with the rights of whoever asks, and this caller connected \
                 in a way that lets the service see who it is and not act for it; nothing was \
                 scanned"
                    .to_owned(),
            ),
            Err(Withheld::BySystem(error)) => {
                (self.log)(&format!(
                    "a caller gets no scans: its rights could not be had: {}",
                    printable(&error.to_string(), LOGGED_CHARS)
                ));
                Reading::Refused(
                    ErrorCode::Internal,
                    "this service scans with the rights of whoever asks, and could not get \
                     this caller's from the system; nothing was scanned"
                        .to_owned(),
                )
            }
        }
    }

    /// The start of a conversation. The service finds out who made the
    /// connection and whether that user has a place left. Then the
    /// caller names its protocol, and the service agrees or says which
    /// it speaks.
    fn greet<S: Read + Write + Timeouts + Known>(
        &self,
        caller: &mut Line<S>,
    ) -> Result<(Identity, Reading, Seat<'_>), Gone> {
        // Who is calling is asked of the connection before the caller
        // has said a word. A caller is whoever made the connection, and
        // not whoever writes on it: a program can be handed a
        // connection that somebody else made, and what it writes there
        // is still the other's call.
        let who = match caller.connection.stream_mut().who() {
            Ok(who) => who,
            Err(error) if BelowOrdinary::is_said_by(&error) => {
                // Let go before it has a place or a name. Such a caller
                // may be one of very many, from a program that does
                // nothing else, so the log gets a line for the first,
                // the tenth, the hundredth and so on, and not for each.
                // Whoever is not taken as a caller must not be able to
                // push everything else out of the log. Each reason
                // counts for itself, so that many of one kind do not
                // hide the first of the other.
                let count = self.below_ordinary.fetch_add(1, Ordering::Relaxed) + 1;
                if is_a_power_of_ten(count) {
                    (self.log)(&format!(
                        "a caller was let go: it runs below the level of an ordinary program; \
                         that makes {count} since the service started"
                    ));
                }
                let _ = caller.refuse(
                    0,
                    ErrorCode::NotAllowed,
                    "the service takes no caller that runs below the level of an ordinary \
                     program",
                );
                return Err(Gone);
            }
            Err(error) => {
                let count = self.unnamed.fetch_add(1, Ordering::Relaxed) + 1;
                if is_a_power_of_ten(count) {
                    (self.log)(&format!(
                        "a caller was let go: who it is could not be found out: {}; that \
                         makes {count} since the service started",
                        printable(&error.to_string(), LOGGED_CHARS)
                    ));
                }
                let _ = caller.refuse(
                    0,
                    ErrorCode::NotAllowed,
                    "the service could not find out who is calling; it takes callers whose \
                     connection says who made it",
                );
                return Err(Gone);
            }
        };
        // From this moment the caller has one of its user's places, and
        // not only from its first word: a caller that connects and says
        // nothing counts like any other.
        let seat = match self.seat(&who) {
            Ok(seat) => seat,
            Err(why) => {
                let _ = caller.refuse(0, ErrorCode::Busy, &why);
                return Err(Gone);
            }
        };
        // Asked with the question who it is, so that both answers are
        // about the same caller for as long as the conversation lasts.
        // A caller whose rights are not to be had is still a caller: it
        // is told so when it asks for a scan, and may ask for
        // everything else.
        let reading = self.reading(caller.connection.stream_mut());

        let patience = self.config.patience;
        match caller.hear(patience.hello, patience.message) {
            Ok(ClientMessage::Hello {
                protocol: PROTOCOL, ..
            }) => {
                caller.say(&ServerMessage::Hello {
                    protocol: PROTOCOL,
                    service: SERVICE_VERSION.to_owned(),
                    engine: ENGINE_VERSION.to_owned(),
                })?;
                Ok((who, reading, seat))
            }
            Ok(ClientMessage::Hello { protocol, .. }) => {
                let _ = caller.say(&ServerMessage::Refused {
                    message: format!(
                        "this service speaks protocol {PROTOCOL}, and the caller speaks {protocol}"
                    ),
                    protocols: vec![PROTOCOL],
                });
                Err(Gone)
            }
            Ok(_) | Err(Error::Unknown(_)) => {
                let _ = caller.refuse(0, ErrorCode::Protocol, "the first message is hello");
                Err(Gone)
            }
            Err(error) if error.is_timeout() => {
                let _ = caller.refuse(
                    0,
                    ErrorCode::Timeout,
                    &format!(
                        "no hello within {}, or one that was begun and not ended within {}",
                        in_words(patience.hello),
                        in_words(patience.message)
                    ),
                );
                Err(Gone)
            }
            Err(error) => {
                caller.say_why_it_ends(&error);
                Err(Gone)
            }
        }
    }

    /// Reads one request of the caller `who` and answers it.
    fn answer_one<S: Read + Write + Send + Timeouts>(
        &self,
        caller: &mut Line<S>,
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        let patience = self.config.patience;
        match caller.hear(patience.idle, patience.message) {
            Ok(ClientMessage::Hello { .. }) => {
                caller.refuse(0, ErrorCode::Protocol, "hello was said already")
            }
            Ok(ClientMessage::Scan { id, roots }) => self.scan(caller, id, &roots, who, reading),
            Ok(ClientMessage::Cancel { id, job }) => {
                // A scan of somebody else is, for this caller, a scan
                // that is not there.
                let was_running = self.jobs.cancel(job, who);
                if was_running {
                    (self.log)(&format!("scan {job}: asked to stop"));
                }
                caller.say(&ServerMessage::Cancelled {
                    id,
                    job,
                    was_running,
                })
            }
            Ok(ClientMessage::Status { id }) => caller.say(&ServerMessage::Status {
                id,
                status: Status {
                    service: SERVICE_VERSION.to_owned(),
                    engine: ENGINE_VERSION.to_owned(),
                    uptime_seconds: self.started.elapsed().as_secs(),
                    jobs: self.jobs.running_of(who),
                    scans_finished: self.jobs.finished_of(who),
                    caller: Some(who.clone()),
                },
            }),
            // A whole frame that is no request: one of a later version,
            // perhaps. The caller is told, and may go on.
            Err(Error::Unknown(_)) => caller.refuse(
                0,
                ErrorCode::Protocol,
                "not a request that this service knows",
            ),
            Err(error) if error.is_timeout() => {
                let _ = caller.refuse(
                    0,
                    ErrorCode::Timeout,
                    &format!(
                        "nothing was asked for {}, or a message was begun and not ended within {}; the connection is ended, and a new one can be made",
                        in_words(patience.idle),
                        in_words(patience.message)
                    ),
                );
                Err(Gone)
            }
            Err(error) => {
                caller.say_why_it_ends(&error);
                Err(Gone)
            }
        }
    }

    /// Runs one scan for a caller: the request is checked, the scan gets
    /// its number, runs, and its report goes back in parts.
    fn scan<S: Read + Write + Send + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        roots: &[String],
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        // Before anything is done with what the caller named: without
        // the rights to scan with, not even the question whether a path
        // is there is asked.
        let rights: Option<&dyn Rights> = match reading {
            Reading::AsItself => None,
            Reading::As(rights) => Some(&**rights),
            Reading::Refused(code, why) => return caller.refuse(id, *code, why),
        };
        let roots = match request::roots(roots) {
            Ok(roots) => roots,
            Err(why) => return caller.refuse(id, ErrorCode::BadRequest, &why),
        };
        let job = match self.jobs.start(who) {
            Ok(job) => job,
            Err(Refusal::Busy { limit }) => {
                let why = format!(
                    "the service runs {limit} {} already, which is as many as it runs at a time",
                    if limit == 1 { "scan" } else { "scans" }
                );
                return caller.refuse(id, ErrorCode::Busy, &why);
            }
            Err(Refusal::Share { limit }) => {
                let why = format!(
                    "the service runs {limit} {} of this user already, which is as many as one user may have at a time",
                    if limit == 1 { "scan" } else { "scans" }
                );
                return caller.refuse(id, ErrorCode::Busy, &why);
            }
            Err(Refusal::Closing) => {
                return caller.refuse(id, ErrorCode::Busy, "the service is stopping");
            }
        };
        let number = job.number();
        caller.say(&ServerMessage::Accepted { id, job: number })?;
        (self.log)(&format!(
            "scan {number}: started, {} {}{}",
            roots.len(),
            if roots.len() == 1 { "path" } else { "paths" },
            if rights.is_some() {
                ", with the caller's rights"
            } else {
                ""
            }
        ));

        let (events, queue) = mpsc::sync_channel::<(ServerMessage, usize)>(EVENT_QUEUE);
        let queued = AtomicUsize::new(0);
        let cancel = job.cancel_token().clone();
        let (outcome, caller_is_there) = thread::scope(|scope| {
            // Writes what the scan says while it runs.
            let writer = scope.spawn(|| {
                for (message, size) in queue {
                    let sent = caller.say(&message);
                    queued.fetch_sub(size, Ordering::SeqCst);
                    if sent.is_err() {
                        // Nobody is left to scan for.
                        cancel.cancel();
                        return false;
                    }
                }
                true
            });
            let mut forward = Forward {
                id,
                events: &events,
                queued: &queued,
            };
            let outcome = match rights {
                Some(rights) => {
                    self.scanner
                        .scan_as(&roots, &mut forward, job.cancel_token(), rights)
                }
                None => self.scanner.scan(&roots, &mut forward, job.cancel_token()),
            };
            // The scan has ended, whatever becomes of its report: its
            // place is free for the next one.
            drop(job);
            // No more events: the writer sends what is queued and ends.
            drop(events);
            // A writer that panicked has not delivered.
            let caller_is_there = writer.join().unwrap_or(false);
            (outcome, caller_is_there)
        });

        match outcome {
            Ok(report) => {
                (self.log)(&format!(
                    "scan {number}: {}, {} files, {} detected, {:.2} s{}",
                    if report.cancelled {
                        "stopped"
                    } else {
                        "finished"
                    },
                    report.stats.files_scanned,
                    report.stats.detections,
                    report.duration.as_secs_f64(),
                    if caller_is_there {
                        ""
                    } else {
                        ", and its caller is gone"
                    }
                ));
                if !caller_is_there {
                    return Err(Gone);
                }
                caller.send_report(id, report)
            }
            Err(error) => {
                let why = chain(&error);
                (self.log)(&format!(
                    "scan {number}: not run: {}",
                    printable(&why, LOGGED_CHARS)
                ));
                if !caller_is_there {
                    return Err(Gone);
                }
                caller.refuse(id, code_of(&error), &why)
            }
        }
    }
}

/// A place that a caller has, by who the caller is. Dropping it gives
/// the place back.
struct Seat<'a> {
    server: &'a Server,
    /// The user in whose share it counts. None for a caller with an
    /// administrator's rights, which is in no share.
    counted: Option<String>,
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        let Some(user) = &self.counted else {
            return;
        };
        let mut seats = self.server.seats();
        seats.common = seats.common.saturating_sub(1);
        if let Some(has) = seats.of.get_mut(user) {
            *has = has.saturating_sub(1);
            if *has == 0 {
                seats.of.remove(user);
            }
        }
    }
}

/// A caller that was counted in. Dropping it counts the caller out.
pub(crate) struct Admitted(Arc<Server>);

impl Admitted {
    /// The service that the caller was counted in at.
    pub(crate) fn server(&self) -> &Server {
        &self.0
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Hands what a scan says on to the queue for its caller. Never waits: if
/// the queue is full or its reader is gone, the message is dropped.
struct Forward<'a> {
    id: u64,
    events: &'a SyncSender<(ServerMessage, usize)>,
    /// Bytes in the queue, about.
    queued: &'a AtomicUsize,
}

impl Forward<'_> {
    fn hand_on(&mut self, message: ServerMessage, size: usize) {
        if self.queued.load(Ordering::SeqCst) + size > EVENT_QUEUE_BYTES {
            return;
        }
        // Counted before it is queued: the writer counts it out again the
        // moment it has it, and must not get there first.
        self.queued.fetch_add(size, Ordering::SeqCst);
        if self.events.try_send((message, size)).is_err() {
            self.queued.fetch_sub(size, Ordering::SeqCst);
        }
    }
}

impl ScanObserver for Forward<'_> {
    fn on_detection(&mut self, detection: &Detection) {
        if let Some((detection, size)) = fit(detection) {
            let id = self.id;
            self.hand_on(ServerMessage::Detection { id, detection }, size);
        }
    }

    fn on_progress(&mut self, progress: &Progress) {
        let message = ServerMessage::Progress {
            id: self.id,
            progress: warden_ipc::Progress {
                files_scanned: progress.files_scanned,
                bytes_scanned: progress.bytes_scanned,
                files_skipped: progress.files_skipped,
                detections: progress.detections,
                elapsed_ms: millis(progress.elapsed),
            },
        };
        self.hand_on(message, PROGRESS_BYTES);
    }
}

/// A duration in thousandths of a second, as far as 64 bits go.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The connection to one caller, and how long the caller is given to take
/// a message.
struct Line<S> {
    connection: Connection<S>,
    answer: Duration,
}

impl<S: Read + Write + Timeouts> Line<S> {
    fn new(stream: S, answer: Duration) -> Self {
        Self {
            connection: Connection::new(stream),
            answer,
        }
    }

    /// Waits for the caller's next message: `wait` for it to begin, and
    /// `whole` from there for all of it.
    fn hear(&mut self, wait: Duration, whole: Duration) -> Result<ClientMessage, Error> {
        self.connection.receive_within(wait, whole)
    }

    /// Sends one message. A caller that does not take it in its time
    /// counts as gone.
    fn say(&mut self, message: &ServerMessage) -> Result<(), Gone> {
        self.connection.send_within(message, self.answer)?;
        Ok(())
    }

    /// Answers a request with an error. The conversation goes on.
    fn refuse(&mut self, id: u64, code: ErrorCode, message: &str) -> Result<(), Gone> {
        self.say(&ServerMessage::Error {
            id,
            code,
            message: message.to_owned(),
        })
    }

    /// Before a connection is given up for what arrived on it, the caller
    /// is told why, if there still is a caller.
    fn say_why_it_ends(&mut self, error: &Error) {
        if error.is_closed() {
            return;
        }
        // The texts of these errors are the service's own, with numbers
        // in them and nothing of what the caller sent.
        let _ = self.refuse(0, ErrorCode::Protocol, &error.to_string());
    }
}

/// An error and what caused it, in one line.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        text.push_str(": ");
        text.push_str(&inner.to_string());
        cause = inner.source();
    }
    text
}

/// What kind of failure a scan that could not start is, for the caller.
fn code_of(error: &ScanError) -> ErrorCode {
    match error {
        ScanError::NoRoots => ErrorCode::BadRequest,
        ScanError::Root { source, .. } => match source.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => ErrorCode::NotFound,
            _ => ErrorCode::BadRequest,
        },
        _ => ErrorCode::Internal,
    }
}

/// An entry of one of a report's lists.
trait Entry: Serialize + Clone {
    /// Makes the entry smaller, if there is anything about it that can
    /// go. Returns whether there was.
    fn shrink(&mut self) -> bool;
}

impl Entry for Detection {
    fn shrink(&mut self) -> bool {
        halve(&mut self.findings, &mut self.findings_omitted)
    }
}

impl Entry for Recorded {
    fn shrink(&mut self) -> bool {
        halve(&mut self.findings, &mut self.findings_omitted)
    }
}

impl Entry for Skipped {
    fn shrink(&mut self) -> bool {
        false
    }
}

impl Entry for PartialScan {
    fn shrink(&mut self) -> bool {
        false
    }
}

/// Drops the weaker half of a file's findings and counts them as left
/// out, the way the engine counts the ones it does not list. The verdict
/// rests on the strongest, so those stay.
fn halve(findings: &mut Vec<Finding>, omitted: &mut u64) -> bool {
    if findings.is_empty() {
        return false;
    }
    // Stable: among findings of the same strength the earlier ones stay.
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.confidence));
    let keep = findings.len() / 2;
    let dropped = findings.len() - keep;
    findings.truncate(keep);
    *omitted = omitted.saturating_add(dropped as u64);
    true
}

/// Counts the bytes that are written to it.
struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0 += buffer.len();
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// How many bytes a value takes as JSON.
fn encoded_len(value: &Value) -> Option<usize> {
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).ok()?;
    Some(counter.0)
}

/// An entry as JSON that fits a message, and its size. An entry that is
/// too large is cut down first. `None` if nothing makes it fit.
fn fit<T: Entry>(entry: &T) -> Option<(Value, usize)> {
    let value = serde_json::to_value(entry).ok()?;
    let size = encoded_len(&value)?;
    if size <= MAX_ENTRY {
        return Some((value, size));
    }
    let mut smaller = entry.clone();
    while smaller.shrink() {
        let value = serde_json::to_value(&smaller).ok()?;
        let size = encoded_len(&value)?;
        if size <= MAX_ENTRY {
            return Some((value, size));
        }
    }
    None
}

impl<S: Read + Write + Timeouts> Line<S> {
    /// Sends one list of a report, in as many parts as it takes. Returns
    /// how many entries could not be sent.
    fn send_list<T: Entry>(
        &mut self,
        id: u64,
        list: ReportList,
        entries: Vec<T>,
    ) -> Result<u64, Gone> {
        let mut omitted = 0;
        let mut items = Vec::new();
        let mut bytes = 0;
        for entry in entries {
            let Some((value, size)) = fit(&entry) else {
                omitted += 1;
                continue;
            };
            // Free the entry before the next is turned into JSON: a list
            // can be long.
            drop(entry);
            if !items.is_empty() && bytes + size > PART_BYTES {
                let part = std::mem::take(&mut items);
                self.say(&ServerMessage::ReportPart {
                    id,
                    list,
                    items: part,
                })?;
                bytes = 0;
            }
            // One more for the comma between two entries.
            bytes += size + 1;
            items.push(value);
        }
        if !items.is_empty() {
            self.say(&ServerMessage::ReportPart { id, list, items })?;
        }
        Ok(omitted)
    }

    /// Sends a report: its four lists in parts, then the rest.
    fn send_report(&mut self, id: u64, mut report: ScanReport) -> Result<(), Gone> {
        let detections = std::mem::take(&mut report.detections);
        let recorded = std::mem::take(&mut report.recorded);
        let skipped = std::mem::take(&mut report.skipped);
        let partially_scanned = std::mem::take(&mut report.partially_scanned);

        let mut omitted = 0;
        omitted += self.send_list(id, ReportList::Detections, detections)?;
        omitted += self.send_list(id, ReportList::Recorded, recorded)?;
        omitted += self.send_list(id, ReportList::Skipped, skipped)?;
        omitted += self.send_list(id, ReportList::PartiallyScanned, partially_scanned)?;

        match serde_json::to_value(&report) {
            Ok(report) => self.say(&ServerMessage::Finished {
                id,
                report,
                omitted,
            }),
            Err(_) => self.refuse(id, ErrorCode::Internal, "the report could not be written"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use warden_engine::{Confidence, SkipReason, ThreatCategory, Verdict};
    use warden_ipc::memory;

    use super::*;

    fn finding(confidence: Confidence, reason_bytes: usize) -> Finding {
        Finding::new(
            "test",
            "Test.Large",
            ThreatCategory::Malware,
            confidence,
            vec!["r".repeat(reason_bytes)],
        )
    }

    fn detection(findings: Vec<Finding>) -> Detection {
        Detection {
            path: PathBuf::from("/somewhere/file.bin"),
            size: 1,
            sha256: "00".repeat(32),
            verdict: Verdict::Malicious,
            trust: None,
            findings,
            findings_omitted: 0,
        }
    }

    fn skipped(name: &str, detail_bytes: usize) -> Skipped {
        Skipped {
            path: PathBuf::from(name),
            folder: false,
            reason: SkipReason::AccessDenied,
            detail: "d".repeat(detail_bytes),
        }
    }

    /// Everything that `send` puts on a connection, read back.
    fn sent(send: impl FnOnce(&mut Line<memory::Stream>)) -> Vec<ServerMessage> {
        let (near, far) = memory::pair();
        let mut service = Line::new(far, Duration::from_secs(5));
        send(&mut service);
        drop(service);
        let mut caller = Connection::new(near);
        let mut messages = Vec::new();
        loop {
            match caller.receive::<ServerMessage>() {
                Ok(message) => messages.push(message),
                Err(error) if error.is_closed() => return messages,
                Err(error) => panic!("{error}"),
            }
        }
    }

    #[test]
    fn an_entry_that_fits_goes_as_it_is() {
        let entry = detection(vec![finding(Confidence::High, 100)]);
        let (value, size) = fit(&entry).unwrap();
        assert_eq!(value, serde_json::to_value(&entry).unwrap());
        assert_eq!(size, serde_json::to_vec(&entry).unwrap().len());
    }

    #[test]
    fn an_entry_that_is_too_large_keeps_its_strongest_findings_and_counts_the_rest() {
        // A hundred findings of twenty kilobytes each: two megabytes. Ten
        // of them are certain, and they are not at the front.
        let mut findings: Vec<Finding> =
            (0..90).map(|_| finding(Confidence::Low, 20_000)).collect();
        for index in 0..10 {
            findings.insert(index * 9 + 5, finding(Confidence::Definitive, 20_000));
        }
        let entry = detection(findings);
        assert!(serde_json::to_vec(&entry).unwrap().len() > 2 * MAX_ENTRY - 200_000);

        let (value, size) = fit(&entry).unwrap();
        assert!(size <= MAX_ENTRY, "{size}");
        let smaller: Detection = serde_json::from_value(value).unwrap();
        // The file, its verdict and every finding that the verdict rests
        // on are still there, and what went is counted.
        assert_eq!(smaller.path, entry.path);
        assert_eq!(smaller.verdict, Verdict::Malicious);
        assert_eq!(
            smaller.findings.len() as u64 + smaller.findings_omitted,
            100
        );
        assert!(smaller.findings_omitted > 0);
        let certain = smaller
            .findings
            .iter()
            .filter(|finding| finding.confidence == Confidence::Definitive)
            .count();
        assert_eq!(certain, 10);
    }

    #[test]
    fn a_large_entry_with_nothing_to_drop_is_counted_and_the_others_are_sent() {
        let entries = vec![
            skipped("/one", 10),
            skipped("/huge", MAX_ENTRY + 1),
            skipped("/three", 10),
        ];
        assert!(fit(&entries[1]).is_none());

        let mut omitted = None;
        let messages = sent(|caller| {
            omitted = caller.send_list(4, ReportList::Skipped, entries).ok();
        });
        assert_eq!(omitted, Some(1));
        let [ServerMessage::ReportPart { id: 4, list, items }] = messages.as_slice() else {
            panic!("{} messages", messages.len());
        };
        assert_eq!(*list, ReportList::Skipped);
        let paths: Vec<&str> = items
            .iter()
            .map(|item| item["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, ["/one", "/three"]);
    }

    #[test]
    fn a_list_is_cut_into_parts_and_keeps_its_order() {
        // Ten entries of a hundred kilobytes: two fit a part, a third
        // does not.
        let entries: Vec<Skipped> = (0..10)
            .map(|index| skipped(&format!("/{index}"), 100_000))
            .collect();
        let messages = sent(|caller| {
            assert!(
                caller
                    .send_list(1, ReportList::Skipped, entries)
                    .is_ok_and(|n| n == 0)
            );
        });
        assert_eq!(messages.len(), 5);
        let mut order = Vec::new();
        for message in &messages {
            let ServerMessage::ReportPart { items, .. } = message else {
                panic!("not a part: {message:?}");
            };
            assert_eq!(items.len(), 2);
            let bytes = serde_json::to_vec(message).unwrap().len();
            assert!(bytes <= PART_BYTES + 1024, "{bytes}");
            order.extend(
                items
                    .iter()
                    .map(|item| item["path"].as_str().unwrap().to_owned()),
            );
        }
        let expected: Vec<String> = (0..10).map(|index| format!("/{index}")).collect();
        assert_eq!(order, expected);
    }

    #[test]
    fn an_empty_list_is_no_message() {
        let messages = sent(|caller| {
            assert!(
                caller
                    .send_list::<Skipped>(1, ReportList::Skipped, Vec::new())
                    .is_ok()
            );
        });
        assert!(messages.is_empty());
    }

    #[test]
    fn a_time_is_said_the_way_a_person_would() {
        assert_eq!(in_words(Duration::from_secs(10)), "10 s");
        assert_eq!(in_words(Duration::from_secs(90)), "90 s");
        assert_eq!(in_words(Duration::from_secs(600)), "10 min");
        assert_eq!(in_words(Duration::from_millis(1500)), "1.5 s");
        assert_eq!(in_words(Duration::from_millis(200)), "0.2 s");
    }

    #[test]
    fn what_can_happen_very_often_is_written_down_for_the_first_the_tenth_the_hundredth() {
        let written: Vec<u64> = (0..=1200)
            .filter(|&count| is_a_power_of_ten(count))
            .collect();
        assert_eq!(written, [1, 10, 100, 1000]);
        assert!(is_a_power_of_ten(10_000_000_000_000_000_000));
        assert!(!is_a_power_of_ten(u64::MAX));
    }

    #[test]
    fn the_cause_of_an_error_is_in_its_one_line() {
        let error = ScanError::Root {
            path: PathBuf::from("/nowhere"),
            source: io::Error::new(io::ErrorKind::NotFound, "no such folder"),
        };
        assert_eq!(chain(&error), "cannot scan /nowhere: no such folder");
        assert_eq!(code_of(&error), ErrorCode::NotFound);
        assert_eq!(code_of(&ScanError::NoRoots), ErrorCode::BadRequest);
    }
}
