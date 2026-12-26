//! The caller's half of a conversation.
//!
//! [`Client`] says `hello`, numbers the requests, and waits for the answer
//! that belongs to each. It works over anything that reads and writes, so
//! the same code talks to the service through a pipe and to a service in
//! the same process in a test.
//!
//! A caller does not take the service's word for more than it has to. An
//! answer that belongs to no request ends the conversation with an error.
//! What a caller cannot check is how much the service sends: a report is
//! kept in memory as it arrives, as large as it is, the way a scan in the
//! caller's own process would keep it.

use std::io::{Read, Write};

use serde_json::Value;

use crate::connection::{Connection, Error};
use crate::message::{
    ClientMessage, ErrorCode, Exclusions, History, PROTOCOL, Past, Progress, Quarantined, Record,
    ReportList, Returned, Schedules, ServerMessage, Setting, Settings, Status, Taken, ToScan,
};
use crate::schedule::{Days, TimeOfDay};

/// Why a request did not get its answer.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The connection failed or ended.
    #[error(transparent)]
    Connection(#[from] Error),
    /// The service speaks no protocol that this caller speaks.
    #[error(
        "the service does not speak this program's protocol (version {PROTOCOL}); it speaks {protocols:?}: {message}"
    )]
    Refused {
        /// What the service said, for a person.
        message: String,
        /// The versions the service speaks.
        protocols: Vec<u32>,
    },
    /// The service answered the request with an error.
    #[error("{message}")]
    Service {
        /// What kind of failure.
        code: ErrorCode,
        /// What went wrong, for a person.
        message: String,
    },
    /// The service sent something that is no answer to what was asked.
    #[error("the service answered out of turn: {0}")]
    Unexpected(String),
}

impl ClientError {
    /// The code of the error that the service answered with, if it did.
    #[must_use]
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Service { code, .. } => Some(*code),
            _ => None,
        }
    }
}

/// What the service said about itself in its `hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    /// The service's version.
    pub service: String,
    /// The version of the scan engine in the service.
    pub engine: String,
}

/// What a caller is told while its scan runs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ScanEvent<'a> {
    /// The scan has begun, and this is the number of its job. With it the
    /// scan can be cancelled from another connection.
    Accepted {
        /// The service's number for the scan.
        job: u64,
    },
    /// Where the scan stands. A few times a second.
    Progress(Progress),
    /// A file whose verdict is not clean, as the engine writes it in a
    /// report. It is in the report again at the end.
    Detection(&'a Value),
}

/// A scan's result.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanResult {
    /// The engine's report, whole: the lists that came in parts are in
    /// their places.
    pub report: Value,
    /// Entries of the report's lists that the service could not send.
    pub omitted: u64,
    /// How many folders of the list of what scans leave out the scan
    /// did not leave out, because they were not there or were not the
    /// folders that were named.
    pub list_resting: u64,
    /// How many folders the service took out of that list because of
    /// what it saw when the scan started or ended.
    pub list_taken_out: u64,
}

/// A caller's side of a connection to the service, after `hello`.
#[derive(Debug)]
pub struct Client<S> {
    connection: Connection<S>,
    service: ServiceInfo,
    next_id: u64,
}

impl<S: Read + Write> Client<S> {
    /// Says `hello` over `stream` and waits for the service's.
    ///
    /// `name` is this program's name and version, for the service's log.
    ///
    /// # Errors
    ///
    /// [`ClientError::Refused`] if the service speaks another protocol,
    /// and the other errors as their names say.
    pub fn connect(stream: S, name: &str) -> Result<Self, ClientError> {
        let mut connection = Connection::new(stream);
        let said = connection.send(&ClientMessage::Hello {
            protocol: PROTOCOL,
            client: name.to_owned(),
        });
        // A service that has no room says so and hangs up without waiting
        // for the caller's `hello`, which then may not go out at all. What
        // the service said is still there to be read, and is the better
        // answer of the two.
        let first = match connection.receive::<ServerMessage>() {
            Ok(first) => first,
            Err(nothing_came) => return Err(said.err().unwrap_or(nothing_came).into()),
        };
        match first {
            ServerMessage::Hello {
                protocol: PROTOCOL,
                service,
                engine,
            } => {
                said?;
                Ok(Self {
                    connection,
                    service: ServiceInfo { service, engine },
                    next_id: 1,
                })
            }
            ServerMessage::Refused { message, protocols } => {
                Err(ClientError::Refused { message, protocols })
            }
            ServerMessage::Error { code, message, .. } => {
                Err(ClientError::Service { code, message })
            }
            other => Err(unexpected(&other)),
        }
    }

    /// What the service said about itself.
    #[must_use]
    pub fn service(&self) -> &ServiceInfo {
        &self.service
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Has the service scan `roots`, which are full paths, and waits for
    /// the scan to end. `on_event` is called for what the service says in
    /// the meantime.
    ///
    /// A scan that was cancelled ends like any other: with its report,
    /// which says that it was cut short.
    ///
    /// # Errors
    ///
    /// [`ClientError::Service`] if the service turns the request down or
    /// the scan fails, and the other errors as their names say.
    pub fn scan(
        &mut self,
        roots: Vec<String>,
        on_event: &mut dyn FnMut(ScanEvent<'_>),
    ) -> Result<ScanResult, ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::Scan { id, roots })?;
        let mut lists: [Vec<Value>; ReportList::ALL.len()] = Default::default();
        loop {
            let message = match self.connection.receive::<ServerMessage>() {
                Ok(message) => message,
                // A message that a later version of the service knows and
                // this caller does not. What matters still comes.
                Err(Error::Unknown(_)) => continue,
                Err(error) => return Err(error.into()),
            };
            match message {
                ServerMessage::Accepted { id: about, job } if about == id => {
                    on_event(ScanEvent::Accepted { job });
                }
                ServerMessage::Progress {
                    id: about,
                    progress,
                } if about == id => on_event(ScanEvent::Progress(progress)),
                ServerMessage::Detection {
                    id: about,
                    detection,
                } if about == id => on_event(ScanEvent::Detection(&detection)),
                ServerMessage::ReportPart {
                    id: about,
                    list,
                    items,
                } if about == id => lists[position(list)].extend(items),
                ServerMessage::Finished {
                    id: about,
                    report,
                    omitted,
                    list_resting,
                    list_taken_out,
                } if about == id => {
                    let report = assemble(report, lists)?;
                    return Ok(ScanResult {
                        report,
                        omitted,
                        list_resting,
                        list_taken_out,
                    });
                }
                // An error with the number zero is about a message that the
                // service could not read far enough to know its number.
                ServerMessage::Error {
                    id: about,
                    code,
                    message,
                } if about == id || about == 0 => {
                    return Err(ClientError::Service { code, message });
                }
                other => return Err(unexpected(&other)),
            }
        }
    }

    /// Asks the service to cancel the scan with the job number `job`,
    /// which runs over another connection. Returns whether such a scan was
    /// running and was this caller's to stop: the service gives one
    /// answer for a scan that has ended, one that never was, another
    /// user's, and one that was asked for with an administrator's rights
    /// when this caller has none.
    ///
    /// # Errors
    ///
    /// As [`scan`](Self::scan).
    pub fn cancel(&mut self, job: u64) -> Result<bool, ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::Cancel { id, job })?;
        match self.answer(id)? {
            ServerMessage::Cancelled {
                job: cancelled,
                was_running,
                ..
            } if cancelled == job => Ok(was_running),
            other => Err(unexpected(&other)),
        }
    }

    /// Asks how the service is doing.
    ///
    /// # Errors
    ///
    /// As [`scan`](Self::scan).
    pub fn status(&mut self) -> Result<Status, ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::Status { id })?;
        match self.answer(id)? {
            ServerMessage::Status { status, .. } => Ok(status),
            other => Err(unexpected(&other)),
        }
    }

    /// Asks what the service's settings are. With them comes what is to
    /// be known about how they are kept, which is nothing if all is as it
    /// should be.
    ///
    /// # Errors
    ///
    /// As [`scan`](Self::scan).
    pub fn settings(&mut self) -> Result<(Settings, Vec<String>), ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::Settings { id })?;
        match self.answer(id)? {
            ServerMessage::Settings {
                settings, notes, ..
            } => Ok((settings, notes)),
            other => Err(unexpected(&other)),
        }
    }

    /// Asks the service to change one setting, and returns the settings
    /// as they are after it.
    ///
    /// # Errors
    ///
    /// As [`scan`](Self::scan). A caller that may not change settings
    /// gets [`ErrorCode::NeedsAdministrator`](crate::ErrorCode).
    pub fn set(&mut self, setting: Setting) -> Result<(Settings, Vec<String>), ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::Set { id, setting })?;
        match self.answer(id)? {
            ServerMessage::Settings {
                settings, notes, ..
            } => Ok((settings, notes)),
            other => Err(unexpected(&other)),
        }
    }

    /// Asks who changed what in the service's state: at most `limit`
    /// changes, the newest last, with how many older ones were left
    /// out. Zero for as many as one answer holds.
    ///
    /// # Errors
    ///
    /// As [`set`](Self::set).
    pub fn changes(&mut self, limit: u32) -> Result<Record, ClientError> {
        let id = self.next_id();
        self.connection
            .send(&ClientMessage::Changes { id, limit })?;
        match self.answer(id)? {
            ServerMessage::Changes { record, .. } => Ok(record),
            other => Err(unexpected(&other)),
        }
    }

    /// The scans that the service ran and that this caller may be told
    /// of: at most `limit`, the newest last, with how many older ones
    /// were left out. Zero for as many as one answer holds.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses.
    pub fn history(&mut self, limit: u32) -> Result<History, ClientError> {
        let id = self.next_id();
        self.connection
            .send(&ClientMessage::History { id, limit })?;
        match self.answer(id)? {
            ServerMessage::History { history, .. } => Ok(history),
            other => Err(unexpected(&other)),
        }
    }

    /// The folders that scans through the service leave out, with how
    /// each stands at this moment.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses: with
    /// [`ErrorCode::NeedsAdministrator`] for a caller that may not read
    /// the list.
    pub fn exclusions(&mut self) -> Result<Exclusions, ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::Exclusions { id })?;
        self.exclusions_answer(id)
    }

    /// Has every scan through the service leave the folder at `path`
    /// out from now on, which is a full path. The answer is the list as
    /// it is after that, and names the number that the folder got.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses: for a caller
    /// that may not, a path that is no folder, a folder that cannot be
    /// left out, or one that is left out already.
    pub fn exclude(&mut self, path: String) -> Result<Exclusions, ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::Exclude { id, path })?;
        self.exclusions_answer(id)
    }

    /// Takes back the folder that has the number `exclusion` in the
    /// list: scans no longer leave it out. The answer is the list as it
    /// is after that, and names what was taken back.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses: for a caller
    /// that may not, or a number that the list does not have.
    pub fn include(&mut self, exclusion: u64) -> Result<Exclusions, ClientError> {
        let id = self.next_id();
        self.connection
            .send(&ClientMessage::Include { id, exclusion })?;
        self.exclusions_answer(id)
    }

    fn exclusions_answer(&mut self, id: u64) -> Result<Exclusions, ClientError> {
        match self.answer(id)? {
            ServerMessage::Exclusions { exclusions, .. } => Ok(exclusions),
            other => Err(unexpected(&other)),
        }
    }

    /// The scans that are set for a time of day. Every caller is told
    /// when each runs and how much it scans, and a caller that may set
    /// one is told which folders they name.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses.
    pub fn schedules(&mut self) -> Result<Schedules, ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::Schedules { id })?;
        self.schedules_answer(id)
    }

    /// Sets a scan of `what` for the time of day `at`, on `days`, by
    /// the clock of the computer that the service runs on. The answer
    /// is the schedules as they are after that, and names the number
    /// that this one got.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses: for a caller
    /// that may not, a path that is no folder or that the service
    /// could not scan, or when there are as many schedules as there
    /// can be.
    pub fn schedule(
        &mut self,
        days: Days,
        at: TimeOfDay,
        what: ToScan,
    ) -> Result<Schedules, ClientError> {
        let id = self.next_id();
        self.connection
            .send(&ClientMessage::Schedule { id, days, at, what })?;
        self.schedules_answer(id)
    }

    /// Takes back the schedule that has the number `schedule`. The
    /// answer is the schedules as they are after that, and names what
    /// was taken back.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses: for a caller
    /// that may not, or a number that no schedule has.
    pub fn unschedule(&mut self, schedule: u64) -> Result<Schedules, ClientError> {
        let id = self.next_id();
        self.connection
            .send(&ClientMessage::Unschedule { id, schedule })?;
        self.schedules_answer(id)
    }

    fn schedules_answer(&mut self, id: u64) -> Result<Schedules, ClientError> {
        match self.answer(id)? {
            ServerMessage::Schedules { schedules, .. } => Ok(schedules),
            other => Err(unexpected(&other)),
        }
    }

    /// Has the service take the file at `path`, which is a full path,
    /// into the quarantine that it keeps for the whole computer. The
    /// service opens the file with this caller's rights, so it has to
    /// be one that the caller could delete. `past` names the guards
    /// that the file is waved past, and `note` is what a person said
    /// about why.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses: each reason
    /// has a code of its own, see [`ErrorCode`].
    pub fn quarantine_add(
        &mut self,
        path: String,
        past: Past,
        note: Option<String>,
    ) -> Result<Taken, ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::QuarantineAdd {
            id,
            path,
            past,
            note,
        })?;
        // Before the answer the service says once that the copy is
        // made and the file goes now. Taking that message is what
        // tells the service that its caller is still there.
        let mut removing = false;
        loop {
            let message = self.connection.receive::<ServerMessage>()?;
            match message {
                ServerMessage::QuarantineRemoving { id: about } if about == id && !removing => {
                    removing = true;
                }
                ServerMessage::Quarantined { id: about, taken } if about == id => {
                    return Ok(taken);
                }
                ServerMessage::Error {
                    id: about,
                    code,
                    message,
                } if about == id || about == 0 => {
                    return Err(ClientError::Service { code, message });
                }
                other => return Err(unexpected(&other)),
            }
        }
    }

    /// The entries of the service's quarantine that are this caller's
    /// to know of, the oldest first, and what is to be known about the
    /// quarantine itself.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses.
    pub fn quarantine_list(&mut self) -> Result<(Vec<Quarantined>, Vec<String>), ClientError> {
        let id = self.next_id();
        self.connection
            .send(&ClientMessage::QuarantineList { id })?;
        let mut all = Vec::new();
        loop {
            let message = self.connection.receive::<ServerMessage>()?;
            match message {
                ServerMessage::QuarantinePart { id: about, entries } if about == id => {
                    all.extend(entries);
                }
                ServerMessage::QuarantineList {
                    id: about,
                    entries,
                    notes,
                } if about == id => {
                    // What was counted is what was sent: an answer
                    // that lost a part is not shown as the whole list.
                    if entries != all.len() as u64 {
                        return Err(ClientError::Unexpected(format!(
                            "a list of the quarantine that says it has {entries} entries and \
                             brought {}",
                            all.len()
                        )));
                    }
                    return Ok((all, notes));
                }
                ServerMessage::Error {
                    id: about,
                    code,
                    message,
                } if about == id || about == 0 => {
                    return Err(ClientError::Service { code, message });
                }
                other => return Err(unexpected(&other)),
            }
        }
    }

    /// One entry of the service's quarantine, by its identifier or the
    /// beginning of it.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses: no entry that
    /// is this caller's to know of begins so, or more than one does.
    pub fn quarantine_info(&mut self, entry: String) -> Result<Quarantined, ClientError> {
        let id = self.next_id();
        self.connection
            .send(&ClientMessage::QuarantineInfo { id, entry })?;
        match self.answer(id)? {
            ServerMessage::QuarantineInfo { entry, .. } => Ok(entry),
            other => Err(unexpected(&other)),
        }
    }

    /// Has the service put the file of an entry back and remove the
    /// entry: by its identifier or the beginning of it, to where the
    /// file really was, or to the full path `to`. With `overwrite` the
    /// file may take the place of a file that is there.
    ///
    /// For a caller with an administrator's rights. The folder that
    /// the file goes into is opened with this caller's rights.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses: each reason
    /// has a code of its own, see [`ErrorCode`]. The entry is still in
    /// the quarantine then.
    pub fn quarantine_restore(
        &mut self,
        entry: String,
        to: Option<String>,
        overwrite: bool,
    ) -> Result<Returned, ClientError> {
        let id = self.next_id();
        self.connection.send(&ClientMessage::QuarantineRestore {
            id,
            entry,
            to,
            overwrite,
        })?;
        match self.answer(id)? {
            ServerMessage::QuarantineRestored { back, .. } => Ok(back),
            other => Err(unexpected(&other)),
        }
    }

    /// Has the service remove an entry for good, by its identifier or
    /// the beginning of it: the file that it holds cannot be brought
    /// back. Returns the identifier in full, and what else is to be
    /// known.
    ///
    /// For a caller with an administrator's rights.
    ///
    /// # Errors
    ///
    /// If the connection fails, or the service refuses.
    pub fn quarantine_delete(
        &mut self,
        entry: String,
    ) -> Result<(String, Vec<String>), ClientError> {
        let id = self.next_id();
        self.connection
            .send(&ClientMessage::QuarantineDelete { id, entry })?;
        match self.answer(id)? {
            ServerMessage::QuarantineDeleted { entry, notes, .. } => Ok((entry, notes)),
            other => Err(unexpected(&other)),
        }
    }

    /// The one answer to a request that has one. An `error` becomes an
    /// error, and an answer to another request too.
    fn answer(&mut self, id: u64) -> Result<ServerMessage, ClientError> {
        let message = self.connection.receive::<ServerMessage>()?;
        match &message {
            ServerMessage::Error {
                id: about,
                code,
                message,
            } if *about == id || *about == 0 => Err(ClientError::Service {
                code: *code,
                message: message.clone(),
            }),
            ServerMessage::Cancelled { id: about, .. }
            | ServerMessage::Status { id: about, .. }
            | ServerMessage::Settings { id: about, .. }
            | ServerMessage::Changes { id: about, .. }
            | ServerMessage::History { id: about, .. }
            | ServerMessage::Exclusions { id: about, .. }
            | ServerMessage::Schedules { id: about, .. }
            | ServerMessage::QuarantineInfo { id: about, .. }
            | ServerMessage::QuarantineRestored { id: about, .. }
            | ServerMessage::QuarantineDeleted { id: about, .. }
                if *about == id =>
            {
                Ok(message)
            }
            other => Err(unexpected(other)),
        }
    }
}

/// Where a list's entries are kept while they arrive.
fn position(list: ReportList) -> usize {
    match list {
        ReportList::Detections => 0,
        ReportList::Recorded => 1,
        ReportList::Skipped => 2,
        ReportList::PartiallyScanned => 3,
        ReportList::LeftOut => 4,
    }
}

/// Puts the entries that came in parts back into the report.
fn assemble(
    mut report: Value,
    lists: [Vec<Value>; ReportList::ALL.len()],
) -> Result<Value, ClientError> {
    let Some(object) = report.as_object_mut() else {
        return Err(ClientError::Unexpected(
            "a report that is not a JSON object".to_owned(),
        ));
    };
    for (list, mut items) in ReportList::ALL.into_iter().zip(lists) {
        match object.get_mut(list.as_str()) {
            // The report's own list is empty, as it should be. If a
            // service fills it all the same, its entries come first.
            Some(Value::Array(own)) => own.append(&mut items),
            _ => {
                object.insert(list.as_str().to_owned(), Value::Array(items));
            }
        }
    }
    Ok(report)
}

/// The error for an answer that fits no request. It names the kind of
/// message and nothing of what is in it.
fn unexpected(message: &ServerMessage) -> ClientError {
    let kind = match message {
        ServerMessage::Hello { .. } => "hello",
        ServerMessage::Refused { .. } => "refused",
        ServerMessage::Accepted { .. } => "accepted",
        ServerMessage::Progress { .. } => "progress",
        ServerMessage::Detection { .. } => "detection",
        ServerMessage::ReportPart { .. } => "report_part",
        ServerMessage::Finished { .. } => "finished",
        ServerMessage::Cancelled { .. } => "cancelled",
        ServerMessage::Status { .. } => "status",
        ServerMessage::Settings { .. } => "settings",
        ServerMessage::Changes { .. } => "changes",
        ServerMessage::History { .. } => "history",
        ServerMessage::Exclusions { .. } => "exclusions",
        ServerMessage::Schedules { .. } => "schedules",
        ServerMessage::QuarantineRemoving { .. } => "quarantine_removing",
        ServerMessage::Quarantined { .. } => "quarantined",
        ServerMessage::QuarantinePart { .. } => "quarantine_part",
        ServerMessage::QuarantineList { .. } => "quarantine_list",
        ServerMessage::QuarantineInfo { .. } => "quarantine_info",
        ServerMessage::QuarantineRestored { .. } => "quarantine_restored",
        ServerMessage::QuarantineDeleted { .. } => "quarantine_deleted",
        ServerMessage::Error { .. } => "error",
    };
    ClientError::Unexpected(format!("a message of the kind {kind:?}"))
}

#[cfg(test)]
mod tests {
    use std::thread;

    use serde_json::json;

    use super::*;
    use crate::memory;

    /// A stand-in for the service: answers `hello`, then hands the
    /// connection to `script`.
    fn against(
        script: impl FnOnce(Connection<memory::Stream>) + Send + 'static,
    ) -> (Client<memory::Stream>, thread::JoinHandle<()>) {
        let (near, far) = memory::pair();
        let service = thread::spawn(move || {
            let mut connection = Connection::new(far);
            let hello = connection.receive::<ClientMessage>().unwrap();
            assert_eq!(
                hello,
                ClientMessage::Hello {
                    protocol: PROTOCOL,
                    client: "test".to_owned()
                }
            );
            connection
                .send(&ServerMessage::Hello {
                    protocol: PROTOCOL,
                    service: "9.9.9".to_owned(),
                    engine: "8.8.8".to_owned(),
                })
                .unwrap();
            script(connection);
        });
        (Client::connect(near, "test").unwrap(), service)
    }

    #[test]
    fn hello_tells_who_the_service_is() {
        let (client, service) = against(|_| {});
        assert_eq!(
            client.service(),
            &ServiceInfo {
                service: "9.9.9".to_owned(),
                engine: "8.8.8".to_owned()
            }
        );
        service.join().unwrap();
    }

    #[test]
    fn a_service_of_another_protocol_is_an_error_that_says_which() {
        let (near, far) = memory::pair();
        let service = thread::spawn(move || {
            let mut connection = Connection::new(far);
            let _ = connection.receive::<ClientMessage>().unwrap();
            connection
                .send(&ServerMessage::Refused {
                    message: "this service speaks protocol 2".to_owned(),
                    protocols: vec![2],
                })
                .unwrap();
        });
        let error = Client::connect(near, "test").unwrap_err();
        assert!(
            matches!(&error, ClientError::Refused { protocols, .. } if protocols == &[2]),
            "{error}"
        );
        service.join().unwrap();
    }

    #[test]
    fn a_service_that_hangs_up_with_a_word_is_heard() {
        // The service says that it is busy and is gone before the caller
        // has said anything: the caller's `hello` goes nowhere.
        let (near, far) = memory::pair();
        let mut service = Connection::new(far);
        service
            .send(&ServerMessage::Error {
                id: 0,
                code: ErrorCode::Busy,
                message: "no room".to_owned(),
            })
            .unwrap();
        drop(service);
        let error = Client::connect(near, "test").unwrap_err();
        assert_eq!(error.code(), Some(ErrorCode::Busy), "{error}");
    }

    #[test]
    fn a_service_that_hangs_up_without_a_word_is_a_connection_that_failed() {
        let (near, far) = memory::pair();
        drop(far);
        let error = Client::connect(near, "test").unwrap_err();
        assert!(matches!(error, ClientError::Connection(_)), "{error}");
    }

    #[test]
    fn a_hello_that_names_another_protocol_is_not_taken() {
        let (near, far) = memory::pair();
        let service = thread::spawn(move || {
            let mut connection = Connection::new(far);
            let _ = connection.receive::<ClientMessage>().unwrap();
            connection
                .send(&ServerMessage::Hello {
                    protocol: PROTOCOL + 1,
                    service: "x".to_owned(),
                    engine: "x".to_owned(),
                })
                .unwrap();
        });
        assert!(matches!(
            Client::connect(near, "test"),
            Err(ClientError::Unexpected(_))
        ));
        service.join().unwrap();
    }

    #[test]
    fn a_scan_hands_on_what_happens_and_ends_with_the_whole_report() {
        let (mut client, service) = against(|mut connection| {
            let request = connection.receive::<ClientMessage>().unwrap();
            let ClientMessage::Scan { id, roots } = request else {
                panic!("not a scan: {request:?}");
            };
            assert_eq!(roots, ["/a"]);
            let send = |connection: &mut Connection<memory::Stream>, message: ServerMessage| {
                connection.send(&message).unwrap();
            };
            send(&mut connection, ServerMessage::Accepted { id, job: 12 });
            send(
                &mut connection,
                ServerMessage::Progress {
                    id,
                    progress: Progress {
                        files_scanned: 3,
                        ..Progress::default()
                    },
                },
            );
            send(
                &mut connection,
                ServerMessage::Detection {
                    id,
                    detection: json!({"path": "/a/x"}),
                },
            );
            // The lists come in parts, and a list can come in several.
            for (list, items) in [
                (ReportList::Detections, vec![json!({"path": "/a/x"})]),
                (ReportList::Skipped, vec![json!({"path": "/a/1"})]),
                (
                    ReportList::Skipped,
                    vec![json!({"path": "/a/2"}), json!({"path": "/a/3"})],
                ),
                (ReportList::LeftOut, vec![json!({"path": "/a/games"})]),
            ] {
                send(
                    &mut connection,
                    ServerMessage::ReportPart { id, list, items },
                );
            }
            send(
                &mut connection,
                ServerMessage::Finished {
                    id,
                    report: json!({
                        "cancelled": false, "detections": [], "recorded": [], "skipped": [],
                        "partially_scanned": [], "left_out": []
                    }),
                    omitted: 0,
                    list_resting: 2,
                    list_taken_out: 1,
                },
            );
        });

        let mut events = Vec::new();
        let result = client
            .scan(vec!["/a".to_owned()], &mut |event| {
                events.push(match event {
                    ScanEvent::Accepted { job } => format!("accepted {job}"),
                    ScanEvent::Progress(progress) => format!("progress {}", progress.files_scanned),
                    ScanEvent::Detection(detection) => format!("detection {}", detection["path"]),
                });
            })
            .unwrap();
        assert_eq!(events, ["accepted 12", "progress 3", "detection \"/a/x\""]);
        assert_eq!(result.omitted, 0);
        assert_eq!(result.list_resting, 2);
        assert_eq!(result.list_taken_out, 1);
        assert_eq!(
            result.report,
            json!({
                "cancelled": false,
                "detections": [{"path": "/a/x"}],
                "recorded": [],
                "skipped": [{"path": "/a/1"}, {"path": "/a/2"}, {"path": "/a/3"}],
                "partially_scanned": [],
                "left_out": [{"path": "/a/games"}]
            })
        );
        service.join().unwrap();
    }

    #[test]
    fn an_error_ends_the_scan_with_its_code() {
        let (mut client, service) = against(|mut connection| {
            let ClientMessage::Scan { id, .. } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a scan");
            };
            connection
                .send(&ServerMessage::Error {
                    id,
                    code: ErrorCode::NotFound,
                    message: "there is no /nowhere".to_owned(),
                })
                .unwrap();
        });
        let error = client
            .scan(vec!["/nowhere".to_owned()], &mut |_| {})
            .unwrap_err();
        assert_eq!(error.code(), Some(ErrorCode::NotFound));
        assert_eq!(error.to_string(), "there is no /nowhere");
        service.join().unwrap();
    }

    #[test]
    fn an_answer_to_another_request_is_not_taken_for_this_one() {
        let (mut client, service) = against(|mut connection| {
            let ClientMessage::Scan { id, .. } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a scan");
            };
            connection
                .send(&ServerMessage::Finished {
                    id: id + 1,
                    report: json!({}),
                    omitted: 0,
                    list_resting: 0,
                    list_taken_out: 0,
                })
                .unwrap();
        });
        let error = client.scan(vec!["/a".to_owned()], &mut |_| {}).unwrap_err();
        assert!(matches!(error, ClientError::Unexpected(_)), "{error}");
        service.join().unwrap();
    }

    #[test]
    fn a_service_that_goes_away_in_a_scan_is_an_error() {
        let (mut client, service) = against(|mut connection| {
            let ClientMessage::Scan { id, .. } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a scan");
            };
            connection
                .send(&ServerMessage::Accepted { id, job: 1 })
                .unwrap();
        });
        let error = client.scan(vec!["/a".to_owned()], &mut |_| {}).unwrap_err();
        assert!(
            matches!(&error, ClientError::Connection(inner) if inner.is_closed()),
            "{error}"
        );
        service.join().unwrap();
    }

    #[test]
    fn a_message_of_a_later_version_is_passed_over_in_a_scan() {
        let (mut client, service) = against(|mut connection| {
            let ClientMessage::Scan { id, .. } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a scan");
            };
            connection
                .send(&json!({"type": "heartbeat", "id": id}))
                .unwrap();
            connection
                .send(&ServerMessage::Finished {
                    id,
                    report: json!({"cancelled": true}),
                    omitted: 0,
                    list_resting: 0,
                    list_taken_out: 0,
                })
                .unwrap();
        });
        let result = client.scan(vec!["/a".to_owned()], &mut |_| {}).unwrap();
        assert_eq!(result.report["cancelled"], true);
        // The lists are there even if the service sent none.
        assert_eq!(result.report["detections"], json!([]));
        service.join().unwrap();
    }

    #[test]
    fn cancel_and_status_get_their_answers() {
        let (mut client, service) = against(|mut connection| {
            let ClientMessage::Cancel { id, job } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a cancel");
            };
            connection
                .send(&ServerMessage::Cancelled {
                    id,
                    job,
                    was_running: true,
                })
                .unwrap();
            let ClientMessage::Status { id } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a status");
            };
            connection
                .send(&ServerMessage::Status {
                    id,
                    status: Status {
                        service: "9.9.9".to_owned(),
                        engine: "8.8.8".to_owned(),
                        uptime_seconds: 5,
                        jobs: vec![4],
                        scans_finished: 2,
                        runs_with: None,
                        settings: None,
                        exclusions: None,
                        exclusions_resting: None,
                        exclusions_open: None,
                        schedules: None,
                        quarantine_entries: None,
                        quarantine_marked: None,
                        scheduled: Vec::new(),
                        notes: Vec::new(),
                        caller: None,
                    },
                })
                .unwrap();
        });
        assert!(client.cancel(4).unwrap());
        let status = client.status().unwrap();
        assert_eq!(status.jobs, [4]);
        assert_eq!(status.scans_finished, 2);
        service.join().unwrap();
    }

    #[test]
    fn the_requests_about_folders_to_leave_out_get_their_answers() {
        use crate::message::{Exclusion, Stands};

        let folder = |id: u64| Exclusion {
            id,
            written: format!("/games-{id}"),
            place: format!("/games-{id}"),
            at: "2026-12-23T01:00:00Z".to_owned(),
            by: "uid 0".to_owned(),
            stands: Stands::LeftOut,
            notes: Vec::new(),
        };
        let (mut client, service) = against(move |mut connection| {
            let answer = |id, exclusions| ServerMessage::Exclusions { id, exclusions };
            // What is asked, in the order in which the test asks it,
            // each answered with a list that says what it answers.
            let ClientMessage::Exclusions { id } = connection.receive().unwrap() else {
                panic!("not the list");
            };
            connection
                .send(&answer(
                    id,
                    Exclusions {
                        folders: vec![folder(1)],
                        ..Exclusions::default()
                    },
                ))
                .unwrap();
            let ClientMessage::Exclude { id, path } = connection.receive().unwrap() else {
                panic!("not a folder to leave out");
            };
            assert_eq!(path, "/games-2");
            connection
                .send(&answer(
                    id,
                    Exclusions {
                        folders: vec![folder(1), folder(2)],
                        added: Some(2),
                        ..Exclusions::default()
                    },
                ))
                .unwrap();
            let ClientMessage::Include { id, exclusion } = connection.receive().unwrap() else {
                panic!("not a folder to take back");
            };
            assert_eq!(exclusion, 1);
            connection
                .send(&answer(
                    id,
                    Exclusions {
                        folders: vec![folder(2)],
                        removed: Some(folder(1)),
                        ..Exclusions::default()
                    },
                ))
                .unwrap();
            // A refusal, and an answer to another request.
            let ClientMessage::Exclusions { id } = connection.receive().unwrap() else {
                panic!("not the list");
            };
            connection
                .send(&ServerMessage::Error {
                    id,
                    code: ErrorCode::NeedsAdministrator,
                    message: "not for this caller".to_owned(),
                })
                .unwrap();
            let ClientMessage::Exclusions { id } = connection.receive().unwrap() else {
                panic!("not the list");
            };
            connection
                .send(&answer(id + 1, Exclusions::default()))
                .unwrap();
        });
        assert_eq!(client.exclusions().unwrap().folders, [folder(1)]);
        let named = client.exclude("/games-2".to_owned()).unwrap();
        assert_eq!(named.added, Some(2));
        assert_eq!(named.folders.len(), 2);
        let taken_back = client.include(1).unwrap();
        assert_eq!(taken_back.removed, Some(folder(1)));
        assert_eq!(taken_back.folders, [folder(2)]);
        let refused = client.exclusions().unwrap_err();
        assert_eq!(refused.code(), Some(ErrorCode::NeedsAdministrator));
        assert!(matches!(
            client.exclusions(),
            Err(ClientError::Unexpected(_))
        ));
        service.join().unwrap();
    }

    #[test]
    fn the_requests_about_schedules_get_their_answers() {
        use crate::message::Scheduled;

        let schedule = |id: u64| Scheduled {
            id,
            days: Days::Daily,
            at: TimeOfDay::new(3, 0).unwrap(),
            everything: true,
            folders: 0,
            named: None,
            set: None,
            by: None,
            runs: None,
        };
        let (mut client, service) = against(move |mut connection| {
            let answer = |id, schedules| ServerMessage::Schedules { id, schedules };
            // What is asked, in the order in which the test asks it,
            // each answered with what says which request it answers.
            let ClientMessage::Schedules { id } = connection.receive().unwrap() else {
                panic!("not the schedules");
            };
            connection
                .send(&answer(
                    id,
                    Schedules {
                        schedules: vec![schedule(1)],
                        ..Schedules::default()
                    },
                ))
                .unwrap();
            let ClientMessage::Schedule { id, days, at, what } = connection.receive().unwrap()
            else {
                panic!("not a schedule to set");
            };
            assert_eq!(days, Days::Sunday);
            assert_eq!(at, TimeOfDay::new(4, 30).unwrap());
            assert_eq!(what, ToScan::Folders(vec!["/games".to_owned()]));
            connection
                .send(&answer(
                    id,
                    Schedules {
                        schedules: vec![schedule(1), schedule(2)],
                        added: Some(2),
                        ..Schedules::default()
                    },
                ))
                .unwrap();
            let ClientMessage::Unschedule {
                id,
                schedule: number,
            } = connection.receive().unwrap()
            else {
                panic!("not a schedule to take back");
            };
            assert_eq!(number, 1);
            connection
                .send(&answer(
                    id,
                    Schedules {
                        schedules: vec![schedule(2)],
                        removed: Some(schedule(1)),
                        ..Schedules::default()
                    },
                ))
                .unwrap();
            // A refusal, an answer to another request, and an answer of
            // another kind.
            let ClientMessage::Schedule { id, .. } = connection.receive().unwrap() else {
                panic!("not a schedule to set");
            };
            connection
                .send(&ServerMessage::Error {
                    id,
                    code: ErrorCode::NeedsAdministrator,
                    message: "not for this caller".to_owned(),
                })
                .unwrap();
            let ClientMessage::Schedules { id } = connection.receive().unwrap() else {
                panic!("not the schedules");
            };
            connection
                .send(&answer(id + 1, Schedules::default()))
                .unwrap();
            let ClientMessage::Unschedule { id, .. } = connection.receive().unwrap() else {
                panic!("not a schedule to take back");
            };
            connection
                .send(&ServerMessage::Exclusions {
                    id,
                    exclusions: Exclusions::default(),
                })
                .unwrap();
        });
        assert_eq!(client.schedules().unwrap().schedules, [schedule(1)]);
        let set = client
            .schedule(
                Days::Sunday,
                TimeOfDay::new(4, 30).unwrap(),
                ToScan::Folders(vec!["/games".to_owned()]),
            )
            .unwrap();
        assert_eq!(set.added, Some(2));
        assert_eq!(set.schedules.len(), 2);
        let taken_back = client.unschedule(1).unwrap();
        assert_eq!(taken_back.removed, Some(schedule(1)));
        assert_eq!(taken_back.schedules, [schedule(2)]);
        let refused = client
            .schedule(
                Days::Daily,
                TimeOfDay::new(3, 0).unwrap(),
                ToScan::Everything,
            )
            .unwrap_err();
        assert_eq!(refused.code(), Some(ErrorCode::NeedsAdministrator));
        assert!(matches!(
            client.schedules(),
            Err(ClientError::Unexpected(_))
        ));
        assert!(matches!(
            client.unschedule(7),
            Err(ClientError::Unexpected(_))
        ));
        service.join().unwrap();
    }

    #[test]
    fn a_cancelled_that_names_another_job_is_not_taken() {
        let (mut client, service) = against(|mut connection| {
            let ClientMessage::Cancel { id, job } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a cancel");
            };
            connection
                .send(&ServerMessage::Cancelled {
                    id,
                    job: job + 1,
                    was_running: true,
                })
                .unwrap();
        });
        assert!(matches!(client.cancel(4), Err(ClientError::Unexpected(_))));
        service.join().unwrap();
    }

    #[test]
    fn a_report_that_is_no_object_is_not_a_report() {
        let (mut client, service) = against(|mut connection| {
            let ClientMessage::Scan { id, .. } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a scan");
            };
            connection
                .send(&ServerMessage::Finished {
                    id,
                    report: json!("all clean, trust me"),
                    omitted: 0,
                    list_resting: 0,
                    list_taken_out: 0,
                })
                .unwrap();
        });
        assert!(matches!(
            client.scan(vec!["/a".to_owned()], &mut |_| {}),
            Err(ClientError::Unexpected(_))
        ));
        service.join().unwrap();
    }

    /// An entry of the quarantine, as a service tells of one.
    fn quarantined(entry: &str) -> crate::Quarantined {
        crate::Quarantined {
            entry: entry.to_owned(),
            path: format!("/home/me/{entry}.bin"),
            taken: "2026-12-26T09:00:00Z".to_owned(),
            size: 7,
            sha256: "ab".repeat(32),
            note: None,
            cut_off: false,
            back_cut_off: false,
            other_names: 0,
            asked_by: None,
            place: None,
            notes: Vec::new(),
        }
    }

    #[test]
    fn the_requests_about_the_quarantine_get_their_answers() {
        let (mut client, service) = against(|mut connection| {
            // A file is taken: what was asked travels as it was said.
            let ClientMessage::QuarantineAdd {
                id,
                path,
                past,
                note,
            } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a taking");
            };
            assert_eq!(path, "/home/me/first.bin");
            assert_eq!(
                past,
                Past {
                    system_files: false,
                    boot_drivers: true
                }
            );
            assert_eq!(note.as_deref(), Some("found by a scan"));
            // The service says once that the file goes now, and then
            // that it is taken.
            connection
                .send(&ServerMessage::QuarantineRemoving { id })
                .unwrap();
            connection
                .send(&ServerMessage::Quarantined {
                    id,
                    taken: crate::Taken {
                        entry: quarantined("first"),
                        names: vec!["/home/me/another-name.bin".to_owned()],
                    },
                })
                .unwrap();

            // The list, in two parts and its end, which says how many
            // there were.
            let ClientMessage::QuarantineList { id } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not the list");
            };
            for entries in [
                vec![quarantined("first"), quarantined("second")],
                vec![quarantined("third")],
            ] {
                connection
                    .send(&ServerMessage::QuarantinePart { id, entries })
                    .unwrap();
            }
            connection
                .send(&ServerMessage::QuarantineList {
                    id,
                    entries: 3,
                    notes: vec!["an entry cannot be shown".to_owned()],
                })
                .unwrap();

            // One entry, and one that is not there.
            let ClientMessage::QuarantineInfo { id, entry } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a question about an entry");
            };
            assert_eq!(entry, "sec");
            connection
                .send(&ServerMessage::QuarantineInfo {
                    id,
                    entry: quarantined("second"),
                })
                .unwrap();
            let ClientMessage::QuarantineInfo { id, .. } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a question about an entry");
            };
            connection
                .send(&ServerMessage::Error {
                    id,
                    code: ErrorCode::NotFound,
                    message: "there is no quarantine entry xyz".to_owned(),
                })
                .unwrap();

            // A file is put back: what was asked travels as it was
            // said.
            let ClientMessage::QuarantineRestore {
                id,
                entry,
                to,
                overwrite,
            } = connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a putting back");
            };
            assert_eq!(
                (entry.as_str(), to.as_deref(), overwrite),
                ("first", Some("/home/me/elsewhere.bin"), true)
            );
            connection
                .send(&ServerMessage::QuarantineRestored {
                    id,
                    back: Returned {
                        entry: "first".to_owned(),
                        path: "/home/me/elsewhere.bin".to_owned(),
                        replaced: true,
                        notes: vec!["its owner could not be set back".to_owned()],
                    },
                })
                .unwrap();
            // And one that is refused, with its code.
            let ClientMessage::QuarantineRestore { id, to, .. } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a putting back");
            };
            assert_eq!(to, None);
            connection
                .send(&ServerMessage::Error {
                    id,
                    code: ErrorCode::SomethingThere,
                    message: "a file is there already".to_owned(),
                })
                .unwrap();

            // An entry is removed.
            let ClientMessage::QuarantineDelete { id, entry } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a removal");
            };
            assert_eq!(entry, "thi");
            connection
                .send(&ServerMessage::QuarantineDeleted {
                    id,
                    entry: "third".to_owned(),
                    notes: Vec::new(),
                })
                .unwrap();
            // An answer of another kind is no answer to that.
            let ClientMessage::QuarantineDelete { id, .. } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a removal");
            };
            connection
                .send(&ServerMessage::QuarantineInfo {
                    id,
                    entry: quarantined("second"),
                })
                .unwrap();
        });

        let taken = client
            .quarantine_add(
                "/home/me/first.bin".to_owned(),
                Past {
                    system_files: false,
                    boot_drivers: true,
                },
                Some("found by a scan".to_owned()),
            )
            .unwrap();
        assert_eq!(taken.entry, quarantined("first"));
        assert_eq!(taken.names, ["/home/me/another-name.bin"]);

        let (entries, notes) = client.quarantine_list().unwrap();
        assert_eq!(
            entries,
            [
                quarantined("first"),
                quarantined("second"),
                quarantined("third")
            ]
        );
        assert_eq!(notes, ["an entry cannot be shown"]);

        assert_eq!(
            client.quarantine_info("sec".to_owned()).unwrap(),
            quarantined("second")
        );
        let refused = client.quarantine_info("xyz".to_owned()).unwrap_err();
        assert_eq!(refused.code(), Some(ErrorCode::NotFound));

        let back = client
            .quarantine_restore(
                "first".to_owned(),
                Some("/home/me/elsewhere.bin".to_owned()),
                true,
            )
            .unwrap();
        assert_eq!(back.entry, "first");
        assert_eq!(back.path, "/home/me/elsewhere.bin");
        assert!(back.replaced);
        assert_eq!(back.notes, ["its owner could not be set back"]);
        let refused = client
            .quarantine_restore("second".to_owned(), None, false)
            .unwrap_err();
        assert_eq!(refused.code(), Some(ErrorCode::SomethingThere));

        assert_eq!(
            client.quarantine_delete("thi".to_owned()).unwrap(),
            ("third".to_owned(), Vec::new())
        );
        assert!(matches!(
            client.quarantine_delete("sec".to_owned()),
            Err(ClientError::Unexpected(_))
        ));
        service.join().unwrap();
    }

    #[test]
    fn a_list_of_the_quarantine_that_lost_a_part_is_not_shown_as_the_whole() {
        let (mut client, service) = against(|mut connection| {
            // It says three and brings two.
            let ClientMessage::QuarantineList { id } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not the list");
            };
            connection
                .send(&ServerMessage::QuarantinePart {
                    id,
                    entries: vec![quarantined("first"), quarantined("second")],
                })
                .unwrap();
            connection
                .send(&ServerMessage::QuarantineList {
                    id,
                    entries: 3,
                    notes: Vec::new(),
                })
                .unwrap();

            // A part of another request's list is no part of this one.
            let ClientMessage::QuarantineList { id } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not the list");
            };
            connection
                .send(&ServerMessage::QuarantinePart {
                    id: id + 1,
                    entries: vec![quarantined("somebody elses")],
                })
                .unwrap();

            // A refusal in the middle ends the list with its code.
            let ClientMessage::QuarantineList { id } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not the list");
            };
            connection
                .send(&ServerMessage::QuarantinePart {
                    id,
                    entries: vec![quarantined("first")],
                })
                .unwrap();
            connection
                .send(&ServerMessage::Error {
                    id,
                    code: ErrorCode::Unavailable,
                    message: "the service is stopping".to_owned(),
                })
                .unwrap();

            // And an answer of another kind is none to a taking.
            let ClientMessage::QuarantineAdd { id, .. } =
                connection.receive::<ClientMessage>().unwrap()
            else {
                panic!("not a taking");
            };
            connection
                .send(&ServerMessage::QuarantineInfo {
                    id,
                    entry: quarantined("first"),
                })
                .unwrap();

            // Nor is the word of a removal twice, or of another
            // request's, or a refusal after it anything but a refusal.
            for wrong in [0, 1, 2] {
                let ClientMessage::QuarantineAdd { id, .. } =
                    connection.receive::<ClientMessage>().unwrap()
                else {
                    panic!("not a taking");
                };
                let removing = |id| ServerMessage::QuarantineRemoving { id };
                match wrong {
                    0 => {
                        connection.send(&removing(id)).unwrap();
                        connection.send(&removing(id)).unwrap();
                    }
                    1 => connection.send(&removing(id + 1)).unwrap(),
                    _ => {
                        connection.send(&removing(id)).unwrap();
                        connection
                            .send(&ServerMessage::Error {
                                id,
                                code: ErrorCode::InUse,
                                message: "a program uses it".to_owned(),
                            })
                            .unwrap();
                    }
                }
            }
        });

        let lost = client.quarantine_list().unwrap_err();
        assert!(
            matches!(&lost, ClientError::Unexpected(what)
                if what == "a list of the quarantine that says it has 3 entries and brought 2"),
            "{lost:?}"
        );
        assert!(matches!(
            client.quarantine_list(),
            Err(ClientError::Unexpected(_))
        ));
        assert_eq!(
            client.quarantine_list().unwrap_err().code(),
            Some(ErrorCode::Unavailable)
        );
        assert!(matches!(
            client.quarantine_add("/home/me/first.bin".to_owned(), Past::default(), None),
            Err(ClientError::Unexpected(_))
        ));
        for wrong in [0, 1] {
            assert!(
                matches!(
                    client.quarantine_add("/home/me/first.bin".to_owned(), Past::default(), None),
                    Err(ClientError::Unexpected(_))
                ),
                "{wrong}"
            );
        }
        assert_eq!(
            client
                .quarantine_add("/home/me/first.bin".to_owned(), Past::default(), None)
                .unwrap_err()
                .code(),
            Some(ErrorCode::InUse)
        );
        service.join().unwrap();
    }
}
