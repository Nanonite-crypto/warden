//! The messages: what a caller can ask, and what the service answers.
//!
//! Every message is one JSON object in one frame, and its `type` says
//! which message it is. A conversation goes like this:
//!
//! ```text
//! caller                              service
//!   hello, protocol 1          -->
//!                              <--    hello, protocol 1
//!   scan 7: these folders      -->
//!                              <--    accepted 7: it is job 12
//!                              <--    progress 7 ...
//!                              <--    detection 7 ...
//!                              <--    progress 7 ...
//!                              <--    report_part 7: detections ...
//!                              <--    report_part 7: skipped ...
//!                              <--    finished 7: the rest of the report
//! ```
//!
//! The caller numbers its requests, and every answer names the request it
//! belongs to. A scan is answered many times, and `finished` or `error` is
//! the last answer to it. Until then the service reads nothing more from
//! that connection: a scan is cancelled over a second connection, by the
//! number of its job. So a connection is always one side talking and the
//! other listening, and neither needs more than a blocking read and a
//! blocking write.
//!
//! # A report comes in parts
//!
//! A report has four lists that grow with what a scan meets: the
//! detections, the files with findings on record, what was skipped, and
//! what was scanned in part. A scan of a whole disk by a user who may not
//! read all of it fills them with thousands of entries, more than a frame
//! holds. So the lists travel ahead of the report, cut into as many
//! `report_part` messages as it takes, and `finished` carries the report
//! with the four lists empty. Whoever wants the whole report puts the
//! entries back in the order they came; [`crate::Client`] does.
//!
//! A `detection` message is the same entry a second time, sent the moment
//! the scan has it, for a caller that shows detections while the scan
//! runs. The list in the parts is the one that counts.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The largest entry of one of a report's lists that is sent, in bytes of
/// JSON: what a frame holds, less room for the message around the entry.
///
/// The engine bounds what an entry holds, far below this. The service
/// still measures each one, and cuts down the findings of one that is
/// larger, so that no file can be made to cost a scan its report.
pub const MAX_ENTRY: usize = crate::frame::MAX_FRAME - 1024;

/// About how many bytes of entries the service puts into one
/// `report_part`. A part is closed before it grows beyond this, unless it
/// holds a single entry that is larger.
pub const PART_BYTES: usize = 256 * 1024;

/// The version of the protocol that this crate speaks.
///
/// It counts up whenever a message changes in a way that a program built
/// before the change would misread. The first message of each side names
/// it, and the service refuses a caller whose version it does not know.
pub const PROTOCOL: u32 = 1;

/// What a caller sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    /// The first message of a connection.
    Hello {
        /// The protocol version the caller speaks.
        protocol: u32,
        /// The caller's name and version, for the service's log. Not
        /// trusted for anything.
        client: String,
    },
    /// Scan these files and folders.
    Scan {
        /// The caller's number for this request.
        id: u64,
        /// What to scan, as full paths.
        roots: Vec<String>,
    },
    /// Cancel a scan that runs, over a connection other than the scan's.
    Cancel {
        /// The caller's number for this request.
        id: u64,
        /// The job, as `accepted` named it.
        job: u64,
    },
    /// How the service is doing.
    Status {
        /// The caller's number for this request.
        id: u64,
    },
}

/// What the service sends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// The answer to the caller's `hello`, if the service speaks its
    /// protocol.
    Hello {
        /// The protocol version of the conversation.
        protocol: u32,
        /// The service's version.
        service: String,
        /// The version of the scan engine in the service.
        engine: String,
    },
    /// The answer to the caller's `hello`, if the service does not speak
    /// its protocol. The service closes the connection after it.
    Refused {
        /// Why, for a person.
        message: String,
        /// The protocol versions the service speaks.
        protocols: Vec<u32>,
    },
    /// A scan has begun.
    Accepted {
        /// The request this answers.
        id: u64,
        /// The service's number for the scan, by which it can be
        /// cancelled from another connection.
        job: u64,
    },
    /// Where a scan stands. Sent a few times a second.
    Progress {
        /// The scan's request.
        id: u64,
        /// The numbers.
        #[serde(flatten)]
        progress: Progress,
    },
    /// A file whose verdict is not clean, as soon as the scan has it.
    Detection {
        /// The scan's request.
        id: u64,
        /// The detection, as the engine writes it in a report.
        detection: Value,
    },
    /// Entries of one of a report's lists, in the order of the list.
    /// Sent after the scan has ended and before `finished`, as many times
    /// as the lists need.
    ReportPart {
        /// The scan's request.
        id: u64,
        /// The list the entries belong to.
        list: ReportList,
        /// The entries, as the engine writes them in a report.
        items: Vec<Value>,
    },
    /// A scan has ended, to its end or because it was cancelled. The last
    /// message about the request.
    Finished {
        /// The scan's request.
        id: u64,
        /// The engine's report, with the lists that [`ReportList`] names
        /// left empty: their entries came before, in `report_part`
        /// messages. Its `cancelled` says whether the scan was cut short.
        report: Value,
        /// Entries of those lists that could not be sent, because one
        /// alone was larger than a frame. The engine bounds what an
        /// entry holds, so this is zero; it is here so that an entry is
        /// never left out without a word.
        #[serde(default, skip_serializing_if = "is_zero")]
        omitted: u64,
    },
    /// The answer to `cancel`.
    Cancelled {
        /// The request this answers.
        id: u64,
        /// The job that was to be cancelled.
        job: u64,
        /// Whether a scan with that number was running and was the
        /// caller's to stop. A scan that has just ended is not an
        /// error. The same answer is given for a scan that runs and is
        /// not the caller's: another user's, or one that was asked for
        /// with an administrator's rights when the caller has none. So
        /// the answer does not say which numbers are in use, and a
        /// program that tells a person about a "no" has to name all of
        /// these reasons, whichever number it was.
        was_running: bool,
    },
    /// The answer to `status`.
    Status {
        /// The request this answers.
        id: u64,
        /// The answer.
        #[serde(flatten)]
        status: Status,
    },
    /// A request could not be carried out. The last message about it.
    Error {
        /// The request this answers. Zero if the message could not be
        /// read far enough to know.
        id: u64,
        /// What kind of failure, for a program.
        code: ErrorCode,
        /// What went wrong, for a person.
        message: String,
    },
}

/// The lists of a report that travel in parts, by the names they have in
/// the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportList {
    /// Files whose verdict is not clean.
    Detections,
    /// Files that kept a clean verdict and have findings on record.
    Recorded,
    /// Files and folders that could not be scanned.
    Skipped,
    /// Files that were scanned only in part.
    PartiallyScanned,
}

impl ReportList {
    /// Every list, in the order the service sends them.
    pub const ALL: [Self; 4] = [
        Self::Detections,
        Self::Recorded,
        Self::Skipped,
        Self::PartiallyScanned,
    ];

    /// The name of the list in a report and in a message.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Detections => "detections",
            Self::Recorded => "recorded",
            Self::Skipped => "skipped",
            Self::PartiallyScanned => "partially_scanned",
        }
    }
}

// Serde hands the field over by reference.
fn is_zero(count: &u64) -> bool {
    *count == 0
}

/// Where a scan stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    /// Files read and checked so far.
    pub files_scanned: u64,
    /// Bytes read so far.
    pub bytes_scanned: u64,
    /// Files that could not be read so far.
    pub files_skipped: u64,
    /// Files with a verdict other than clean so far.
    pub detections: u64,
    /// Thousandths of a second since the scan began.
    pub elapsed_ms: u64,
}

/// Who a caller is, as the system says it.
///
/// The service never takes this from the caller. It asks the connection:
/// on Windows the pipe says with whose rights the caller connected.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Identity {
    /// The user, in the form the system writes one in: `S-1-5-21-...` on
    /// Windows, `uid 1000` elsewhere.
    pub user: String,
    /// Whether the caller has an administrator's rights, and has them
    /// switched on: on Windows the administrators' group in a way that
    /// counts, elsewhere the user root.
    pub administrator: bool,
}

/// How the service is doing, as far as it is the caller's to know.
///
/// A caller is told of its own scans. Only a caller with an
/// administrator's rights is told of everybody's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The service's version.
    pub service: String,
    /// The version of the scan engine in the service.
    pub engine: String,
    /// Seconds since the service started.
    pub uptime_seconds: u64,
    /// The scans that run at the moment, by the number of their job:
    /// everybody's for a caller with an administrator's rights, and for
    /// one without them those that the same user asked for without them.
    pub jobs: Vec<u64>,
    /// Scans that have ended since the service started, cancelled ones
    /// included, counted for the caller as the scans that run are.
    pub scans_finished: u64,
    /// Who the service takes the caller for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<Identity>,
}

/// The kinds of failure a request can end in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The message was not one the service knows, or came at the wrong
    /// time: a second `hello`, or a request before the first.
    Protocol,
    /// The request itself is wrong: no paths, too many, a path that is
    /// not a full path.
    BadRequest,
    /// What the request names cannot be scanned: a path that is not
    /// there, or that the caller may not read.
    NotFound,
    /// The service has too much to do. Asking again later can work.
    Busy,
    /// The caller took too long: to say `hello`, to end a message that
    /// it had begun, to ask for anything, or to take an answer. The
    /// service ends the connection. A new one can be made at once.
    Timeout,
    /// The service does this only with the caller's own rights, and the
    /// caller connected in a way that does not let the service take them
    /// on. Nothing was done instead. The connection goes on, for what
    /// needs no rights of the caller's.
    NotAllowed,
    /// A mistake in the service.
    Internal,
}

impl ErrorCode {
    /// The name that the code has in a message.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::BadRequest => "bad_request",
            Self::NotFound => "not_found",
            Self::Busy => "busy",
            Self::Timeout => "timeout",
            Self::NotAllowed => "not_allowed",
            Self::Internal => "internal",
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_request_is_one_flat_object() {
        let scan = ClientMessage::Scan {
            id: 7,
            roots: vec!["C:\\Users\\a".to_owned()],
        };
        assert_eq!(
            serde_json::to_value(&scan).unwrap(),
            json!({"type": "scan", "id": 7, "roots": ["C:\\Users\\a"]})
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::Hello {
                protocol: PROTOCOL,
                client: "warden 0.1.0".to_owned()
            })
            .unwrap(),
            json!({"type": "hello", "protocol": 1, "client": "warden 0.1.0"})
        );
    }

    #[test]
    fn progress_lies_flat_in_its_message() {
        let message = ServerMessage::Progress {
            id: 7,
            progress: Progress {
                files_scanned: 10,
                bytes_scanned: 2048,
                files_skipped: 1,
                detections: 0,
                elapsed_ms: 250,
            },
        };
        let value = serde_json::to_value(&message).unwrap();
        assert_eq!(
            value,
            json!({
                "type": "progress", "id": 7, "files_scanned": 10, "bytes_scanned": 2048,
                "files_skipped": 1, "detections": 0, "elapsed_ms": 250
            })
        );
        assert_eq!(
            serde_json::from_value::<ServerMessage>(value).unwrap(),
            message
        );
    }

    #[test]
    fn every_message_survives_the_trip() {
        let client = [
            ClientMessage::Hello {
                protocol: 1,
                client: "x".to_owned(),
            },
            ClientMessage::Scan {
                id: 1,
                roots: vec![],
            },
            ClientMessage::Cancel { id: 2, job: 9 },
            ClientMessage::Status { id: 3 },
        ];
        for message in client {
            let text = serde_json::to_string(&message).unwrap();
            assert_eq!(
                serde_json::from_str::<ClientMessage>(&text).unwrap(),
                message
            );
        }
        let server = [
            ServerMessage::Hello {
                protocol: 1,
                service: "0.1.0".to_owned(),
                engine: "0.1.0".to_owned(),
            },
            ServerMessage::Refused {
                message: "no".to_owned(),
                protocols: vec![1],
            },
            ServerMessage::Accepted { id: 1, job: 4 },
            ServerMessage::Detection {
                id: 1,
                detection: json!({"path": "/x", "verdict": "malicious"}),
            },
            ServerMessage::ReportPart {
                id: 1,
                list: ReportList::PartiallyScanned,
                items: vec![json!({"path": "/x", "reason": "too_large"})],
            },
            ServerMessage::Finished {
                id: 1,
                report: json!({"cancelled": false}),
                omitted: 0,
            },
            ServerMessage::Finished {
                id: 1,
                report: json!({"cancelled": true}),
                omitted: 2,
            },
            ServerMessage::Cancelled {
                id: 2,
                job: 4,
                was_running: true,
            },
            ServerMessage::Status {
                id: 3,
                status: Status {
                    service: "0.1.0".to_owned(),
                    engine: "0.1.0".to_owned(),
                    uptime_seconds: 5,
                    jobs: vec![4],
                    scans_finished: 2,
                    caller: Some(Identity {
                        user: "S-1-5-21-1-2-3-1001".to_owned(),
                        administrator: false,
                    }),
                },
            },
            ServerMessage::Error {
                id: 1,
                code: ErrorCode::NotFound,
                message: "no such folder".to_owned(),
            },
        ];
        for message in server {
            let text = serde_json::to_string(&message).unwrap();
            assert_eq!(
                serde_json::from_str::<ServerMessage>(&text).unwrap(),
                message
            );
        }
    }

    #[test]
    fn a_field_that_a_later_version_adds_is_passed_over() {
        let message: ClientMessage =
            serde_json::from_value(json!({"type": "status", "id": 3, "verbose": true})).unwrap();
        assert_eq!(message, ClientMessage::Status { id: 3 });
    }

    #[test]
    fn what_is_no_message_is_an_error() {
        for text in [
            "",
            "null",
            "[]",
            "{}",
            r#"{"type":"format_disk","id":1}"#,
            r#"{"type":"scan","id":-1,"roots":[]}"#,
            r#"{"type":"scan","id":1,"roots":"C:\\"}"#,
            r#"{"type":"scan","id":1}"#,
            r#"{"type":"cancel","id":1,"job":1.5}"#,
        ] {
            assert!(
                serde_json::from_str::<ClientMessage>(text).is_err(),
                "{text:?} was taken for a message"
            );
        }
    }

    #[test]
    fn a_list_is_named_as_the_report_names_it() {
        for list in ReportList::ALL {
            assert_eq!(serde_json::to_value(list).unwrap(), json!(list.as_str()));
        }
        let part = ServerMessage::ReportPart {
            id: 7,
            list: ReportList::Skipped,
            items: vec![json!({"path": "/closed"})],
        };
        assert_eq!(
            serde_json::to_value(&part).unwrap(),
            json!({"type": "report_part", "id": 7, "list": "skipped", "items": [{"path": "/closed"}]})
        );
    }

    #[test]
    fn nothing_omitted_is_not_written_and_is_read_as_nothing() {
        let finished = ServerMessage::Finished {
            id: 7,
            report: json!({}),
            omitted: 0,
        };
        let value = serde_json::to_value(&finished).unwrap();
        assert_eq!(value, json!({"type": "finished", "id": 7, "report": {}}));
        assert_eq!(
            serde_json::from_value::<ServerMessage>(value).unwrap(),
            finished
        );
    }

    #[test]
    fn the_codes_are_written_as_their_names() {
        for code in [
            ErrorCode::Protocol,
            ErrorCode::BadRequest,
            ErrorCode::NotFound,
            ErrorCode::Busy,
            ErrorCode::Internal,
        ] {
            assert_eq!(serde_json::to_value(code).unwrap(), json!(code.as_str()));
        }
    }
}
