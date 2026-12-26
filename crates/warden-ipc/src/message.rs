//! The messages: what a caller can ask, and what the service answers.
//!
//! Every message is one JSON object in one frame, and its `type` says
//! which message it is. A conversation goes like this:
//!
//! ```text
//! caller                              service
//!   hello, protocol 4          -->
//!                              <--    hello, protocol 4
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
//! A report has five lists that grow with what a scan meets: the
//! detections, the files with findings on record, what was skipped,
//! what was scanned in part, and what was left out because of where it
//! is. A scan of a whole disk by a user who may not read all of it fills
//! them with thousands of entries, more than a frame holds. So the lists
//! travel ahead of the report, cut into as many `report_part` messages
//! as it takes, and `finished` carries the report with the five lists
//! empty. Whoever wants the whole report puts the entries back in the
//! order they came; [`crate::Client`] does.
//!
//! A `detection` message is the same entry a second time, sent the moment
//! the scan has it, for a caller that shows detections while the scan
//! runs. The list in the parts is the one that counts.
//!
//! # Settings
//!
//! `settings` asks what the service is set to, and any caller may ask.
//! `set` changes one setting and is answered with the settings as they
//! are after it; `changes` asks who changed what. At a service that has
//! callers other than its owner these two take an administrator's
//! rights, and a caller without them is told `needs_administrator` and
//! nothing else: the connection goes on, and nothing was changed.
//!
//! ```text
//!   set 4: archives off        -->
//!                              <--    settings 4: archives off
//!   changes 5                  -->
//!                              <--    changes 5: who, when, from, to
//! ```
//!
//! # The history of scans
//!
//! `history` asks which scans the service ran. Any caller may ask, and
//! what a caller is told depends on who it is, as with the scans that
//! run: a caller with an administrator's rights is told of everybody's
//! scans, and one without them of the scans that the same user asked
//! for without them. The answer says which of the two it is.
//!
//! ```text
//!   history 6: the newest 20   -->
//!                              <--    history 6: the scans, the newest
//!                                     last; how many older ones were
//!                                     left out; what the history has
//!                                     to say about itself
//! ```
//!
//! A scan in the answer is one that runs, one that finished, was
//! stopped or failed, or one that has a start and no end: the service
//! ended while it ran. A service that keeps nothing answers with the
//! error `unavailable`, which is not the same as a history in which
//! nothing happened.
//!
//! # Folders that scans leave out
//!
//! `exclude` names a folder that every scan through the service is to
//! leave out from then on, `include` takes one back by its number, and
//! `exclusions` asks for the list. All three are answered with the list
//! as it is after them, and all three are for a caller that may change
//! the service's state: a list of what is not scanned is where a
//! program goes that does not want to be found. Every caller is told
//! how many folders there are, by `status`, and a caller's own scan
//! names what it left out in its report.
//!
//! ```text
//!   exclude 8: D:\Games        -->
//!                              <--    exclusions 8: it is number 3;
//!                                     the list, with how each folder
//!                                     stands and what is to be known
//!                                     about it
//!   include 9: number 3        -->
//!                              <--    exclusions 9: what was taken
//!                                     back; the list
//! ```
//!
//! A folder is left out as that folder and for where it really is, not
//! for a path: the service's own documents say what that means. An
//! entry of the list says how its folder stands at the moment of the
//! answer, because only a folder that is there, and is still the one
//! that was named, is left out.
//!
//! # Scans on a schedule
//!
//! `schedule` sets a scan for a time of day, every day or on one day of
//! the week, of everything or of named folders. `unschedule` takes one
//! back by its number, and `schedules` asks for them. All three are
//! answered with the schedules as they are after the request. Setting
//! one and taking one back are for a caller that may change the
//! service's state.
//!
//! ```text
//!   schedule 11: sunday 03:00,  -->
//!     D:\Games
//!                              <--    schedules 11: it is number 2;
//!                                     the schedules
//!   unschedule 12: number 2    -->
//!                              <--    schedules 12: what was taken
//!                                     back; the schedules
//! ```
//!
//! Any caller may ask for the schedules, and is told when each runs
//! and how much it scans: everything, or so many folders. Which
//! folders those are is told to a caller that may set one, and to
//! nobody else: a path that an administrator wrote can name a folder
//! that a user may not see. A schedule is not changed. It is taken
//! back, and another is set.
//!
//! # The quarantine
//!
//! `quarantine_add` has the service take a file into the quarantine
//! that it keeps for the whole computer, `quarantine_list` asks for
//! its entries, and `quarantine_info` for one of them.
//! `quarantine_restore` has it put the file of an entry back, and
//! `quarantine_delete` remove an entry for good.
//!
//! ```text
//!   quarantine_add 13:          -->
//!     C:\Users\me\x.exe
//!                              <--    quarantine_removing 13
//!                              <--    quarantined 13: the entry; so
//!                                     many other names lead to the
//!                                     content still
//!   quarantine_list 14         -->
//!                              <--    quarantine_part 14: entries
//!                              <--    quarantine_list 14: how many
//!                                     there were; what is to be known
//!   quarantine_restore 16:      -->
//!     entry 0123abcd
//!                              <--    quarantine_restored 16: where
//!                                     the file is now; what could not
//!                                     be put back
//!   quarantine_delete 17:       -->
//!     entry 4567
//!                              <--    quarantine_deleted 17
//! ```
//!
//! The file is opened with the caller's own rights, for reading and
//! for deleting, and a file that the caller could not delete is not
//! taken for that caller. A caller is told of the entries that it
//! asked for itself without an administrator's rights, and a caller
//! with them of every entry, with who asked and where the file really
//! was. Asked about an entry that is not its to know of, the service
//! answers as for an entry that is not there. A refusal has a code of
//! its own for each reason: see [`ErrorCode`].
//!
//! Putting back and removing are for a caller with an administrator's
//! rights, whoever asked for the entry: a caller without them is told
//! that, and nothing else, before any entry is looked up. A file goes
//! back to where it really was, or to the path that the request
//! names, into a folder that the service opens from the top of its
//! volume down, each folder from the one above and no link gone
//! through, with the caller's rights on. It is never put in the place
//! of a folder or of a link, and in the place of a file only if the
//! request says so.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::schedule::{Days, TimeOfDay};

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
/// before the change would misread, and with every step of the work that
/// adds requests, so that two builds never both say one number and mean
/// different things. The first message of each side names it, and the
/// service refuses a caller whose version it does not know.
///
/// Version 2 has the service's settings: reading them, changing one, and
/// the record of who changed what. `status` says what the service runs
/// with and what is to be known about its state, and a request that
/// takes an administrator's rights is refused with a code of its own.
///
/// Version 3 has the history of scans.
///
/// Version 4 has the folders that scans leave out: naming one, taking
/// one back, and the list. `status` says how many there are, a report
/// has a fifth list that comes in parts, of what a scan left out, and
/// the history says how much a scan left out.
///
/// Version 5 has the scans on a schedule: setting one, taking one back,
/// and the schedules. `status` says how many there are.
///
/// Version 6 has the quarantine that the service keeps for the whole
/// computer: taking a file, the list, one entry, putting a file back
/// and removing an entry, with the codes of its refusals. `status`
/// says how many entries are the caller's to know of, and how many of
/// them have a mark.
pub const PROTOCOL: u32 = 6;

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
    /// What the service's settings are.
    Settings {
        /// The caller's number for this request.
        id: u64,
    },
    /// Change one setting. For a caller that may: see
    /// [`ErrorCode::NeedsAdministrator`].
    Set {
        /// The caller's number for this request.
        id: u64,
        /// The setting, and what it is to be.
        setting: Setting,
    },
    /// Who changed what in the service's state, the newest last. For a
    /// caller that may, as for `set`.
    Changes {
        /// The caller's number for this request.
        id: u64,
        /// At most this many, the newest. Zero for as many as one answer
        /// holds.
        #[serde(default)]
        limit: u32,
    },
    /// The scans that the service ran, as it has written them down, the
    /// newest last. A caller is told of its own, as [`Status`] says for
    /// the scans that run, and only a caller with an administrator's
    /// rights of everybody's.
    History {
        /// The caller's number for this request.
        id: u64,
        /// At most this many, the newest. Zero for as many as one answer
        /// holds.
        #[serde(default)]
        limit: u32,
    },
    /// Leave this folder out of every scan from now on. For a caller
    /// that may, as for `set`.
    Exclude {
        /// The caller's number for this request.
        id: u64,
        /// The folder, as a full path.
        path: String,
    },
    /// Take a folder back that scans leave out, by its number. For a
    /// caller that may, as for `set`.
    Include {
        /// The caller's number for this request.
        id: u64,
        /// The number that the folder has in the list.
        exclusion: u64,
    },
    /// Which folders scans leave out. For a caller that may, as for
    /// `set`.
    Exclusions {
        /// The caller's number for this request.
        id: u64,
    },
    /// Scan at this time of day from now on, on these days. For a
    /// caller that may, as for `set`.
    Schedule {
        /// The caller's number for this request.
        id: u64,
        /// On which days.
        days: Days,
        /// At which time of day, by the clock of the computer that the
        /// service runs on.
        at: TimeOfDay,
        /// What to scan.
        what: ToScan,
    },
    /// Take a schedule back, by its number. For a caller that may, as
    /// for `set`.
    Unschedule {
        /// The caller's number for this request.
        id: u64,
        /// The number that the schedule has.
        schedule: u64,
    },
    /// Which scans are set for a time of day. Any caller may ask, and
    /// is told as much as [`Scheduled`] says for that caller.
    Schedules {
        /// The caller's number for this request.
        id: u64,
    },
    /// Take this file into the quarantine that the service keeps for
    /// the whole computer. The file is opened with the caller's own
    /// rights, and has to be one that the caller could delete.
    QuarantineAdd {
        /// The caller's number for this request.
        id: u64,
        /// The file, as a full path.
        path: String,
        /// The guards that the caller waves the file past.
        #[serde(default, skip_serializing_if = "Past::is_none")]
        past: Past,
        /// Anything a person said about why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// The entries of the quarantine that are this caller's to know of,
    /// the oldest first.
    QuarantineList {
        /// The caller's number for this request.
        id: u64,
    },
    /// One entry of the quarantine, by its identifier or the beginning
    /// of it.
    QuarantineInfo {
        /// The caller's number for this request.
        id: u64,
        /// The identifier, or as much of it as names one entry among
        /// those that are this caller's to know of.
        entry: String,
    },
    /// Put the file of an entry back, and remove the entry. For a
    /// caller with an administrator's rights: the folder that the file
    /// goes into is opened with them, and with no others.
    QuarantineRestore {
        /// The caller's number for this request.
        id: u64,
        /// The identifier, or as much of it as names one entry.
        entry: String,
        /// Where to put the file, as a full path, if not where it
        /// really was when it was taken.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        /// Whether the file may take the place of a file that is
        /// there. It never takes the place of a folder or of a link.
        #[serde(default, skip_serializing_if = "is_false")]
        overwrite: bool,
    },
    /// Remove an entry for good: the file that it holds cannot be
    /// brought back. For a caller with an administrator's rights.
    QuarantineDelete {
        /// The caller's number for this request.
        id: u64,
        /// The identifier, or as much of it as names one entry. An
        /// entry file that cannot be used is named by its identifier
        /// in full.
        entry: String,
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
        /// How many folders of the list of what scans leave out were
        /// not left out by this scan, because they were not there when
        /// it started or were not the folders that were named. The
        /// report is the engine's, which knows nothing of the list: so
        /// the service says it here.
        #[serde(default, skip_serializing_if = "is_zero")]
        list_resting: u64,
        /// How many folders the service took out of that list because
        /// of what it saw when this scan started or ended: the folder
        /// that was named was gone, or something else was at its
        /// place. Such an entry would never count again.
        #[serde(default, skip_serializing_if = "is_zero")]
        list_taken_out: u64,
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
    /// The answer to `settings`, and to a `set` that was carried out,
    /// with the settings as they are after it.
    Settings {
        /// The request this answers.
        id: u64,
        /// The settings.
        settings: Settings,
        /// What is to be known about how they are kept, a sentence for
        /// each thing: a file that could not be read, for one. Empty if
        /// all is as it should be.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        notes: Vec<String>,
    },
    /// The answer to `changes`.
    Changes {
        /// The request this answers.
        id: u64,
        /// The answer.
        #[serde(flatten)]
        record: Record,
    },
    /// The answer to `history`.
    History {
        /// The request this answers.
        id: u64,
        /// The answer.
        #[serde(flatten)]
        history: History,
    },
    /// The answer to `exclusions`, and to an `exclude` or an `include`
    /// that was carried out, with the list as it is after it.
    Exclusions {
        /// The request this answers.
        id: u64,
        /// The answer.
        #[serde(flatten)]
        exclusions: Exclusions,
    },
    /// The answer to `schedules`, and to a `schedule` or an `unschedule`
    /// that was carried out, with the schedules as they are after it.
    Schedules {
        /// The request this answers.
        id: u64,
        /// The answer.
        #[serde(flatten)]
        schedules: Schedules,
    },
    /// The answer to `status`.
    Status {
        /// The request this answers.
        id: u64,
        /// The answer.
        #[serde(flatten)]
        status: Status,
    },
    /// The copy of a file is in the quarantine, and the file is removed
    /// from its place now: sent once before the answer to
    /// `quarantine_add`, right before the removal.
    ///
    /// It is how the service finds out whether its caller is still
    /// there. A caller that has gone away does not take this message,
    /// and then the file is not removed and the copy is taken out
    /// again: whoever ends the program that asked, before this
    /// message, has asked for nothing. Whoever ends it afterwards has
    /// a file that is taken, and finds it in the list.
    QuarantineRemoving {
        /// The request this is about.
        id: u64,
    },
    /// A file was taken into the quarantine: the answer to
    /// `quarantine_add`.
    Quarantined {
        /// The request this answers.
        id: u64,
        /// The entry, and what else there is to say about the taking.
        #[serde(flatten)]
        taken: Taken,
    },
    /// Entries of the quarantine, the oldest first: sent before
    /// `quarantine_list`, as many times as the entries need.
    QuarantinePart {
        /// The request this is about.
        id: u64,
        /// The entries.
        entries: Vec<Quarantined>,
    },
    /// The end of the answer to `quarantine_list`: its entries came
    /// before it, in `quarantine_part` messages.
    QuarantineList {
        /// The request this answers.
        id: u64,
        /// How many entries were sent.
        entries: u64,
        /// What is to be known about the quarantine, a sentence for
        /// each thing, as far as it is the caller's to know: an entry
        /// that cannot be read, for one. Empty if all is as it should
        /// be.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        notes: Vec<String>,
    },
    /// The answer to `quarantine_info`.
    QuarantineInfo {
        /// The request this answers.
        id: u64,
        /// The entry.
        #[serde(flatten)]
        entry: Quarantined,
    },
    /// A file was put back, and its entry is gone unless a note says
    /// that it is not: the answer to `quarantine_restore`.
    QuarantineRestored {
        /// The request this answers.
        id: u64,
        /// What was put back, and where.
        #[serde(flatten)]
        back: Returned,
    },
    /// An entry was removed for good: the answer to
    /// `quarantine_delete`.
    QuarantineDeleted {
        /// The request this answers.
        id: u64,
        /// The identifier that the entry had, in full.
        entry: String,
        /// What else is to be known, a sentence for each thing: what
        /// became of a file that a putting back had left behind, for
        /// one.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        notes: Vec<String>,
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
    /// Files and folders that were left out because of where they are.
    LeftOut,
}

impl ReportList {
    /// Every list, in the order the service sends them.
    pub const ALL: [Self; 5] = [
        Self::Detections,
        Self::Recorded,
        Self::Skipped,
        Self::PartiallyScanned,
        Self::LeftOut,
    ];

    /// The name of the list in a report and in a message.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Detections => "detections",
            Self::Recorded => "recorded",
            Self::Skipped => "skipped",
            Self::PartiallyScanned => "partially_scanned",
            Self::LeftOut => "left_out",
        }
    }
}

// Serde hands the field over by reference.
fn is_zero(count: &u64) -> bool {
    *count == 0
}

// As above.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(flag: &bool) -> bool {
    !*flag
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

/// What the service can be set to.
///
/// Every caller may read the settings. Changing one weakens or
/// strengthens what the service does for everybody, so it takes an
/// administrator's rights at a service that has callers other than its
/// owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Whether scans look inside archives. A scan reads this once, when
    /// it starts, and its report says if it did not look.
    pub archives: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { archives: true }
    }
}

/// One setting and a value for it, as a caller asks for a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Setting {
    /// Whether scans look inside archives.
    Archives(bool),
}

impl Setting {
    /// The setting's name, as the record of changes and the command
    /// line have it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Archives(_) => "archives",
        }
    }
}

/// Who a line in the record of changes is by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum By {
    /// A caller, who is named in the line.
    User,
    /// The service itself: it put a file of its state aside that it
    /// could not use, or it says that lines are missing from the
    /// record.
    Service,
}

/// One line of the service's record of changes.
///
/// `what` says which kind of line it is:
///
/// | `what` | By | `from` and `to` |
/// |---|---|---|
/// | `settings.<name>` | a user | The setting before and after |
/// | `settings.seen_to` | a user | From: the files of settings that were put aside, by their names, which that user's setting of the settings has seen to. The newest ten are named; if there were more, `reason` says how many older ones |
/// | `settings.replaced` | a user | To: all the settings as they are since. That user's setting of the settings put a new file in the place of one that the service could not use and could not move away, and the defaults had been in use while it was there. `reason` says what was the matter with that file. What it held is gone, so each setting that the user did not name is its default from here on |
/// | `settings` | the service | To: the defaults, which hold since the file of the settings could not be used. `reason` says why and under which name the file was put aside |
/// | `exclusions.added` | a user | To: the number that the folder got in the list of folders that scans leave out, the path by which it was named (`as`), and where it really is (`place`). A long path has lost its middle and says so |
/// | `exclusions.removed` | a user | From: the same three, of the folder that was taken back |
/// | `exclusions.seen_to` | a user | As `settings.seen_to`, for files of the list that were put aside: that user's change of the list has seen to them |
/// | `exclusions.replaced` | a user | To: how many folders the list has since. As `settings.replaced`: that user's change put a new file in the place of one that the service could not use, and no folder was left out while it was there |
/// | `exclusions` | the service | To: 0, the number of folders that are left out since the file of the list could not be used. `reason` says why and under which name the file was put aside |
/// | `schedules.added` | a user | To: the number that the schedule got, its days (`days`), its time of day (`at`), and what it scans: `everything`, or how many folders it names (`folders`). A line for each folder follows |
/// | `schedules.added.folder` | a user | To: the schedule's number, the path by which the folder was named (`as`), and where it really is (`place`). A long path has lost its middle and says so |
/// | `schedules.removed` | a user | From: the same as `schedules.added`, of the schedule that was taken back. A line for each folder follows, so that what was taken back can be set again from the record, but for a folder whose path was too long for its line and has lost its middle |
/// | `schedules.removed.folder` | a user | From: the same as `schedules.added.folder` |
/// | `schedules.seen_to` | a user | As `settings.seen_to`, for files of the schedules that were put aside: that user's change of the schedules has seen to them |
/// | `schedules.replaced` | a user | To: how many schedules there are since. As `settings.replaced`: that user's change put a new file in the place of one that the service could not use, and no scan ran on a schedule while it was there |
/// | `schedules` | the service | To: 0, the number of schedules since the file of the schedules could not be used. `reason` says why and under which name the file was put aside |
/// | `served.seen_to` | a user | As `settings.seen_to`, for files of the service's own notes on its schedules that were put aside: that user's setting or taking back of a schedule wrote the notes anew, which has seen to them |
/// | `served.replaced` | a user | Nothing in `to`. As `settings.replaced`, for the file of those notes: that user's setting or taking back of a schedule put a new file in the place of one that the service could not use, and every schedule had counted as served up to then while it was there |
/// | `record` | the service | Nothing: a file of the record could not be used and was put aside, and the record goes on in a new one. `reason` has why and the name |
/// | `record.gap` | the service | Nothing: `reason` says how many changes before this line could not be written here |
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// When, in UTC.
    pub at: String,
    /// Whether a caller made it or the service itself.
    pub by: By,
    /// The caller, in the form the system writes a user in. Empty for
    /// what the service did itself.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub who: String,
    /// Which kind of line this is: see the table above.
    pub what: String,
    /// What it was before. Nothing, where that is not known or does not
    /// apply.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub from: Value,
    /// What it is since. Nothing, where that does not apply.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub to: Value,
    /// Why, or what else there is to say, in a sentence: for what the
    /// service did itself, and for the lines of a user that the table
    /// above names it for. A reason that would make the line too long
    /// for the record is cut, and ends in ` [cut]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What the service's record of changes has, as one answer holds it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The changes, the newest last.
    pub changes: Vec<Change>,
    /// How many older ones the record holds that this answer leaves
    /// out.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted: u64,
    /// What is to be known about the record itself, a sentence for each
    /// thing: that it could not be opened, that a change is missing
    /// from it, that a line of it could not be read. Empty if the
    /// record is whole.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// How a scan came to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Asked {
    /// A caller asked for it.
    User,
    /// A schedule did: nobody asked for this scan at the time. It read
    /// with the service's own rights, and so went by no name.
    Schedule,
    /// In a way that this program does not know: a newer service wrote
    /// the entry.
    #[serde(other)]
    Other,
}

/// With whose rights a scan read what it scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadAs {
    /// With the rights of the caller who asked for it.
    Caller,
    /// With the service's own.
    Service,
    /// In a way that this program does not know.
    #[serde(other)]
    Other,
}

/// How a scan in the service's history stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ending {
    /// It runs.
    Running,
    /// It ran to its end.
    Finished,
    /// It was stopped before its end: somebody asked for that, its
    /// caller was gone, or the service was told to stop.
    Stopped,
    /// It could not be run, or not to its end, and the entry says why.
    Failed,
    /// The history has its start and no end: the service ended while
    /// the scan ran.
    Unfinished,
    /// It ended, and the line about its end could not be written to the
    /// history. Only the run of the service that the scan was in can
    /// say this; after it, such a scan reads as one that did not
    /// finish.
    EndNotWritten,
    /// It ended in a way that this program does not know: a newer
    /// service wrote the entry.
    #[serde(other)]
    Other,
}

/// What the history has about the start of a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanStart {
    /// How the scan came to be.
    pub asked: Asked,
    /// With whose rights it read.
    #[serde(rename = "as")]
    pub read_as: ReadAs,
    /// Whether it looked inside archives: the setting as it was when
    /// the scan started.
    pub archives: bool,
    /// What was to be scanned. A long path is cut and says so, and only
    /// the first few are named.
    pub roots: Vec<String>,
    /// How many more paths there were.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub roots_more: u64,
    /// The number of the schedule that started it, if one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<u64>,
}

/// A place that a schedule names and that its scan did not scan, as the
/// history keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotScanned {
    /// Where the place is, as the service writes one for a person. A
    /// long one is cut and says so.
    pub place: String,
    /// Why it was not scanned.
    pub why: String,
}

/// A file that a scan reported, as the history keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    /// Where the file is. A long path is cut and says so.
    pub path: String,
    /// The verdict, in the report's word for it.
    pub verdict: String,
    /// The name of the first finding about it.
    pub name: String,
}

/// What the history has about the end of a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanEnd {
    /// Files read and checked.
    pub files: u64,
    /// Files whose verdict was not clean.
    pub detected: u64,
    /// How long the scan took, in thousandths of a second.
    pub milliseconds: u64,
    /// The first few of the files that were reported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub found: Vec<Found>,
    /// How many more were reported.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub found_more: u64,
    /// Folders that the scan passed over because of where they are: an
    /// administrator has set that scans leave them out. Nobody counted
    /// what is in them.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub folders_left_out: u64,
    /// Files that the scan left out one by one for the same reason.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub files_left_out: u64,
    /// How many folders of the list of what scans leave out were not
    /// left out by this scan, because they were not there when it
    /// started, or were not the folders that were named: the scan read
    /// what is at their places. Nobody opens the list unasked, so a
    /// scan says it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub list_resting: u64,
    /// Why, for a scan that failed and for one of which nothing ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// How many of the places that its schedule names a scheduled scan
    /// did not scan: nothing was there, something that is no folder, a
    /// link, or a program that held the place. A scan that passed a
    /// place over has not come to the end that anybody counts on.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub places_not_scanned: u64,
    /// The first few of those places, each with why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_scanned: Vec<NotScanned>,
    /// What a scheduled scan passed over inside the places that it
    /// scanned, a kind each with its number and a path or two: folders
    /// that lay too deep, files and folders that another program held,
    /// what is not on this disk, and files that are larger than a scan
    /// reads. A caller's scan says these in its
    /// report, which its caller has; a scheduled scan has nobody to
    /// send one to, so they are kept here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passed_over: Vec<PassedOver>,
    /// How many entries the service took out of the list of folders
    /// that scans leave out when it looked at the list for this scan:
    /// their folder was gone, or was not the folder that was named.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub list_taken_out: u64,
}

/// One kind of thing that a scheduled scan passed over inside the
/// places that it scanned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassedOver {
    /// Why, in the engine's word for it: `too_deep`, `held_back`,
    /// `in_use`, `cloud_placeholder`, `too_large_to_read`.
    pub why: String,
    /// Whether these are folders. Files otherwise.
    #[serde(default, skip_serializing_if = "is_false")]
    pub folders: bool,
    /// How many.
    pub count: u64,
    /// The first one or two, as the scan shows a path. A long one is
    /// cut and says so.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

impl ScanEnd {
    /// Whether the scan read no file and left something out, or passed
    /// over places that it was to scan: it found nothing, and nobody
    /// looked. Not a clean result.
    #[must_use]
    pub fn nothing_was_scanned(&self) -> bool {
        self.files == 0 && self.folders_left_out + self.files_left_out + self.places_not_scanned > 0
    }

    /// Whether the scan did not look at all that it was to: it passed
    /// a place of its schedule over, or something inside the places
    /// that it scanned. Such a scan does not read as one that found
    /// nothing, whatever it found.
    #[must_use]
    pub fn passed_something_over(&self) -> bool {
        self.places_not_scanned > 0 || self.passed_over.iter().any(|kind| kind.count > 0)
    }
}

/// One scan in the service's history, as a caller is told of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PastScan {
    /// The scan's name in the history: the moment at which the service
    /// started, and the number of the job in that run, which is the
    /// number in the service's log. Told to a caller with an
    /// administrator's rights only: the numbers count up for everybody,
    /// so a user's own would say how many scans of others lie between.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scan: String,
    /// When it started, in UTC. Empty if the history has no line about
    /// its start.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started: String,
    /// When it ended, in UTC. Empty if it has not, or the history has
    /// no line about its end.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ended: String,
    /// Who asked for it, in the form the system writes a user in.
    pub who: String,
    /// Whether it was asked for with an administrator's rights.
    pub administrator: bool,
    /// How it stands.
    pub ending: Ending,
    /// What the history has about its start. Nothing, if that line
    /// could not be written or is not in the history any more: then
    /// what was scanned is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<ScanStart>,
    /// What the history has about its end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<ScanEnd>,
}

/// What the service's history of scans has, as one answer holds it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    /// Whether these are everybody's scans. They are for a caller with
    /// an administrator's rights. For a caller without them they are
    /// the scans that the same user asked for without them and no
    /// others, and nothing here says whether there are others.
    #[serde(default)]
    pub of_everybody: bool,
    /// The scans that the caller may be told of, the newest last.
    pub scans: Vec<PastScan>,
    /// How many older ones of those the history holds that this answer
    /// leaves out. Counted after what the caller may not be told of was
    /// taken out, so it says nothing about anybody else's scans.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted: u64,
    /// What is to be known about the history itself, a sentence for
    /// each thing: that it is not being kept, that older scans were cut
    /// from it. Empty if there is nothing to say.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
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
    /// What the service scans with: its detectors with the counts of
    /// their signatures and rules, and its check of who signed a file,
    /// as a scan report has them and in the engine's own layout. A
    /// service older than this field says nothing here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_with: Option<Value>,
    /// What the service is set to, as `settings` answers it. A service
    /// older than this field says nothing here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    /// How many folders are in the list of what the service's scans
    /// leave out, the caller's own scans included. Told to every
    /// caller: which folders they are is not. A folder of the list is
    /// left out only while it is still the folder that was named, so
    /// this is how long the list is and not how much is left out. A
    /// service older than this field says nothing here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusions: Option<u64>,
    /// Of those, how many rest at this moment: their folder is not
    /// there, or is not the folder that was named, and nothing is left
    /// out for them. Told to a caller who may read the list, and to
    /// nobody else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusions_resting: Option<u64>,
    /// Of those that do not rest, into how many somebody other than an
    /// administrator can write at this moment, or could not be looked
    /// at for that. A folder that is not scanned and that others can
    /// write into is a place to hide. Told to a caller who may read
    /// the list, and to nobody else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusions_open: Option<u64>,
    /// How many scans are set for a time of day. Told to every caller;
    /// `schedules` says when each runs. A service older than this field
    /// says nothing here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedules: Option<u64>,
    /// How the scans of each schedule have gone, by the schedule's
    /// number and in the order of the numbers. Told to every caller:
    /// when the last one ran, whether it came to its end, how many of
    /// its places it did not scan, when a scan last scanned them all,
    /// and whether one runs. Empty from a service that runs no
    /// schedule, and for a schedule about which nothing is remembered
    /// yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scheduled: Vec<ScheduleRuns>,
    /// How many entries of the quarantine are this caller's to know
    /// of: its own for a caller without an administrator's rights,
    /// and everybody's for one with them. A service that keeps no
    /// quarantine, or is older than this field, says nothing here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_entries: Option<u64>,
    /// Of those, how many have a mark: their taking or a putting back
    /// of theirs was cut off, and the file may be where the entry
    /// says. `quarantine_info` says what is known of one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_marked: Option<u64>,
    /// What is to be known about the service's state, a sentence for
    /// each thing: a file that could not be read or was put aside.
    /// Empty if all is as it should be.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Who the service takes the caller for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<Identity>,
}

/// How a folder that scans are to leave out stands at this moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stands {
    /// The folder is there, it is the one that was named, and scans
    /// leave it out.
    LeftOut,
    /// No folder is at its place. Nothing is left out for this entry
    /// while that is so.
    NotThere,
    /// Another folder is at its place than the one that was named. That
    /// one is scanned.
    AnotherFolder,
    /// The service could not look at the folder. Nothing is left out
    /// for this entry while that is so.
    NotLookedAt,
    /// A word that this program does not know.
    #[serde(other)]
    Other,
}

/// A folder that scans through the service leave out, as a caller that
/// may read the list is told of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exclusion {
    /// The number by which it is taken back.
    pub id: u64,
    /// The folder as it was written when it was named. A long path is
    /// cut and says so.
    #[serde(rename = "as")]
    pub written: String,
    /// Where the folder really is, as the service writes a place for a
    /// person: at this moment if the folder is there, and as it was
    /// when it was named otherwise. A long one is cut and says so.
    pub place: String,
    /// When it was named, in UTC.
    pub at: String,
    /// Who named it, in the form the system writes a user in.
    pub by: String,
    /// How it stands at this moment.
    pub stands: Stands,
    /// What is to be known about it, a sentence for each thing: that
    /// somebody other than an administrator can write into it, for
    /// one. Empty if there is nothing to say.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// The folders that scans through the service leave out, as one answer
/// holds them: the answer to `exclusions`, `exclude` and `include`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exclusions {
    /// The folders, in the order in which they were named.
    pub folders: Vec<Exclusion>,
    /// In the answer to `exclude`: the number that the folder got.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<u64>,
    /// In the answer to `include`: the entry that was taken back, as it
    /// stood.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Exclusion>,
    /// What is to be known about how the list is kept, a sentence for
    /// each thing: a file that could not be read, for one. Empty if all
    /// is as it should be.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// What a schedule is to scan, as a caller asks for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToScan {
    /// Every drive that is built into the computer.
    Everything,
    /// These folders, each as a full path. The service opens each path
    /// once, as the caller, and the schedule keeps where the folder
    /// really is.
    Folders(Vec<String>),
}

/// One folder that a schedule names, as a caller that may know is told
/// of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledFolder {
    /// The folder as it was written when the schedule was set. A long
    /// path is cut and says so.
    #[serde(rename = "as")]
    pub written: String,
    /// Where the folder really was at that moment, which is where a
    /// scan of the schedule opens it, as the service writes a place
    /// for a person. A long one is cut and says so.
    pub place: String,
}

/// A scan that is set for a time of day, as a caller is told of it.
///
/// Every caller is told when it runs and how much it scans. Which
/// folders it names, who set it and when, is told to a caller that may
/// set one, and to nobody else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scheduled {
    /// The number by which it is taken back.
    pub id: u64,
    /// On which days it runs.
    pub days: Days,
    /// At which time of day, by the clock of the computer that the
    /// service runs on.
    pub at: TimeOfDay,
    /// Whether it scans everything: every drive that is built into the
    /// computer.
    pub everything: bool,
    /// How many folders it names, if it does not scan everything.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub folders: u64,
    /// The folders that it names, for a caller that may know them.
    /// Nothing for a caller that may not, and for a schedule that
    /// scans everything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub named: Option<Vec<ScheduledFolder>>,
    /// When it was set, in UTC, for a caller that may know the
    /// folders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
    /// Who set it, in the form the system writes a user in, for a
    /// caller that may know the folders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// How its scans have gone, for every caller. Nothing from a
    /// service that runs no schedules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs: Option<Runs>,
}

/// How a scan that a schedule started ended, as every caller is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunEnd {
    /// It ran to its end.
    Finished,
    /// It failed.
    Failed,
    /// An administrator stopped it.
    Stopped,
    /// It was given up as one that did not move.
    GivenUp,
    /// It was stopped because the service was stopped or the computer
    /// shut down.
    WithTheService,
    /// In a way that this program does not know.
    #[serde(other)]
    Other,
}

/// The last scan that a schedule started, as every caller is told of
/// it: when, how it ended, and how much of what the schedule names it
/// did not scan. What it found is in the history, for whoever may read
/// that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastRun {
    /// When it started, in UTC.
    pub started: String,
    /// When it ended, in UTC. Nothing while it runs, and nothing for a
    /// scan under which the service ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
    /// How it ended, if it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<RunEnd>,
    /// How many of the places that the schedule names it did not scan.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub not_scanned: u64,
    /// Whether it scanned nothing at all.
    #[serde(default, skip_serializing_if = "is_false")]
    pub nothing_scanned: bool,
}

/// How the scans of one schedule have gone, by the schedule's number:
/// what `status` tells every caller of each.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleRuns {
    /// The schedule's number.
    pub id: u64,
    /// How its scans have gone.
    #[serde(flatten)]
    pub runs: Runs,
}

/// How the scans of one schedule have gone, as every caller is told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Runs {
    /// The last moment of the schedule that counts as served, as the
    /// clock of the service's computer names it: `2026-12-24 03:00`.
    /// The schedule is due again when that clock reaches its next
    /// moment after this one.
    pub served: String,
    /// Whether a scan of it runs at this moment.
    #[serde(default, skip_serializing_if = "is_false")]
    pub running: bool,
    /// The last scan that was started for it, if one ever was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<LastRun>,
    /// When a scan last scanned every place that the schedule names,
    /// in UTC, if one ever did. A place that has been passed over for
    /// months shows here, where the last scan alone would not show it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all_scanned: Option<String>,
    /// Until when the schedule rests, in UTC, if it rests at this
    /// moment: the service ended under two of its scans in a row, and
    /// it gets no scan before this time, whatever moment of it comes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rests_until: Option<String>,
}

/// The scans that are set for a time of day, as one answer holds them:
/// the answer to `schedules`, `schedule` and `unschedule`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedules {
    /// The schedules, in the order of their numbers.
    pub schedules: Vec<Scheduled>,
    /// In the answer to `schedule`: the number that the schedule got.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<u64>,
    /// In the answer to `unschedule`: the schedule that was taken back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Scheduled>,
    /// What is to be known about how the schedules are kept, a sentence
    /// for each thing: a file that could not be read, for one. Empty if
    /// all is as it should be.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// The guards of the quarantine that a caller waves a file past. A
/// guard leaves a file where it is that the computer may not start
/// without, and each has a word of its own that takes a file past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Past {
    /// Past the guard for files that are part of the operating system.
    #[serde(default, skip_serializing_if = "is_false")]
    pub system_files: bool,
    /// Past the guard for drivers that Windows loads while it starts.
    #[serde(default, skip_serializing_if = "is_false")]
    pub boot_drivers: bool,
}

impl Past {
    /// Whether the file is waved past no guard.
    #[must_use]
    pub fn is_none(&self) -> bool {
        !self.system_files && !self.boot_drivers
    }
}

/// An entry of the quarantine that the service keeps for the whole
/// computer, as far as it is the caller's to know.
///
/// A caller is told of the entries that it asked for itself, without an
/// administrator's rights. A caller with an administrator's rights is
/// told of every entry, and of each who asked for it and where the file
/// really was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quarantined {
    /// The entry's identifier: sixteen hexadecimal digits.
    pub entry: String,
    /// What the file was called: the path by which it was named when
    /// it was taken.
    pub path: String,
    /// When it was taken, in UTC.
    pub taken: String,
    /// The size of the file, in bytes.
    pub size: u64,
    /// SHA-256 of the file, in lowercase hexadecimal.
    pub sha256: String,
    /// What a person said about why, if anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Whether the taking was cut off after the copy was safe, by the
    /// end of the service or of the power. The file may then still be
    /// at its place: the service does not go and look.
    #[serde(default, skip_serializing_if = "is_false")]
    pub cut_off: bool,
    /// Whether a putting back of the file was cut off. The file may
    /// then be back, or lie beside its place under another name,
    /// whole or not; the entry is whole either way. A note says where,
    /// to a caller with an administrator's rights.
    #[serde(default, skip_serializing_if = "is_false")]
    pub back_cut_off: bool,
    /// How many other names led to the content when it was taken, and
    /// lead to it still unless somebody removed them: the file was one
    /// with more names than the one that was given.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub other_names: u64,
    /// Who asked for it. For a caller with an administrator's rights.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked_by: Option<Identity>,
    /// Where the file really was, as the system said of the open file.
    /// For a caller with an administrator's rights.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<String>,
    /// What else is to be known about the entry, a sentence for each
    /// thing: what the file's file system did not have to keep, for
    /// one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A file that was taken into the quarantine just now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Taken {
    /// The entry that it is now.
    #[serde(flatten)]
    pub entry: Quarantined,
    /// The other names that lead to the content still, as far as the
    /// system named them. For a caller with an administrator's rights:
    /// such a name can lie in a folder that a user may not read, so a
    /// user is told how many there are, in the entry, and not which.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
}

/// A file that was put back from the quarantine just now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Returned {
    /// The identifier that the file's entry had, in full.
    pub entry: String,
    /// Where the file is now, as the system named the folder that it
    /// was put into.
    pub path: String,
    /// Whether it took the place of a file that was there.
    #[serde(default, skip_serializing_if = "is_false")]
    pub replaced: bool,
    /// What could not be put back the way it was, and what else is to
    /// be known, a sentence for each thing. The content is never among
    /// it: a file whose content is not what its entry says is not put
    /// back at all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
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
    /// What the request names cannot be scanned: nothing is at a path,
    /// the caller may not read what is there, another program holds
    /// it, or it is neither a folder nor a file.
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
    /// The request is for a caller with an administrator's rights, and
    /// this caller has none. Nothing was changed, and nothing was told.
    /// The connection goes on.
    NeedsAdministrator,
    /// The service cannot do this as it stands: it keeps no state, or
    /// the part of its state that the request is about could not be
    /// read. The message says which.
    Unavailable,
    /// A mistake in the service.
    Internal,
    /// The quarantine: the caller's own rights did not reach. The
    /// system does not let this caller open the file for reading and
    /// for deleting, or add a file to the folder that one is to go
    /// back into, and the service does it with no other rights.
    NotWithTheseRights,
    /// The quarantine: a guard left the file where it is. The message
    /// says which guard, and which word takes a file past it.
    LeftByAGuard,
    /// The quarantine: another program holds the file so that it
    /// cannot be opened to be taken, or a program uses it and the
    /// system does not let it go. The file is where it was. Or
    /// another program holds a folder that a file is to go back into.
    InUse,
    /// The quarantine: the file is on another computer. The service
    /// takes files of this computer.
    OnAnotherComputer,
    /// The quarantine: the file lies on a medium that can only be
    /// read, a disc or its image, so it cannot be removed from it.
    ReadOnlyMedium,
    /// The quarantine: the file is larger than the largest that is
    /// taken.
    TooLarge,
    /// The quarantine: taking the file would leave the disk that the
    /// quarantine is on with less room than is kept free.
    NoRoom,
    /// The quarantine: the caller, or the users of the computer
    /// together, have as much in the quarantine as they may. An
    /// administrator can remove entries.
    OverALimit,
    /// The quarantine: the file was not taken, for a reason that the
    /// message says and that no other code names: the system did not
    /// say where the file is or what it is, or it answered the removal
    /// with something of its own, as for a drive that was taken out.
    /// The file is where it was, and nothing is in the quarantine.
    NotTaken,
    /// The quarantine: a link is where a folder should be, on the way
    /// to the place that a file is to go back to. The service goes
    /// through no link there. The entry is still in the quarantine.
    ALinkOnTheWay,
    /// The quarantine: something is at the place that a file is to go
    /// back to. A file there is replaced only if the request says so,
    /// and a folder or a link never. The entry is still in the
    /// quarantine.
    SomethingThere,
    /// The quarantine: where the file of this entry was is not known,
    /// or not to be trusted, so the request has to name a place. The
    /// entry is still in the quarantine.
    NeedsAPlace,
    /// The quarantine: the file was not put back, for a reason that
    /// the message says and that no other code names. The entry is
    /// still in the quarantine.
    NotPutBack,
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
            Self::NeedsAdministrator => "needs_administrator",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
            Self::NotWithTheseRights => "not_with_these_rights",
            Self::LeftByAGuard => "left_by_a_guard",
            Self::InUse => "in_use",
            Self::OnAnotherComputer => "on_another_computer",
            Self::ReadOnlyMedium => "read_only_medium",
            Self::TooLarge => "too_large",
            Self::NoRoom => "no_room",
            Self::OverALimit => "over_a_limit",
            Self::NotTaken => "not_taken",
            Self::ALinkOnTheWay => "a_link_on_the_way",
            Self::SomethingThere => "something_there",
            Self::NeedsAPlace => "needs_a_place",
            Self::NotPutBack => "not_put_back",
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
            json!({"type": "hello", "protocol": PROTOCOL, "client": "warden 0.1.0"})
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
            ClientMessage::Settings { id: 4 },
            ClientMessage::Set {
                id: 5,
                setting: Setting::Archives(false),
            },
            ClientMessage::Changes { id: 6, limit: 0 },
            ClientMessage::Changes { id: 6, limit: 20 },
            ClientMessage::History { id: 7, limit: 0 },
            ClientMessage::History { id: 7, limit: 5 },
            ClientMessage::Schedule {
                id: 11,
                days: Days::Daily,
                at: TimeOfDay::new(3, 0).unwrap(),
                what: ToScan::Everything,
            },
            ClientMessage::Schedule {
                id: 11,
                days: Days::Sunday,
                at: TimeOfDay::new(23, 59).unwrap(),
                what: ToScan::Folders(vec!["/home/x".to_owned(), "/srv".to_owned()]),
            },
            ClientMessage::Unschedule {
                id: 12,
                schedule: 2,
            },
            ClientMessage::Schedules { id: 13 },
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
                list_resting: 0,
                list_taken_out: 0,
            },
            ServerMessage::Finished {
                id: 1,
                report: json!({"cancelled": true}),
                omitted: 2,
                list_resting: 1,
                list_taken_out: 1,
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
                    runs_with: Some(json!({
                        "detectors": [{"id": "hash", "details": {"builtin_signatures": 1}}],
                        "trust_check": null,
                    })),
                    settings: Some(Settings { archives: false }),
                    exclusions: Some(2),
                    exclusions_resting: Some(1),
                    exclusions_open: None,
                    quarantine_entries: Some(4),
                    quarantine_marked: Some(1),
                    schedules: Some(3),
                    scheduled: Vec::new(),
                    notes: vec!["the settings could not be read".to_owned()],
                    caller: Some(Identity {
                        user: "S-1-5-21-1-2-3-1001".to_owned(),
                        administrator: false,
                    }),
                },
            },
            ServerMessage::Settings {
                id: 4,
                settings: Settings { archives: false },
                notes: vec!["the settings were put aside".to_owned()],
            },
            ServerMessage::Settings {
                id: 4,
                settings: Settings::default(),
                notes: Vec::new(),
            },
            ServerMessage::Changes {
                id: 5,
                record: Record {
                    changes: vec![
                        Change {
                            at: "2026-12-22T16:00:00Z".to_owned(),
                            by: By::User,
                            who: "S-1-5-21-1-2-3-500".to_owned(),
                            what: "settings.archives".to_owned(),
                            from: json!(true),
                            to: json!(false),
                            reason: None,
                        },
                        Change {
                            at: "2026-12-22T16:00:01Z".to_owned(),
                            by: By::Service,
                            who: String::new(),
                            what: "record.gap".to_owned(),
                            from: Value::Null,
                            to: Value::Null,
                            reason: Some("2 changes are missing".to_owned()),
                        },
                    ],
                    omitted: 3,
                    notes: vec!["1 line could not be read".to_owned()],
                },
            },
            ServerMessage::Changes {
                id: 5,
                record: Record::default(),
            },
            ServerMessage::History {
                id: 7,
                history: History {
                    of_everybody: false,
                    scans: vec![PastScan {
                        scan: String::new(),
                        started: "2026-12-22T19:00:00Z".to_owned(),
                        ended: String::new(),
                        who: "S-1-5-21-1-2-3-1001".to_owned(),
                        administrator: false,
                        ending: Ending::Running,
                        start: Some(ScanStart {
                            asked: Asked::User,
                            read_as: ReadAs::Service,
                            archives: false,
                            roots: vec!["/home/x".to_owned()],
                            roots_more: 2,
                            schedule: None,
                        }),
                        end: None,
                    }],
                    omitted: 4,
                    notes: vec!["older scans were cut".to_owned()],
                },
            },
            ServerMessage::History {
                id: 7,
                history: History::default(),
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

    /// What the messages of version 2 look like on the wire is part of
    /// the protocol: another program writes them by these names.
    #[test]
    fn the_settings_travel_under_the_names_the_document_gives() {
        assert_eq!(
            serde_json::to_value(ClientMessage::Set {
                id: 5,
                setting: Setting::Archives(false),
            })
            .unwrap(),
            json!({"type": "set", "id": 5, "setting": {"archives": false}})
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::Settings { id: 4 }).unwrap(),
            json!({"type": "settings", "id": 4})
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::Changes { id: 6, limit: 20 }).unwrap(),
            json!({"type": "changes", "id": 6, "limit": 20})
        );
        // A limit that is not given is none.
        assert_eq!(
            serde_json::from_value::<ClientMessage>(json!({"type": "changes", "id": 6})).unwrap(),
            ClientMessage::Changes { id: 6, limit: 0 }
        );
        assert_eq!(
            serde_json::to_value(ServerMessage::Settings {
                id: 4,
                settings: Settings::default(),
                notes: Vec::new(),
            })
            .unwrap(),
            json!({"type": "settings", "id": 4, "settings": {"archives": true}})
        );
        // The record lies flat in its message, and what is empty is
        // not sent.
        assert_eq!(
            serde_json::to_value(ServerMessage::Changes {
                id: 6,
                record: Record::default(),
            })
            .unwrap(),
            json!({"type": "changes", "id": 6, "changes": []})
        );
        // A line of the record: what does not apply is not written.
        assert_eq!(
            serde_json::to_value(Change {
                at: "2026-12-22T16:00:01Z".to_owned(),
                by: By::Service,
                who: String::new(),
                what: "record.gap".to_owned(),
                from: Value::Null,
                to: Value::Null,
                reason: Some("2 changes are missing".to_owned()),
            })
            .unwrap(),
            json!({
                "at": "2026-12-22T16:00:01Z", "by": "service", "what": "record.gap",
                "reason": "2 changes are missing"
            })
        );
        assert_eq!(
            serde_json::to_value(Change {
                at: "2026-12-22T16:00:00Z".to_owned(),
                by: By::User,
                who: "S-1-5-21-1-2-3-500".to_owned(),
                what: "settings.archives".to_owned(),
                from: json!(true),
                to: json!(false),
                reason: None,
            })
            .unwrap(),
            json!({
                "at": "2026-12-22T16:00:00Z", "by": "user", "who": "S-1-5-21-1-2-3-500",
                "what": "settings.archives", "from": true, "to": false
            })
        );
        assert_eq!(
            ErrorCode::NeedsAdministrator.as_str(),
            "needs_administrator"
        );
        assert_eq!(
            serde_json::to_value(ErrorCode::NeedsAdministrator).unwrap(),
            json!("needs_administrator")
        );
        assert_eq!(
            serde_json::to_value(ErrorCode::Unavailable).unwrap(),
            json!("unavailable")
        );
    }

    /// The same for version 3, the history of scans.
    #[test]
    fn the_history_travels_under_the_names_the_document_gives() {
        assert_eq!(
            serde_json::to_value(ClientMessage::History { id: 7, limit: 5 }).unwrap(),
            json!({"type": "history", "id": 7, "limit": 5})
        );
        assert_eq!(
            serde_json::from_value::<ClientMessage>(json!({"type": "history", "id": 7})).unwrap(),
            ClientMessage::History { id: 7, limit: 0 }
        );
        // The history lies flat in its message, and what is empty is
        // not sent.
        assert_eq!(
            serde_json::to_value(ServerMessage::History {
                id: 7,
                history: History::default(),
            })
            .unwrap(),
            json!({"type": "history", "id": 7, "of_everybody": false, "scans": []})
        );
        // An answer that does not say whose scans it has is taken for
        // one with the caller's own.
        assert_eq!(
            serde_json::from_value::<ServerMessage>(
                json!({"type": "history", "id": 7, "scans": []})
            )
            .unwrap(),
            ServerMessage::History {
                id: 7,
                history: History::default(),
            }
        );
        assert_eq!(
            serde_json::from_value::<History>(json!({"of_everybody": true, "scans": []})).unwrap(),
            History {
                of_everybody: true,
                ..History::default()
            }
        );
        // A scan that ran to its end, as an administrator is told of it.
        let whole = PastScan {
            scan: "20261222T190000.123Z-7".to_owned(),
            started: "2026-12-22T19:00:00Z".to_owned(),
            ended: "2026-12-22T19:00:02Z".to_owned(),
            who: "S-1-5-21-1-2-3-1001".to_owned(),
            administrator: false,
            ending: Ending::Finished,
            start: Some(ScanStart {
                asked: Asked::User,
                read_as: ReadAs::Caller,
                archives: true,
                roots: vec!["C:\\Users\\x\\Downloads".to_owned()],
                roots_more: 0,
                schedule: None,
            }),
            end: Some(ScanEnd {
                files: 1200,
                detected: 1,
                milliseconds: 1930,
                found: vec![Found {
                    path: "C:\\Users\\x\\Downloads\\eicar.com".to_owned(),
                    verdict: "malicious".to_owned(),
                    name: "EICAR-Test-File".to_owned(),
                }],
                found_more: 0,
                folders_left_out: 1,
                files_left_out: 2,
                list_resting: 3,
                why: None,
                places_not_scanned: 0,
                not_scanned: Vec::new(),
                passed_over: Vec::new(),
                list_taken_out: 0,
            }),
        };
        let wire = json!({
            "scan": "20261222T190000.123Z-7",
            "started": "2026-12-22T19:00:00Z",
            "ended": "2026-12-22T19:00:02Z",
            "who": "S-1-5-21-1-2-3-1001",
            "administrator": false,
            "ending": "finished",
            "start": {
                "asked": "user", "as": "caller", "archives": true,
                "roots": ["C:\\Users\\x\\Downloads"]
            },
            "end": {
                "files": 1200, "detected": 1, "milliseconds": 1930,
                "found": [{
                    "path": "C:\\Users\\x\\Downloads\\eicar.com",
                    "verdict": "malicious",
                    "name": "EICAR-Test-File"
                }],
                "folders_left_out": 1, "files_left_out": 2, "list_resting": 3
            }
        });
        assert_eq!(serde_json::to_value(&whole).unwrap(), wire);
        assert_eq!(serde_json::from_value::<PastScan>(wire).unwrap(), whole);
        // One of which the history has only the end, as a user is told
        // of it: no name, no start, and nothing that is empty.
        let end_only = PastScan {
            scan: String::new(),
            started: String::new(),
            ended: "2026-12-22T19:00:02Z".to_owned(),
            who: "S-1-5-21-1-2-3-1001".to_owned(),
            administrator: false,
            ending: Ending::Failed,
            start: None,
            end: Some(ScanEnd {
                files: 0,
                detected: 0,
                milliseconds: 0,
                found: Vec::new(),
                found_more: 0,
                folders_left_out: 0,
                files_left_out: 0,
                list_resting: 0,
                why: Some("no such folder".to_owned()),
                places_not_scanned: 0,
                not_scanned: Vec::new(),
                passed_over: Vec::new(),
                list_taken_out: 0,
            }),
        };
        let wire = json!({
            "ended": "2026-12-22T19:00:02Z",
            "who": "S-1-5-21-1-2-3-1001",
            "administrator": false,
            "ending": "failed",
            "end": {"files": 0, "detected": 0, "milliseconds": 0, "why": "no such folder"}
        });
        assert_eq!(serde_json::to_value(&end_only).unwrap(), wire);
        assert_eq!(serde_json::from_value::<PastScan>(wire).unwrap(), end_only);
        // The words for how a scan stands.
        for (ending, word) in [
            (Ending::Running, "running"),
            (Ending::Finished, "finished"),
            (Ending::Stopped, "stopped"),
            (Ending::Failed, "failed"),
            (Ending::Unfinished, "unfinished"),
            (Ending::EndNotWritten, "end_not_written"),
        ] {
            assert_eq!(serde_json::to_value(ending).unwrap(), json!(word));
        }
        assert_eq!(
            serde_json::to_value(ReadAs::Service).unwrap(),
            json!("service")
        );
        // A word that this program does not know is no reason to lose
        // the entry that it stands in: it is read as "other".
        assert_eq!(
            serde_json::from_value::<Ending>(json!("paused")).unwrap(),
            Ending::Other
        );
        assert_eq!(
            serde_json::from_value::<Asked>(json!("a_watcher")).unwrap(),
            Asked::Other
        );
        assert_eq!(
            serde_json::from_value::<ReadAs>(json!("somebody")).unwrap(),
            ReadAs::Other
        );
    }

    /// A scan that a schedule started says so in the history, with the
    /// schedule's number, and its end names the places that it did not
    /// scan. A service that runs no schedule sends none of this, and a
    /// caller that was built before it reads the rest.
    #[test]
    fn a_scheduled_scan_travels_with_its_schedule_and_the_places_it_passed_over() {
        let start = ScanStart {
            asked: Asked::Schedule,
            read_as: ReadAs::Service,
            archives: true,
            roots: vec!["D:\\Games".to_owned(), "E:\\".to_owned()],
            roots_more: 0,
            schedule: Some(3),
        };
        let wire = json!({
            "asked": "schedule", "as": "service", "archives": true,
            "roots": ["D:\\Games", "E:\\"], "schedule": 3
        });
        assert_eq!(serde_json::to_value(&start).unwrap(), wire);
        assert_eq!(serde_json::from_value::<ScanStart>(wire).unwrap(), start);

        let end = ScanEnd {
            files: 10,
            detected: 0,
            milliseconds: 5,
            found: Vec::new(),
            found_more: 0,
            folders_left_out: 0,
            files_left_out: 0,
            list_resting: 0,
            why: None,
            places_not_scanned: 2,
            not_scanned: vec![NotScanned {
                place: "E:\\".to_owned(),
                why: "nothing is there".to_owned(),
            }],
            passed_over: vec![PassedOver {
                why: "held_back".to_owned(),
                folders: false,
                count: 3,
                paths: vec!["D:\\Games\\a.bin".to_owned()],
            }],
            list_taken_out: 1,
        };
        let wire = json!({
            "files": 10, "detected": 0, "milliseconds": 5,
            "places_not_scanned": 2,
            "not_scanned": [{"place": "E:\\", "why": "nothing is there"}],
            "passed_over": [{"why": "held_back", "count": 3, "paths": ["D:\\Games\\a.bin"]}],
            "list_taken_out": 1
        });
        assert_eq!(serde_json::to_value(&end).unwrap(), wire);
        assert_eq!(serde_json::from_value::<ScanEnd>(wire).unwrap(), end);
        // Files were read, so something was scanned.
        assert!(!end.nothing_was_scanned());
        // A scan that read no file and passed a place over found
        // nothing because nobody looked.
        assert!(
            ScanEnd {
                files: 0,
                ..end.clone()
            }
            .nothing_was_scanned()
        );
        assert!(
            !ScanEnd {
                files: 0,
                places_not_scanned: 0,
                not_scanned: Vec::new(),
                ..end.clone()
            }
            .nothing_was_scanned()
        );
        // And one that passed something over does not read as clean,
        // by either of the two.
        assert!(end.passed_something_over());
        assert!(
            ScanEnd {
                places_not_scanned: 0,
                not_scanned: Vec::new(),
                ..end.clone()
            }
            .passed_something_over()
        );
        assert!(
            ScanEnd {
                passed_over: Vec::new(),
                ..end.clone()
            }
            .passed_something_over()
        );
        assert!(
            !ScanEnd {
                places_not_scanned: 0,
                not_scanned: Vec::new(),
                passed_over: Vec::new(),
                ..end
            }
            .passed_something_over()
        );
    }

    /// How the scans of a schedule have gone is told to every caller,
    /// under these names, and a schedule from a service that tells
    /// none of it is read as one that was never run.
    #[test]
    fn how_a_schedules_scans_have_gone_travels_under_the_names_the_document_gives() {
        let told = Scheduled {
            id: 2,
            days: Days::Daily,
            at: TimeOfDay::new(3, 0).unwrap(),
            everything: true,
            folders: 0,
            named: None,
            set: None,
            by: None,
            runs: Some(Runs {
                served: "2026-12-24 03:00".to_owned(),
                running: true,
                last: Some(LastRun {
                    started: "2026-12-24T02:03:00Z".to_owned(),
                    ended: Some("2026-12-24T02:40:00Z".to_owned()),
                    how: Some(RunEnd::Finished),
                    not_scanned: 1,
                    nothing_scanned: false,
                }),
                all_scanned: Some("2026-12-23T02:41:00Z".to_owned()),
                rests_until: None,
            }),
        };
        let wire = json!({
            "id": 2, "days": "daily", "at": "03:00", "everything": true,
            "runs": {
                "served": "2026-12-24 03:00",
                "running": true,
                "last": {
                    "started": "2026-12-24T02:03:00Z",
                    "ended": "2026-12-24T02:40:00Z",
                    "how": "finished",
                    "not_scanned": 1
                },
                "all_scanned": "2026-12-23T02:41:00Z"
            }
        });
        assert_eq!(serde_json::to_value(&told).unwrap(), wire);
        assert_eq!(serde_json::from_value::<Scheduled>(wire).unwrap(), told);
        // What is empty is not sent.
        let never = Runs {
            served: "2026-12-24 03:00".to_owned(),
            running: false,
            last: None,
            all_scanned: None,
            rests_until: None,
        };
        assert_eq!(
            serde_json::to_value(&never).unwrap(),
            json!({"served": "2026-12-24 03:00"})
        );
        // A schedule that rests says until when.
        let rests = Runs {
            rests_until: Some("2026-12-31T03:05:00Z".to_owned()),
            ..never.clone()
        };
        let wire = json!({"served": "2026-12-24 03:00", "rests_until": "2026-12-31T03:05:00Z"});
        assert_eq!(serde_json::to_value(&rests).unwrap(), wire);
        assert_eq!(serde_json::from_value::<Runs>(wire).unwrap(), rests);
        let cut_off = LastRun {
            started: "2026-12-24T02:03:00Z".to_owned(),
            ended: None,
            how: None,
            not_scanned: 0,
            nothing_scanned: true,
        };
        assert_eq!(
            serde_json::to_value(&cut_off).unwrap(),
            json!({"started": "2026-12-24T02:03:00Z", "nothing_scanned": true})
        );
        // The words for how one ended, and a word of a later version.
        for (how, word) in [
            (RunEnd::Finished, "finished"),
            (RunEnd::Failed, "failed"),
            (RunEnd::Stopped, "stopped"),
            (RunEnd::GivenUp, "given_up"),
            (RunEnd::WithTheService, "with_the_service"),
        ] {
            assert_eq!(serde_json::to_value(how).unwrap(), json!(word));
            assert_eq!(serde_json::from_value::<RunEnd>(json!(word)).unwrap(), how);
        }
        assert_eq!(
            serde_json::from_value::<RunEnd>(json!("paused")).unwrap(),
            RunEnd::Other
        );
        // A schedule as an older service tells it.
        let old: Scheduled = serde_json::from_value(
            json!({"id": 2, "days": "daily", "at": "03:00", "everything": true}),
        )
        .unwrap();
        assert_eq!(old.runs, None);
    }

    /// A setting that this build does not know is refused as a whole and
    /// not half understood: a caller that asks for more than the service
    /// can do is told so, and nothing is changed.
    #[test]
    fn a_setting_that_is_not_known_is_no_message() {
        for text in [
            r#"{"type":"set","id":1,"setting":{"cloud":true}}"#,
            r#"{"type":"set","id":1,"setting":{"archives":"off"}}"#,
            r#"{"type":"set","id":1,"setting":{"archives":true,"cloud":true}}"#,
            r#"{"type":"set","id":1,"setting":{}}"#,
            r#"{"type":"set","id":1}"#,
            r#"{"type":"changes","id":1,"limit":-1}"#,
        ] {
            assert!(
                serde_json::from_str::<ClientMessage>(text).is_err(),
                "{text:?} was taken for a message"
            );
        }
        // And the settings themselves: a file or an answer with a field
        // that this build does not know is not read as if it were whole.
        assert!(serde_json::from_str::<Settings>(r#"{"archives":true,"cloud":true}"#).is_err());
        assert!(serde_json::from_str::<Settings>(r#"{}"#).is_err());
    }

    /// The same for version 4, the folders that scans leave out.
    #[test]
    fn the_exclusions_travel_under_the_names_the_document_gives() {
        assert_eq!(
            serde_json::to_value(ClientMessage::Exclude {
                id: 8,
                path: "D:\\Games".to_owned()
            })
            .unwrap(),
            json!({"type": "exclude", "id": 8, "path": "D:\\Games"})
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::Include {
                id: 9,
                exclusion: 3
            })
            .unwrap(),
            json!({"type": "include", "id": 9, "exclusion": 3})
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::Exclusions { id: 10 }).unwrap(),
            json!({"type": "exclusions", "id": 10})
        );
        // A request that does not say which folder, or which number, is
        // none.
        for text in [
            r#"{"type":"exclude","id":8}"#,
            r#"{"type":"include","id":9}"#,
            r#"{"type":"include","id":9,"exclusion":"all"}"#,
        ] {
            assert!(
                serde_json::from_str::<ClientMessage>(text).is_err(),
                "{text}"
            );
        }

        // The list lies flat in its message, and what is empty is not
        // sent.
        assert_eq!(
            serde_json::to_value(ServerMessage::Exclusions {
                id: 10,
                exclusions: Exclusions::default(),
            })
            .unwrap(),
            json!({"type": "exclusions", "id": 10, "folders": []})
        );
        let folder = Exclusion {
            id: 3,
            written: "D:\\games".to_owned(),
            place: "D:\\Games".to_owned(),
            at: "2026-12-23T01:00:00Z".to_owned(),
            by: "S-1-5-21-1-2-3-500".to_owned(),
            stands: Stands::LeftOut,
            notes: vec!["every user of this computer can write into it".to_owned()],
        };
        let answer = ServerMessage::Exclusions {
            id: 8,
            exclusions: Exclusions {
                folders: vec![folder.clone()],
                added: Some(3),
                removed: None,
                notes: vec!["a file of the exclusions was put aside".to_owned()],
            },
        };
        let wire = json!({
            "type": "exclusions", "id": 8,
            "folders": [{
                "id": 3, "as": "D:\\games", "place": "D:\\Games",
                "at": "2026-12-23T01:00:00Z", "by": "S-1-5-21-1-2-3-500",
                "stands": "left_out",
                "notes": ["every user of this computer can write into it"]
            }],
            "added": 3,
            "notes": ["a file of the exclusions was put aside"]
        });
        assert_eq!(serde_json::to_value(&answer).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<ServerMessage>(wire).unwrap(),
            answer
        );
        // What was taken back travels as it stood, and an entry without
        // anything to say about it has no notes.
        let taken_back = Exclusions {
            folders: Vec::new(),
            added: None,
            removed: Some(Exclusion {
                stands: Stands::NotThere,
                notes: Vec::new(),
                ..folder
            }),
            notes: Vec::new(),
        };
        let wire = json!({
            "folders": [],
            "removed": {
                "id": 3, "as": "D:\\games", "place": "D:\\Games",
                "at": "2026-12-23T01:00:00Z", "by": "S-1-5-21-1-2-3-500",
                "stands": "not_there"
            }
        });
        assert_eq!(serde_json::to_value(&taken_back).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<Exclusions>(wire).unwrap(),
            taken_back
        );
        // The words for how a folder stands, and a word of a later
        // version.
        for (stands, word) in [
            (Stands::LeftOut, "left_out"),
            (Stands::NotThere, "not_there"),
            (Stands::AnotherFolder, "another_folder"),
            (Stands::NotLookedAt, "not_looked_at"),
        ] {
            assert_eq!(serde_json::to_value(stands).unwrap(), json!(word));
            assert_eq!(
                serde_json::from_value::<Stands>(json!(word)).unwrap(),
                stands
            );
        }
        assert_eq!(
            serde_json::from_value::<Stands>(json!("on_holiday")).unwrap(),
            Stands::Other
        );
        // The fifth list of a report.
        assert_eq!(ReportList::LeftOut.as_str(), "left_out");
        assert_eq!(ReportList::ALL.len(), 5);
        assert_eq!(ReportList::ALL[4], ReportList::LeftOut);
    }

    /// What the messages of version 5 look like on the wire.
    #[test]
    fn the_schedules_travel_under_the_names_the_document_gives() {
        assert_eq!(
            serde_json::to_value(ClientMessage::Schedule {
                id: 11,
                days: Days::Sunday,
                at: TimeOfDay::new(3, 0).unwrap(),
                what: ToScan::Folders(vec!["D:\\Games".to_owned()]),
            })
            .unwrap(),
            json!({
                "type": "schedule", "id": 11, "days": "sunday", "at": "03:00",
                "what": {"folders": ["D:\\Games"]}
            })
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::Schedule {
                id: 11,
                days: Days::Daily,
                at: TimeOfDay::new(23, 5).unwrap(),
                what: ToScan::Everything,
            })
            .unwrap(),
            json!({
                "type": "schedule", "id": 11, "days": "daily", "at": "23:05",
                "what": "everything"
            })
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::Unschedule {
                id: 12,
                schedule: 2
            })
            .unwrap(),
            json!({"type": "unschedule", "id": 12, "schedule": 2})
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::Schedules { id: 13 }).unwrap(),
            json!({"type": "schedules", "id": 13})
        );
        // What is written as a caller writes it is read as that request.
        assert_eq!(
            serde_json::from_str::<ClientMessage>(
                r#"{"type":"schedule","id":1,"days":"monday","at":"00:00","what":"everything"}"#
            )
            .unwrap(),
            ClientMessage::Schedule {
                id: 1,
                days: Days::Monday,
                at: TimeOfDay::new(0, 0).unwrap(),
                what: ToScan::Everything,
            }
        );
        // A request that does not say when, or what, or which number,
        // is none, and neither is one with a time that no clock shows,
        // days that are none, or something to scan that is neither.
        for text in [
            r#"{"type":"schedule","id":1,"days":"daily","what":"everything"}"#,
            r#"{"type":"schedule","id":1,"at":"03:00","what":"everything"}"#,
            r#"{"type":"schedule","id":1,"days":"daily","at":"03:00"}"#,
            r#"{"type":"schedule","id":1,"days":"daily","at":"24:00","what":"everything"}"#,
            r#"{"type":"schedule","id":1,"days":"daily","at":"3:00","what":"everything"}"#,
            r#"{"type":"schedule","id":1,"days":"daily","at":300,"what":"everything"}"#,
            r#"{"type":"schedule","id":1,"days":"Daily","at":"03:00","what":"everything"}"#,
            r#"{"type":"schedule","id":1,"days":"weekdays","at":"03:00","what":"everything"}"#,
            r#"{"type":"schedule","id":1,"days":"daily","at":"03:00","what":"nothing"}"#,
            r#"{"type":"schedule","id":1,"days":"daily","at":"03:00","what":{"folders":"/x"}}"#,
            r#"{"type":"schedule","id":1,"days":"daily","at":"03:00","what":{"files":["/x"]}}"#,
            r#"{"type":"unschedule","id":2}"#,
            r#"{"type":"unschedule","id":2,"schedule":"all"}"#,
            r#"{"type":"unschedule","id":2,"schedule":-1}"#,
        ] {
            assert!(
                serde_json::from_str::<ClientMessage>(text).is_err(),
                "{text}"
            );
        }

        // The schedules lie flat in their message, and what is empty is
        // not sent.
        assert_eq!(
            serde_json::to_value(ServerMessage::Schedules {
                id: 13,
                schedules: Schedules::default(),
            })
            .unwrap(),
            json!({"type": "schedules", "id": 13, "schedules": []})
        );
        // A schedule as a caller is told of it who may know which
        // folders it names, and as one who may not.
        let whole = Scheduled {
            id: 2,
            days: Days::Sunday,
            at: TimeOfDay::new(3, 0).unwrap(),
            everything: false,
            folders: 1,
            named: Some(vec![ScheduledFolder {
                written: "D:\\games".to_owned(),
                place: "D:\\Games".to_owned(),
            }]),
            set: Some("2026-12-24T10:00:00Z".to_owned()),
            by: Some("S-1-5-21-1-2-3-500".to_owned()),
            runs: None,
        };
        let for_a_user = Scheduled {
            named: None,
            set: None,
            by: None,
            ..whole.clone()
        };
        let everything = Scheduled {
            id: 1,
            days: Days::Daily,
            at: TimeOfDay::new(4, 30).unwrap(),
            everything: true,
            folders: 0,
            named: None,
            set: None,
            by: None,
            runs: None,
        };
        let answer = ServerMessage::Schedules {
            id: 11,
            schedules: Schedules {
                schedules: vec![everything.clone(), whole.clone()],
                added: Some(2),
                removed: None,
                notes: vec!["a file of the schedules was put aside".to_owned()],
            },
        };
        let wire = json!({
            "type": "schedules", "id": 11,
            "schedules": [
                {"id": 1, "days": "daily", "at": "04:30", "everything": true},
                {
                    "id": 2, "days": "sunday", "at": "03:00", "everything": false,
                    "folders": 1,
                    "named": [{"as": "D:\\games", "place": "D:\\Games"}],
                    "set": "2026-12-24T10:00:00Z", "by": "S-1-5-21-1-2-3-500"
                }
            ],
            "added": 2,
            "notes": ["a file of the schedules was put aside"]
        });
        assert_eq!(serde_json::to_value(&answer).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<ServerMessage>(wire).unwrap(),
            answer
        );
        let taken_back = Schedules {
            schedules: vec![everything],
            added: None,
            removed: Some(for_a_user.clone()),
            notes: Vec::new(),
        };
        let wire = json!({
            "schedules": [{"id": 1, "days": "daily", "at": "04:30", "everything": true}],
            "removed": {
                "id": 2, "days": "sunday", "at": "03:00", "everything": false, "folders": 1
            }
        });
        assert_eq!(serde_json::to_value(&taken_back).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<Schedules>(wire).unwrap(),
            taken_back
        );
        // What a caller that may not know the folders is told has
        // nothing of them in it, by any name.
        let told = serde_json::to_string(&for_a_user).unwrap();
        assert!(!told.contains("games") && !told.contains("Games"), "{told}");
        assert!(!told.contains("S-1-5") && !told.contains("2026"), "{told}");

        // How many there are, in the status.
        let status = |schedules: Option<u64>| Status {
            service: String::new(),
            engine: String::new(),
            uptime_seconds: 0,
            jobs: Vec::new(),
            scans_finished: 0,
            runs_with: None,
            settings: None,
            exclusions: None,
            exclusions_resting: None,
            exclusions_open: None,
            quarantine_entries: None,
            quarantine_marked: None,
            schedules,
            scheduled: Vec::new(),
            notes: Vec::new(),
            caller: None,
        };
        assert_eq!(
            serde_json::to_value(status(Some(3))).unwrap()["schedules"],
            json!(3)
        );
        // And how the scans of each have gone, by its number, with what
        // a schedule's own entry says of them, flat.
        let with_runs = Status {
            scheduled: vec![ScheduleRuns {
                id: 3,
                runs: Runs {
                    served: "2026-12-24 03:00".to_owned(),
                    running: false,
                    last: None,
                    all_scanned: Some("2026-12-23T02:41:00Z".to_owned()),
                    rests_until: None,
                },
            }],
            ..status(Some(1))
        };
        let wire = serde_json::to_value(&with_runs).unwrap();
        assert_eq!(
            wire["scheduled"],
            json!([{
                "id": 3, "served": "2026-12-24 03:00", "all_scanned": "2026-12-23T02:41:00Z"
            }])
        );
        assert_eq!(serde_json::from_value::<Status>(wire).unwrap(), with_runs);
        assert!(
            serde_json::to_value(status(Some(1)))
                .unwrap()
                .get("scheduled")
                .is_none()
        );
        let of_an_older_service = serde_json::to_value(status(None)).unwrap();
        assert!(of_an_older_service.get("schedules").is_none());
        assert_eq!(
            serde_json::from_value::<Status>(of_an_older_service)
                .unwrap()
                .schedules,
            None
        );
    }

    #[test]
    fn the_end_of_a_scan_says_whether_anything_was_scanned() {
        let end = |files: u64, folders_left_out: u64, files_left_out: u64| ScanEnd {
            files,
            detected: 0,
            milliseconds: 5,
            found: Vec::new(),
            found_more: 0,
            folders_left_out,
            files_left_out,
            list_resting: 0,
            why: None,
            places_not_scanned: 0,
            not_scanned: Vec::new(),
            passed_over: Vec::new(),
            list_taken_out: 0,
        };
        assert!(end(0, 1, 0).nothing_was_scanned());
        assert!(end(0, 0, 2).nothing_was_scanned());
        // A file that was read is a scan, and so is a scan of an empty
        // folder, which left nothing out.
        assert!(!end(1, 1, 0).nothing_was_scanned());
        assert!(!end(0, 0, 0).nothing_was_scanned());
        // An end that an older service wrote says nothing of what was
        // left out, and is read as one that left nothing out.
        let older: ScanEnd =
            serde_json::from_value(json!({"files": 0, "detected": 0, "milliseconds": 5})).unwrap();
        assert_eq!(older, end(0, 0, 0));
        // And nothing is written that is zero.
        assert_eq!(
            serde_json::to_value(end(3, 0, 0)).unwrap(),
            json!({"files": 3, "detected": 0, "milliseconds": 5})
        );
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
            list_resting: 0,
            list_taken_out: 0,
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

    /// What the messages of version 6 look like on the wire.
    #[test]
    fn the_quarantine_travels_under_the_names_the_document_gives() {
        assert_eq!(PROTOCOL, 6);
        assert_eq!(
            serde_json::to_value(ClientMessage::QuarantineAdd {
                id: 13,
                path: "C:\\Users\\me\\x.exe".to_owned(),
                past: Past::default(),
                note: None,
            })
            .unwrap(),
            json!({"type": "quarantine_add", "id": 13, "path": "C:\\Users\\me\\x.exe"})
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::QuarantineAdd {
                id: 13,
                path: "/home/me/x".to_owned(),
                past: Past {
                    system_files: false,
                    boot_drivers: true,
                },
                note: Some("a false alarm".to_owned()),
            })
            .unwrap(),
            json!({
                "type": "quarantine_add", "id": 13, "path": "/home/me/x",
                "past": {"boot_drivers": true}, "note": "a false alarm"
            })
        );
        // A request without the words that came later is read as one
        // that waves a file past nothing.
        assert_eq!(
            serde_json::from_value::<ClientMessage>(
                json!({"type": "quarantine_add", "id": 1, "path": "/x"})
            )
            .unwrap(),
            ClientMessage::QuarantineAdd {
                id: 1,
                path: "/x".to_owned(),
                past: Past::default(),
                note: None,
            }
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::QuarantineList { id: 14 }).unwrap(),
            json!({"type": "quarantine_list", "id": 14})
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::QuarantineInfo {
                id: 15,
                entry: "0123abcd".to_owned(),
            })
            .unwrap(),
            json!({"type": "quarantine_info", "id": 15, "entry": "0123abcd"})
        );

        // Right before a file is removed, its caller is told.
        assert_eq!(
            serde_json::to_value(ServerMessage::QuarantineRemoving { id: 13 }).unwrap(),
            json!({"type": "quarantine_removing", "id": 13})
        );

        // What a user is told of an entry, and what an administrator is.
        let users = Quarantined {
            entry: "0123456789abcdef".to_owned(),
            path: "C:\\Users\\me\\x.exe".to_owned(),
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
        };
        assert_eq!(
            serde_json::to_value(ServerMessage::QuarantineInfo {
                id: 15,
                entry: users.clone(),
            })
            .unwrap(),
            json!({
                "type": "quarantine_info", "id": 15,
                "entry": "0123456789abcdef", "path": "C:\\Users\\me\\x.exe",
                "taken": "2026-12-26T09:00:00Z", "size": 7, "sha256": "ab".repeat(32)
            })
        );
        let administrators = Quarantined {
            cut_off: true,
            other_names: 2,
            asked_by: Some(Identity {
                user: "S-1-5-21-1-2-3-1001".to_owned(),
                administrator: false,
            }),
            place: Some("D:\\real\\x.exe".to_owned()),
            notes: vec!["its file system keeps no access rights".to_owned()],
            ..users.clone()
        };
        assert_eq!(
            serde_json::to_value(ServerMessage::Quarantined {
                id: 13,
                taken: Taken {
                    entry: administrators.clone(),
                    names: vec!["D:\\other\\y.exe".to_owned()],
                },
            })
            .unwrap(),
            json!({
                "type": "quarantined", "id": 13,
                "entry": "0123456789abcdef", "path": "C:\\Users\\me\\x.exe",
                "taken": "2026-12-26T09:00:00Z", "size": 7, "sha256": "ab".repeat(32),
                "cut_off": true, "other_names": 2,
                "asked_by": {"user": "S-1-5-21-1-2-3-1001", "administrator": false},
                "place": "D:\\real\\x.exe",
                "notes": ["its file system keeps no access rights"],
                "names": ["D:\\other\\y.exe"]
            })
        );
        assert_eq!(
            serde_json::to_value(ServerMessage::QuarantinePart {
                id: 14,
                entries: vec![users],
            })
            .unwrap()["type"],
            json!("quarantine_part")
        );
        assert_eq!(
            serde_json::to_value(ServerMessage::QuarantineList {
                id: 14,
                entries: 1,
                notes: Vec::new(),
            })
            .unwrap(),
            json!({"type": "quarantine_list", "id": 14, "entries": 1})
        );
        // And the codes of its refusals.
        for (code, name) in [
            (ErrorCode::NotWithTheseRights, "not_with_these_rights"),
            (ErrorCode::LeftByAGuard, "left_by_a_guard"),
            (ErrorCode::InUse, "in_use"),
            (ErrorCode::OnAnotherComputer, "on_another_computer"),
            (ErrorCode::ReadOnlyMedium, "read_only_medium"),
            (ErrorCode::TooLarge, "too_large"),
            (ErrorCode::NoRoom, "no_room"),
            (ErrorCode::OverALimit, "over_a_limit"),
            (ErrorCode::NotTaken, "not_taken"),
            (ErrorCode::ALinkOnTheWay, "a_link_on_the_way"),
            (ErrorCode::SomethingThere, "something_there"),
            (ErrorCode::NeedsAPlace, "needs_a_place"),
            (ErrorCode::NotPutBack, "not_put_back"),
        ] {
            assert_eq!(code.as_str(), name);
            assert_eq!(serde_json::to_value(code).unwrap(), json!(name));
        }

        // Putting back, with what the request may leave out left out,
        // and removing.
        assert_eq!(
            serde_json::to_value(ClientMessage::QuarantineRestore {
                id: 16,
                entry: "0123abcd".to_owned(),
                to: None,
                overwrite: false,
            })
            .unwrap(),
            json!({"type": "quarantine_restore", "id": 16, "entry": "0123abcd"})
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::QuarantineRestore {
                id: 16,
                entry: "0123abcd".to_owned(),
                to: Some("D:\\elsewhere\\x.exe".to_owned()),
                overwrite: true,
            })
            .unwrap(),
            json!({
                "type": "quarantine_restore", "id": 16, "entry": "0123abcd",
                "to": "D:\\elsewhere\\x.exe", "overwrite": true
            })
        );
        // A request that says nothing of the two asks for neither.
        assert_eq!(
            serde_json::from_value::<ClientMessage>(
                json!({"type": "quarantine_restore", "id": 1, "entry": "ab"})
            )
            .unwrap(),
            ClientMessage::QuarantineRestore {
                id: 1,
                entry: "ab".to_owned(),
                to: None,
                overwrite: false,
            }
        );
        assert_eq!(
            serde_json::to_value(ClientMessage::QuarantineDelete {
                id: 17,
                entry: "4567".to_owned(),
            })
            .unwrap(),
            json!({"type": "quarantine_delete", "id": 17, "entry": "4567"})
        );
        assert_eq!(
            serde_json::to_value(ServerMessage::QuarantineRestored {
                id: 16,
                back: Returned {
                    entry: "0123456789abcdef".to_owned(),
                    path: "D:\\real\\x.exe".to_owned(),
                    replaced: false,
                    notes: Vec::new(),
                },
            })
            .unwrap(),
            json!({
                "type": "quarantine_restored", "id": 16,
                "entry": "0123456789abcdef", "path": "D:\\real\\x.exe"
            })
        );
        assert_eq!(
            serde_json::to_value(ServerMessage::QuarantineRestored {
                id: 16,
                back: Returned {
                    entry: "0123456789abcdef".to_owned(),
                    path: "D:\\real\\x.exe".to_owned(),
                    replaced: true,
                    notes: vec!["its owner could not be set back".to_owned()],
                },
            })
            .unwrap(),
            json!({
                "type": "quarantine_restored", "id": 16,
                "entry": "0123456789abcdef", "path": "D:\\real\\x.exe",
                "replaced": true, "notes": ["its owner could not be set back"]
            })
        );
        assert_eq!(
            serde_json::to_value(ServerMessage::QuarantineDeleted {
                id: 17,
                entry: "0123456789abcdef".to_owned(),
                notes: Vec::new(),
            })
            .unwrap(),
            json!({"type": "quarantine_deleted", "id": 17, "entry": "0123456789abcdef"})
        );
        // The mark of a putting back that was cut off, in an entry.
        let marked = Quarantined {
            back_cut_off: true,
            ..administrators
        };
        assert_eq!(
            serde_json::to_value(&marked).unwrap()["back_cut_off"],
            json!(true)
        );
        // And how many entries there are and how many have a mark, in
        // the status.
        let status = Status {
            service: String::new(),
            engine: String::new(),
            uptime_seconds: 0,
            jobs: Vec::new(),
            scans_finished: 0,
            runs_with: None,
            settings: None,
            exclusions: None,
            exclusions_resting: None,
            exclusions_open: None,
            quarantine_entries: Some(5),
            quarantine_marked: Some(2),
            schedules: None,
            scheduled: Vec::new(),
            notes: Vec::new(),
            caller: None,
        };
        let wire = serde_json::to_value(&status).unwrap();
        assert_eq!(wire["quarantine_entries"], json!(5));
        assert_eq!(wire["quarantine_marked"], json!(2));
        // A service without a quarantine says nothing of either.
        let without = serde_json::to_value(Status {
            quarantine_entries: None,
            quarantine_marked: None,
            ..status
        })
        .unwrap();
        assert!(without.get("quarantine_entries").is_none(), "{without}");
        assert!(without.get("quarantine_marked").is_none(), "{without}");
    }
}
