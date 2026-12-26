//! The requests about the quarantine that the service keeps for the
//! whole computer: taking a file, the list, and one entry.
//!
//! What a request may do is in [`quarantine`](crate::quarantine), with
//! the rule that it follows. This is the order of a taking:
//!
//! 1. The path is checked as text, and opened with the caller's own
//!    rights, once, for reading and for deleting. The system's side
//!    takes the rights on for each opening and lays them down after
//!    it, on every way out.
//! 2. What is open is asked where the file really is and how many
//!    names it has.
//! 3. The guards look at what is open.
//! 4. Room is held in the store, and the file is copied into it with
//!    the record of who asked. The entry and its record are on the
//!    disk, under their names, before the next step, and if the disk
//!    does not take that, the file is not asked to go.
//! 5. The caller is told that the file goes now. A caller that has
//!    gone away does not take that message, and keeps its file: the
//!    entry is taken out of the store again.
//! 6. The file is removed through what is held. If it does not go, the
//!    entry is taken out of the store again, and the file is where it
//!    was.
//!
//! From the opening on, nothing is asked by a name. And the store is
//! touched only while no caller's rights are on: the copy reads through
//! what is held, with the service's own.

use std::io::{Seek, SeekFrom};

use warden_ipc::{Past, Quarantined, Taken};
use warden_quarantine::{Handed, QuarantineError, Reason};

use super::{
    By, Change, ErrorCode, Gone, Identity, LOGGED_CHARS, Line, PART_BYTES, Path, PathBuf, Read,
    Reading, Rights, SAID_CHARS, Server, ServerMessage, Timeouts, Value, Write, as_a_record_line,
    json, not_through, now, printable,
};
use crate::quarantine::guards::Verdict;
use crate::quarantine::{self, NoEntry, NotHeld, Removed, Store};
use crate::request;
use std::sync::Arc;

/// The file with the record of what users' requests changed in the
/// quarantine, in the folder of the state: one line of JSON for each
/// change, the newest last, as the record of who changed what has
/// them.
///
/// It is a record of its own because users write into it, a line for
/// each file that one of them has taken. In the record of who changed
/// what, which is cut at a size, a few thousand such lines would push
/// out every line about an administrator.
pub const QUARANTINE_USERS_FILE: &str = "quarantine-users.jsonl";

/// Most characters of what a person said about why a file is taken.
const NOTE_CHARS: usize = 500;

impl Server {
    /// Whether `who` administers the quarantine: may see every entry,
    /// and is held to the limits of an administrator's request. At a
    /// service for all users of a computer that takes an
    /// administrator's rights. At a service in a terminal every caller
    /// is its owner.
    pub(super) fn administers_the_quarantine(&self, who: &Identity) -> bool {
        self.may_change(who)
    }

    /// The store, for as long as this request takes, or the refusal of
    /// a service that has none.
    pub(super) fn store<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
    ) -> Result<Option<Arc<Store>>, Gone> {
        if let Some(store) = self.the_store() {
            return Ok(Some(store));
        }
        let why = if let Some(why) = &self.store_closed {
            format!("the quarantine could not be opened when the service started: {why}")
        } else if self.is_stopping() {
            "the service is stopping, and its quarantine takes and tells nothing more".to_owned()
        } else {
            "this service keeps no state, and so no quarantine: it was started without a \
             folder for that"
                .to_owned()
        };
        caller.refuse(id, ErrorCode::Unavailable, &why)?;
        Ok(None)
    }

    /// Writes a change to the quarantine into the record that is the
    /// caller's kind's: the record of who changed what for a caller
    /// that administers, and the users' own otherwise.
    pub(super) fn record_in_the_quarantine(&self, change: &Change, administers: bool) {
        if administers {
            self.kept().write(change, &self.log);
            return;
        }
        let Some(record) = &self.users_record else {
            return;
        };
        match as_a_record_line(change)
            .and_then(|line| record.entry(&line).map_err(|error| error.to_string()))
        {
            Ok(entered) => not_through(&entered, &self.log),
            Err(error) => (self.log)(&printable(
                &format!(
                    "a line could not be written to the record of what users changed in the \
                     quarantine ({error}): {}",
                    serde_json::to_string(change).unwrap_or_default()
                ),
                SAID_CHARS,
            )),
        }
    }

    /// Takes a file into the quarantine, for a caller.
    // One request from its check to its answer: the steps share what
    // is held, and the order is the point.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(super) fn quarantine_add<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        path: &str,
        past: Past,
        note: Option<String>,
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        let Some(store) = self.store(caller, id)? else {
            return Ok(());
        };
        let shown = printable(path, LOGGED_CHARS);
        let cannot = |why: &str| format!("\"{shown}\" was not taken: {why}");
        // The path is the caller's, and is opened as the caller: a
        // drive letter means what it means to that user, and nothing is
        // opened that the caller could not open.
        let rights: Option<Arc<dyn Rights>> = match reading {
            Reading::AsItself => None,
            Reading::As(rights) => Some(Arc::clone(rights)),
            Reading::Refused(code, _) => {
                return caller.refuse(
                    id,
                    *code,
                    "the service opens the file with the caller's own rights, and this caller's \
                     are not to be had; nothing was opened with the service's rights instead",
                );
            }
        };
        let file = match request::file(path) {
            Ok(file) => file,
            Err(why) => return caller.refuse(id, ErrorCode::BadRequest, &why),
        };
        if note
            .as_deref()
            .is_some_and(|note| note.chars().count() > NOTE_CHARS)
        {
            return caller.refuse(
                id,
                ErrorCode::BadRequest,
                &cannot(&format!(
                    "what is said about why has more than {NOTE_CHARS} characters"
                )),
            );
        }
        let note = note.map(|note| printable(&note, NOTE_CHARS));
        // In the form in which every name is taken as it is written.
        let exact = match warden_path::exact(&file) {
            Ok(exact) => exact,
            Err(error) => {
                return caller.refuse(id, ErrorCode::BadRequest, &cannot(&error.to_string()));
            }
        };
        let administers = self.administers_the_quarantine(who);

        // 1. The opening, as the caller.
        let held = match self.takes.open(&exact, rights) {
            Ok(held) => held,
            Err(not_held) => {
                let (code, why) = why_not_held(not_held);
                return caller.refuse(id, code, &cannot(&why));
            }
        };

        // 2. Where it really is, asked of what is open.
        let not_told = |what: &str, error: &std::io::Error| {
            cannot(&format!(
                "the system did not say {what} ({error}), and a file is not taken that could \
                 not be put back"
            ))
        };
        let place = match self.system.place_of(held.file()) {
            Ok(place) => place,
            Err(error) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotTaken,
                    &not_told("where it really is", &error),
                );
            }
        };
        let names = match self.system.names_of(held.file()) {
            Ok(names) => names,
            Err(error) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotTaken,
                    &not_told("how many names it has", &error),
                );
            }
        };
        let written = self.system.written(&place);

        // 3. The guards, at what is open.
        let mut looked_at = None;
        for guard in &self.guards {
            let which = guard.which();
            if which.is_waved(past) {
                continue;
            }
            match guard.look_at(held.file(), Path::new(&written)) {
                Verdict::Take { sha256 } => looked_at = looked_at.or(sha256),
                Verdict::Leave(why) => {
                    return caller.refuse(
                        id,
                        ErrorCode::LeftByAGuard,
                        &format!(
                            "\"{shown}\" was left where it is: {}; {} takes it all the same",
                            printable(&why, SAID_CHARS),
                            which.word()
                        ),
                    );
                }
            }
        }

        // 4. What is kept with it, the room, and the copy.
        let (kept, mut notes) = match held.kept_with() {
            Ok(kept) => kept,
            // Another program holds a part of it, and that is not
            // waited for: in use, like a file that is held as a whole.
            Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy => {
                return caller.refuse(
                    id,
                    ErrorCode::InUse,
                    &cannot(&format!(
                        "another program holds a part of it so that it cannot be read to be \
                         taken ({error})"
                    )),
                );
            }
            Err(error) => {
                return caller.refuse(id, ErrorCode::NotTaken, &not_told("what it is", &error));
            }
        };
        let size = match held.file().metadata() {
            Ok(about) => about.len(),
            Err(error) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotTaken,
                    &not_told("how large it is", &error),
                );
            }
        };
        let reserved = match store.reserve(who, administers, size) {
            Ok(reserved) => reserved,
            Err(refusal) => return caller.refuse(id, refusal.code, &cannot(&refusal.why)),
        };
        let other_names = names.saturating_sub(1);
        // Which names, for a caller that may know: asked while the file
        // is held, because afterwards there is nothing to ask.
        let mut named_others = Vec::new();
        if other_names > 0 && administers {
            match held.other_names() {
                Ok(others) => named_others = others,
                Err(error) => notes.push(format!(
                    "which other names lead to the content could not be told ({error})"
                )),
            }
        }
        let asked = quarantine::Asked {
            layout: quarantine::ASKED_LAYOUT,
            user: who.user.clone(),
            administrator: who.administrator,
            administers,
            named: file.to_string_lossy().into_owned(),
            place,
            written: written.clone(),
            other_names,
            notes: notes.clone(),
        };
        let record = match serde_json::to_vec(&asked) {
            Ok(record) => record,
            Err(error) => {
                return caller.refuse(id, ErrorCode::Internal, &cannot(&error.to_string()));
            }
        };
        // The guards may have read through what is held: the copy
        // begins at the beginning.
        let mut content = held.file();
        if let Err(error) = content.seek(SeekFrom::Start(0)) {
            return caller.refuse(
                id,
                ErrorCode::NotTaken,
                &cannot(&format!(
                    "it could not be read from its beginning ({error})"
                )),
            );
        }
        let mut how_it_went = None;
        let mut a_program_keeps_it = false;
        let mut the_caller_is_gone = false;
        let taken = store.take(
            reserved,
            Handed {
                content: &mut content,
                path: PathBuf::from(&written),
                times: kept.times,
                unix: kept.unix,
                windows: kept.windows,
                reason: Reason {
                    detections: Vec::new(),
                    note,
                },
                looked_at,
                at_most: Some(store.limits().one_file_bytes),
                records: vec![(quarantine::ASKED.to_owned(), record)],
            },
            // 5. and 6. The caller is told, and the file is removed
            //    through what is held: the entry and its record are on
            //    the disk when this is called.
            &mut |_| {
                // First the caller is told that the file goes now. A
                // caller that has gone away does not take that, and
                // then the file stays: somebody who ended the command
                // while a large file was copied has not asked for
                // anything any more, and could not get the file back
                // without an administrator. Whoever leaves after this
                // message has a file that is taken.
                if caller
                    .say(&ServerMessage::QuarantineRemoving { id })
                    .is_err()
                {
                    the_caller_is_gone = true;
                    return Err("whoever asked for it has gone away".to_owned());
                }
                match held.remove() {
                    Ok(how) => {
                        how_it_went = Some(how);
                        Ok(())
                    }
                    Err(not_gone) => {
                        a_program_keeps_it = not_gone.in_use;
                        Err(not_gone.why)
                    }
                }
            },
        );
        // What is held is let go: where the removal waits for that, the
        // file is gone from here on.
        drop(held);
        let entry = match taken {
            Ok(entry) => entry,
            // Nobody is there to be answered. The copy is out of the
            // store again, and the file was not touched.
            Err(QuarantineError::NotRemoved { .. }) if the_caller_is_gone => {
                (self.log)(&printable(
                    &format!(
                        "quarantine: {} asked for \"{shown}\" and went away before it was \
                         removed; it is where it was, and nothing of it is in the quarantine",
                        who.user
                    ),
                    SAID_CHARS,
                ));
                return Err(Gone);
            }
            Err(QuarantineError::NotRemoved { why, .. }) => {
                let code = if a_program_keeps_it {
                    ErrorCode::InUse
                } else {
                    ErrorCode::NotTaken
                };
                return caller.refuse(
                    id,
                    code,
                    &cannot(&format!(
                        "it could not be removed from its place: {}",
                        printable(&why, SAID_CHARS)
                    )),
                );
            }
            Err(QuarantineError::TooLarge { limit, .. }) => {
                return caller.refuse(
                    id,
                    ErrorCode::TooLarge,
                    &cannot(&format!(
                        "it has more than the {limit} bytes of the largest file that is taken"
                    )),
                );
            }
            Err(QuarantineError::Changed { .. }) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotTaken,
                    &cannot("its content is not the one that the guards looked at"),
                );
            }
            Err(error) => {
                let said = printable(
                    &format!("the quarantine could not take \"{shown}\": {error}"),
                    SAID_CHARS,
                );
                (self.log)(&said);
                return caller.refuse(id, ErrorCode::Unavailable, &said);
            }
        };
        if let Some(Removed::WhenLetGo(what)) = how_it_went {
            notes.push(what);
        }

        // It is taken. From here on nothing is refused: the log and the
        // record say what was done, and the caller is told.
        let info = &entry.info;
        (self.log)(&printable(
            &format!(
                "quarantine: {} took \"{}\" as {}{}",
                who.user,
                written,
                info.id,
                match other_names {
                    0 => String::new(),
                    1 => "; 1 other name leads to its content still".to_owned(),
                    more => format!("; {more} other names lead to its content still"),
                }
            ),
            SAID_CHARS,
        ));
        let change = Change {
            at: now(),
            by: By::User,
            who: who.user.clone(),
            what: "quarantine.added".to_owned(),
            from: Value::Null,
            to: json!({
                "entry": info.id,
                "as": shown,
                "place": printable(&written, LOGGED_CHARS),
                "size": info.size,
                "sha256": info.sha256,
            }),
            reason: None,
        };
        self.record_in_the_quarantine(&change, administers);
        let mut told = quarantine::as_told(
            info.clone(),
            Some(&asked),
            &quarantine::Marks::default(),
            administers,
        );
        told.notes = notes;
        caller.say(&ServerMessage::Quarantined {
            id,
            taken: Taken {
                entry: told,
                names: named_others,
            },
        })
    }

    /// Tells a caller of the entries that are the caller's to know of.
    pub(super) fn quarantine_list<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        who: &Identity,
    ) -> Result<(), Gone> {
        let Some(store) = self.store(caller, id)? else {
            return Ok(());
        };
        let (entries, notes) = store.entries(who, self.administers_the_quarantine(who));
        let count = entries.len() as u64;
        // In parts, as a report goes: a part is closed before it grows
        // beyond its size, unless it holds one entry that is larger.
        let mut part: Vec<Quarantined> = Vec::new();
        let mut bytes = 0usize;
        for entry in entries {
            let size = serde_json::to_vec(&entry).map_or(0, |written| written.len());
            if !part.is_empty() && bytes + size > PART_BYTES {
                caller.say(&ServerMessage::QuarantinePart {
                    id,
                    entries: std::mem::take(&mut part),
                })?;
                bytes = 0;
            }
            bytes += size;
            part.push(entry);
        }
        if !part.is_empty() {
            caller.say(&ServerMessage::QuarantinePart { id, entries: part })?;
        }
        caller.say(&ServerMessage::QuarantineList {
            id,
            entries: count,
            notes,
        })
    }

    /// Tells a caller of one entry, if it is the caller's to know of.
    ///
    /// An entry with a mark gets its answer cheaply here, for a caller
    /// that administers the quarantine: the service looks at the
    /// place that the mark names, with that caller's rights and
    /// changing nothing, and says what is there. Nobody else is told:
    /// where a file really was, and where one was being put back to,
    /// are not every caller's to know.
    pub(super) fn quarantine_info<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        entry: &str,
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        let Some(store) = self.store(caller, id)? else {
            return Ok(());
        };
        let named = printable(entry, 64);
        let administers = self.administers_the_quarantine(who);
        match store.entry(who, administers, entry) {
            Ok(mut entry) => {
                if administers
                    && (entry.cut_off || entry.back_cut_off)
                    && let Ok(about) = store.about(&entry.entry)
                {
                    entry.notes.extend(self.looked_at(&about, reading));
                }
                caller.say(&ServerMessage::QuarantineInfo { id, entry })
            }
            // An entry that is somebody else's is, for this caller, an
            // entry that is not there: the same words and the same
            // code.
            Err(NoEntry::NotFound) => caller.refuse(
                id,
                ErrorCode::NotFound,
                &format!("there is no quarantine entry {named}"),
            ),
            Err(NoEntry::Ambiguous(count)) => caller.refuse(
                id,
                ErrorCode::BadRequest,
                &format!(
                    "{count} quarantine entries start with {named}; give more of the identifier"
                ),
            ),
            Err(NoEntry::Unreadable(why)) => caller.refuse(
                id,
                ErrorCode::Unavailable,
                &printable(
                    &format!("the quarantine entry {named} cannot be read: {why}"),
                    SAID_CHARS,
                ),
            ),
            // An entry that is leaving is still one to be told of: a
            // look holds nothing, and is not told this.
            Err(NoEntry::Leaving) => caller.refuse(
                id,
                ErrorCode::Internal,
                &format!("the quarantine entry {named} could not be looked at"),
            ),
        }
    }
}

/// Why nothing is held, as a code and words for the caller.
fn why_not_held(not_held: NotHeld) -> (ErrorCode, String) {
    match not_held {
        NotHeld::NotThere => (ErrorCode::NotFound, "nothing is there".to_owned()),
        NotHeld::Link => (
            ErrorCode::NotFound,
            "it is a link, and a link is not gone through: name the file itself".to_owned(),
        ),
        NotHeld::Other(what) => (
            ErrorCode::NotFound,
            format!("it is {what}, and only a file can be taken"),
        ),
        NotHeld::NotAllowed(error) => (
            ErrorCode::NotWithTheseRights,
            format!(
                "the system does not let this caller open it for reading and for deleting \
                 ({error}), and the service opens it with the caller's own rights and no \
                 others: a file that the caller could not delete is not taken for the caller"
            ),
        ),
        NotHeld::InUse(error) => (
            ErrorCode::InUse,
            format!("another program holds it so that it cannot be opened to be taken ({error})"),
        ),
        NotHeld::ReadOnlyMedium => (
            ErrorCode::ReadOnlyMedium,
            "it lies on a medium that can only be read, so it cannot be removed from there"
                .to_owned(),
        ),
        NotHeld::OnAnotherComputer => (
            ErrorCode::OnAnotherComputer,
            "it is on another computer, and the service takes the files of this one".to_owned(),
        ),
        NotHeld::Elsewhere => (
            ErrorCode::NotTaken,
            "its content is not on this disk: a cloud service keeps it, and taking the file \
             would fetch it"
                .to_owned(),
        ),
        NotHeld::Rights(error) => (
            ErrorCode::NotAllowed,
            format!(
                "the caller's rights could not be taken on ({error}), and nothing is opened \
                 with the service's own instead"
            ),
        ),
        NotHeld::Failed(error) => (
            ErrorCode::NotTaken,
            format!("it could not be opened to be taken: {error}"),
        ),
    }
}
