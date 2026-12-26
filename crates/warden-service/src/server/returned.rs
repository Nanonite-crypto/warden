//! The requests that take an entry out of the quarantine again:
//! putting its file back, and removing the entry for good. And the
//! look that an administrator gets at the place of an entry whose
//! taking or putting back was cut off.
//!
//! Both requests are for a caller that administers the quarantine,
//! whoever asked for the entry. A caller that does not is told that,
//! in the same words whatever it named, before any entry is looked up:
//! the answer says nothing about what is in the store.
//!
//! This is the order of a putting back:
//!
//! 1. The words of the request are checked as text. The entry is found
//!    and held, so that no second request begins on it meanwhile.
//! 2. Where to: the path that the request names, whose folder is
//!    opened by that path with the caller's rights and asked where it
//!    really is; or the place that the entry's record has, volume and
//!    names. The record is used only if it is of the layout that this
//!    program writes, and only if it says the same place as the
//!    entry's own record, which lies under the entry's digest as the
//!    service's record does not.
//! 3. What an earlier putting back that was cut off left behind is
//!    removed, where the mark says it lies and nowhere else. The mark
//!    is read by itself, apart from everything else that the store
//!    has about the entry, here and for a removal, which takes what
//!    was left with it: an entry file that cannot be used is removed
//!    too, and its mark is as good as any. The mark goes with the
//!    entry. So one that cannot be read is said in a note at that
//!    moment: what a cut left has its content, and nobody would be
//!    told of it again. And whenever a mark goes while something may
//!    still lie where it said, not looked for or not removed, the
//!    service's log keeps what the answer said.
//! 4. The folder is opened from the top of its volume down, each
//!    folder from the one above, no link gone through, every opening
//!    with the caller's rights on. A link where a folder should be is
//!    refused and named.
//! 5. The open folder is asked where it is, and what has the file's
//!    name in it. Something there: refused, unless it is a file and
//!    the request says to replace it.
//! 6. The file is made in the open folder under a name of the moment,
//!    written, dressed, named and sealed: see
//!    [`back`](crate::quarantine::back). Then the entry goes.
//!
//! A file that was made for a putting back and thrown away again can
//! fail to go. It lies in the caller's folder then, under a name of
//! the quarantine's making, emptied where that worked, and no record
//! in the store names it. The answer names it, whatever else the
//! answer is about, and the service's log has a line of it.
//!
//! The store is touched only while no caller's rights are on, as in a
//! taking.

use std::sync::Arc;

use warden_ipc::Returned;
use warden_quarantine::{BackTo, PutBackCutOff, QuarantineError};

use super::{
    By, Change, ErrorCode, Gone, Identity, LOGGED_CHARS, Line, Place, Read, Reading, Rights,
    SAID_CHARS, Server, ServerMessage, Timeouts, Value, Write, json, now, printable,
};
use crate::quarantine::back::{BackAt, IntoTheFolder};
use crate::quarantine::{ASKED_LAYOUT, About, At, BackMark, Leaving, NoEntry, NoWay, Store};
use crate::request;

/// Most characters of one name of a folder or a file in an answer.
const NAME_CHARS: usize = 100;

impl Server {
    /// The caller's rights for a request that opens something outside
    /// the store, or the refusal of a caller whose rights are not to
    /// be had. `to_do` says what the service does with them, after
    /// "the service".
    fn rights_of<S: Read + Write + Timeouts>(
        caller: &mut Line<S>,
        id: u64,
        reading: &Reading,
        to_do: &str,
    ) -> Result<Option<Option<Arc<dyn Rights>>>, Gone> {
        match reading {
            Reading::AsItself => Ok(Some(None)),
            Reading::As(rights) => Ok(Some(Some(Arc::clone(rights)))),
            Reading::Refused(code, _) => {
                caller.refuse(
                    id,
                    *code,
                    &format!(
                        "the service {to_do} with the caller's own rights, and this caller's \
                         are not to be had; nothing was done with the service's rights instead"
                    ),
                )?;
                Ok(None)
            }
        }
    }

    /// Holds the entry that a request names, to be put back or
    /// removed, or tells the caller why not.
    fn held_to_leave<'a, S: Read + Write + Timeouts>(
        store: &'a Store,
        caller: &mut Line<S>,
        id: u64,
        entry: &str,
    ) -> Result<Option<Leaving<'a>>, Gone> {
        let named = printable(entry, 64);
        match store.leaving(entry) {
            Ok(leaving) => Ok(Some(leaving)),
            Err(NoEntry::NotFound) => {
                caller.refuse(
                    id,
                    ErrorCode::NotFound,
                    &format!("there is no quarantine entry {named}"),
                )?;
                Ok(None)
            }
            Err(NoEntry::Ambiguous(count)) => {
                caller.refuse(
                    id,
                    ErrorCode::BadRequest,
                    &format!(
                        "{count} quarantine entries start with {named}; give more of the \
                         identifier"
                    ),
                )?;
                Ok(None)
            }
            Err(NoEntry::Leaving) => {
                caller.refuse(
                    id,
                    ErrorCode::Busy,
                    &format!(
                        "another request is putting the quarantine entry {named} back or \
                         removing it at this moment"
                    ),
                )?;
                Ok(None)
            }
            Err(NoEntry::Unreadable(why)) => {
                caller.refuse(
                    id,
                    ErrorCode::Unavailable,
                    &printable(
                        &format!("the quarantine entry {named} cannot be read: {why}"),
                        SAID_CHARS,
                    ),
                )?;
                Ok(None)
            }
        }
    }

    /// Puts the file of an entry back, for a caller.
    // One request from its check to its answer: the steps share what
    // is held, and the order is the point.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(super) fn quarantine_restore<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        entry: &str,
        to: Option<&str>,
        overwrite: bool,
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        // Before anything is looked up: what a caller without the
        // rights is told is the same whatever it named.
        if !self.administers_the_quarantine(who) {
            return caller.refuse(
                id,
                ErrorCode::NeedsAdministrator,
                "putting a file back from the quarantine takes an administrator's rights, and \
                 this caller has none; nothing was looked up",
            );
        }
        let Some(store) = self.store(caller, id)? else {
            return Ok(());
        };
        let Some(rights) = Self::rights_of(caller, id, reading, "puts a file back")? else {
            return Ok(());
        };

        // 1. The words of the request, and the entry.
        let to = match to.map(request::back).transpose() {
            Ok(to) => to,
            Err(why) => return caller.refuse(id, ErrorCode::BadRequest, &why),
        };
        let Some(leaving) = Self::held_to_leave(&store, caller, id, entry)? else {
            return Ok(());
        };
        let entry = leaving.id().to_owned();
        let cannot = |why: &str| {
            printable(
                &format!("the quarantine entry {entry} was not put back: {why}"),
                SAID_CHARS,
            )
        };
        let about = match store.about(&entry) {
            Ok(about) => about,
            // An entry file that cannot be used, or one that went bad
            // since the service started.
            Err(why) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotPutBack,
                    &cannot(&format!(
                        "it cannot be used ({why}), so nothing can be put back from it; it \
                         can be removed"
                    )),
                );
            }
        };
        // A record of a layout that this program does not know may ask
        // for more than this program does on the way back. Whoever
        // wrote it puts it back.
        if let Some(layout) = about.later_layout {
            return caller.refuse(
                id,
                ErrorCode::NotPutBack,
                &cannot(&format!(
                    "its record of who asked is of layout {layout}, and this service knows \
                     layout {ASKED_LAYOUT}: a later Warden took the file, and puts it back"
                )),
            );
        }

        // 2. Where to: the folder, as the system names it, and the
        //    name in it.
        let (folder, name) = match &to {
            Some(path) => {
                // In the form in which every name is taken as it is
                // written.
                let exact = match warden_path::exact(path) {
                    Ok(exact) => exact,
                    Err(error) => {
                        return caller.refuse(
                            id,
                            ErrorCode::BadRequest,
                            &cannot(&error.to_string()),
                        );
                    }
                };
                // The request was text, so its last name is text, and
                // the check above has seen that it has one in a
                // folder.
                let (Some(parent), Some(name)) = (
                    exact.parent(),
                    exact.file_name().and_then(|name| name.to_str()),
                ) else {
                    return caller.refuse(
                        id,
                        ErrorCode::BadRequest,
                        &cannot("the path names no file in a folder"),
                    );
                };
                let asked_for = path.parent().map_or_else(String::new, |parent| {
                    printable(&parent.to_string_lossy(), LOGGED_CHARS)
                });
                match self.returns.folder_of(parent, rights.clone()) {
                    Ok(folder) => (folder, name.to_owned()),
                    Err(no_way) => {
                        let (code, why) = why_no_way(no_way, &asked_for);
                        return caller.refuse(id, code, &cannot(&why));
                    }
                }
            }
            None => {
                let asked = match &about.asked {
                    Ok(asked) => asked,
                    Err(why) => {
                        return caller.refuse(
                            id,
                            ErrorCode::NeedsAPlace,
                            &cannot(&format!(
                                "{why}, so where its file really was is not known; --to names \
                                 a place"
                            )),
                        );
                    }
                };
                // The service's record lies beside the entry, and is
                // not under the entry's digest. The entry's own record
                // is, and the two said the same place when they were
                // made.
                if asked.written != about.info.original_path {
                    return caller.refuse(
                        id,
                        ErrorCode::NeedsAPlace,
                        &cannot(
                            "the record of where its file really was does not say what the \
                             entry itself says, so the place is not gone by; --to names a place",
                        ),
                    );
                }
                let Some((name, above)) = asked.place.names.split_last() else {
                    return caller.refuse(
                        id,
                        ErrorCode::NeedsAPlace,
                        &cannot(
                            "its record names no file in a folder as the place; --to names one",
                        ),
                    );
                };
                (
                    Place {
                        volume: asked.place.volume.clone(),
                        names: above.to_vec(),
                    },
                    name.clone(),
                )
            }
        };
        let folder_written = self.system.written(&folder);
        let folder_shown = printable(&folder_written, LOGGED_CHARS);
        let target = Place {
            volume: folder.volume.clone(),
            names: folder
                .names
                .iter()
                .cloned()
                .chain(std::iter::once(name.clone()))
                .collect(),
        };
        let target_written = self.system.written(&target);
        let target_shown = printable(&target_written, LOGGED_CHARS);

        // 3. What an earlier putting back left behind. Its mark is
        //    read by itself: it goes with the entry when the file is
        //    back, and one that cannot be read is said then.
        let mut notes = Vec::new();
        // What is said of a file that may still lie there afterwards:
        // for the log, if the mark goes.
        let mut may_still_lie = Vec::new();
        match store.back_mark(&entry) {
            BackMark::None => {}
            BackMark::Says(mark) => {
                let (said, still) = self.clear_what_was_left(&mark, rights.clone());
                if still {
                    may_still_lie.clone_from(&said);
                }
                notes.extend(said);
            }
            BackMark::Unreadable(why) => {
                may_still_lie.push(mark_not_read(&why));
                notes.push(mark_not_read(&why));
            }
        }

        // 4. The way to the folder, as the caller.
        let held = match self.returns.open(&folder, rights) {
            Ok(held) => held,
            Err(no_way) => {
                let (code, why) = why_no_way(no_way, &folder_shown);
                // A link where a folder was is what somebody does who
                // wants a file planted: the log has it, with who was
                // asked for what, whatever the caller makes of the
                // answer.
                if code == ErrorCode::ALinkOnTheWay {
                    (self.log)(&printable(
                        &format!(
                            "quarantine: {} asked to have the file of entry {entry} put back, \
                             and it was not: {why}",
                            who.user
                        ),
                        SAID_CHARS,
                    ));
                }
                return caller.refuse(id, code, &cannot(&why));
            }
        };

        // 5. Where the open folder is, and what has the name in it.
        match held.place() {
            Ok(place) if place == folder => {}
            Ok(place) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotPutBack,
                    &cannot(&format!(
                        "the folder that was opened for it is at \"{}\" and not at \
                         \"{folder_shown}\": it was moved while it was being opened",
                        printable(&self.system.written(&place), LOGGED_CHARS)
                    )),
                );
            }
            Err(error) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotPutBack,
                    &cannot(&format!(
                        "the system did not say where the folder that was opened for it is \
                         ({error})"
                    )),
                );
            }
        }
        let replace = match held.at(&name) {
            Ok(At::Nothing) => false,
            Ok(At::File(_)) if overwrite => true,
            Ok(At::File(_)) => {
                return caller.refuse(
                    id,
                    ErrorCode::SomethingThere,
                    &cannot(&format!(
                        "a file is at \"{target_shown}\" already; --overwrite puts this one \
                         in its place, and --to names another place"
                    )),
                );
            }
            Ok(At::Other(what)) => {
                return caller.refuse(
                    id,
                    ErrorCode::SomethingThere,
                    &cannot(&format!(
                        "there is {what} at \"{target_shown}\", and a file is never put in \
                         the place of one; --to names another place"
                    )),
                );
            }
            Err(error) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotPutBack,
                    &cannot(&format!(
                        "what is at \"{target_shown}\" could not be looked at ({error})"
                    )),
                );
            }
        };

        // 6. Made, written, dressed, named and sealed; then the entry
        //    goes.
        let moment = match warden_quarantine::name_of_the_moment() {
            Ok(moment) => moment,
            Err(error) => {
                return caller.refuse(
                    id,
                    ErrorCode::Internal,
                    &cannot(&format!(
                        "the system gave no name for the file while it is written ({error})"
                    )),
                );
            }
        };
        let kept = BackAt::written(&folder, &name);
        let mut put = IntoTheFolder::new(held.as_ref(), &folder_shown, &moment, &name, replace);
        let back = store.put_back(
            leaving,
            &BackTo {
                path: &target_written,
                moment: &moment,
                place: &kept,
            },
            &mut put,
        );
        let (refusal, replaced) = (put.refusal(), put.replaced());
        let left = put.left().map(str::to_owned);
        // What was made and the folders of the way are let go, before
        // anybody is answered: a caller that is told of a file opens
        // it.
        drop(put);
        drop(held);
        // A file that was thrown away and did not go lies in somebody's
        // folder under a name of the quarantine's making, and nothing
        // in the store remembers it. Whoever asked is told on every
        // way out, and the log has it, because an answer can be read
        // by nobody.
        if let Some(left) = &left {
            (self.log)(&printable(
                &format!(
                    "quarantine: {} asked to have the file of entry {entry} put back, and it \
                     was not{left}",
                    who.user
                ),
                SAID_CHARS,
            ));
        }
        let left = left.unwrap_or_default();
        let back = match back {
            Ok(back) => back,
            // What the hand says of a file that it could not name has
            // the clause in it already.
            Err(QuarantineError::NotPutBack { why, .. }) => {
                return caller.refuse(id, refusal.unwrap_or(ErrorCode::NotPutBack), &cannot(&why));
            }
            // The file is there, and the entry too: both are said, and
            // both are written down.
            Err(QuarantineError::BackAndKept { why, .. }) => {
                let said = printable(
                    &format!(
                        "the file of the quarantine entry {entry} is back at \
                         \"{target_shown}\", but that could not be written through to its \
                         disk ({why}), so the entry was kept; it can be removed once the file \
                         is seen to be there"
                    ),
                    SAID_CHARS,
                );
                (self.log)(&format!("quarantine: {}: {said}", who.user));
                self.record_in_the_quarantine(
                    &Change {
                        at: now(),
                        by: By::User,
                        who: who.user.clone(),
                        what: "quarantine.restored".to_owned(),
                        from: json!({ "entry": entry }),
                        to: json!({
                            "place": target_shown,
                            "replaced": replaced,
                            "entry_kept": true,
                        }),
                        reason: None,
                    },
                    true,
                );
                return caller.refuse(id, ErrorCode::NotPutBack, &said);
            }
            Err(QuarantineError::Damaged { problem, .. }) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotPutBack,
                    &cannot(&format!(
                        "its content is not what its record says ({problem}), and a file \
                         whose content cannot be checked is not put back; the entry can be \
                         removed{left}"
                    )),
                );
            }
            Err(QuarantineError::Io { context, source }) => {
                return caller.refuse(
                    id,
                    ErrorCode::NotPutBack,
                    &cannot(&format!("{context}: {source}{left}")),
                );
            }
            Err(error) => {
                let said = printable(
                    &format!("the quarantine could not put entry {entry} back: {error}{left}"),
                    SAID_CHARS,
                );
                (self.log)(&said);
                return caller.refuse(id, ErrorCode::Unavailable, &said);
            }
        };
        notes.extend(back.notes);

        // It is back. From here on nothing is refused: the log and the
        // record say what was done, and the caller is told.
        let info = &back.info;
        (self.log)(&printable(
            &format!(
                "quarantine: {} put the file of entry {entry} back at \"{target_written}\"{}",
                who.user,
                if replaced {
                    ", in the place of a file that was there"
                } else {
                    ""
                }
            ),
            SAID_CHARS,
        ));
        // The mark went with the entry. Where the entry could not be
        // removed, which a note says then, the mark is still there and
        // says what it said.
        if matches!(store.back_mark(&entry), BackMark::None) {
            self.log_what_the_mark_knew(&entry, &may_still_lie);
        }
        self.record_in_the_quarantine(
            &Change {
                at: now(),
                by: By::User,
                who: who.user.clone(),
                what: "quarantine.restored".to_owned(),
                from: json!({
                    "entry": entry,
                    "taken_from": printable(&info.original_path, LOGGED_CHARS),
                    "size": info.size,
                    "sha256": info.sha256,
                }),
                to: json!({ "place": target_shown, "replaced": replaced }),
                reason: None,
            },
            true,
        );
        caller.say(&ServerMessage::QuarantineRestored {
            id,
            back: Returned {
                entry,
                path: target_written,
                replaced,
                notes,
            },
        })
    }

    /// Removes an entry of the quarantine for good, for a caller.
    pub(super) fn quarantine_delete<S: Read + Write + Timeouts>(
        &self,
        caller: &mut Line<S>,
        id: u64,
        entry: &str,
        who: &Identity,
        reading: &Reading,
    ) -> Result<(), Gone> {
        // Before anything is looked up, as for a putting back.
        if !self.administers_the_quarantine(who) {
            return caller.refuse(
                id,
                ErrorCode::NeedsAdministrator,
                "removing an entry of the quarantine takes an administrator's rights, and \
                 this caller has none; nothing was looked up",
            );
        }
        let Some(store) = self.store(caller, id)? else {
            return Ok(());
        };
        let Some(leaving) = Self::held_to_leave(&store, caller, id, entry)? else {
            return Ok(());
        };
        let entry = leaving.id().to_owned();

        // What a putting back that was cut off left behind is the
        // quarantine's own, at a place: it goes with the entry, where
        // the caller's rights reach it. Nothing else outside the store
        // is touched for a removal, and the removal does not wait on
        // this.
        //
        // The mark is read by itself, and not with the rest of what
        // the store has about the entry: an entry file that cannot be
        // used is removed here too, and its mark is as good as any.
        // And the mark goes with the entry, so one that cannot be read
        // is said now or never: what a cut left has its content.
        let (notes, may_still_lie) = match store.back_mark(&entry) {
            BackMark::None => (Vec::new(), false),
            BackMark::Says(mark) => match reading {
                Reading::AsItself => self.clear_what_was_left(&mark, None),
                Reading::As(rights) => self.clear_what_was_left(&mark, Some(Arc::clone(rights))),
                Reading::Refused(..) => (
                    vec![format!(
                        "a putting back to \"{}\" was cut off: what it may have left in that \
                         folder under the name \"{}\" was not looked for, because the \
                         caller's rights are not to be had",
                        printable(&mark.path, LOGGED_CHARS),
                        printable(&mark.moment, NAME_CHARS)
                    )],
                    true,
                ),
            },
            BackMark::Unreadable(why) => (vec![mark_not_read(&why)], true),
        };

        let removed = match store.remove(leaving) {
            Ok(removed) => removed,
            Err(error) => {
                let said = printable(
                    &format!("the quarantine could not remove entry {entry}: {error}"),
                    SAID_CHARS,
                );
                (self.log)(&said);
                return caller.refuse(id, ErrorCode::Unavailable, &said);
            }
        };

        // It is gone. The log and the record say what was removed.
        let what_it_was = removed.as_ref().map_or_else(
            || "an entry file that could not be used".to_owned(),
            |info| {
                format!(
                    "\"{}\", {} bytes",
                    printable(&info.original_path, LOGGED_CHARS),
                    info.size
                )
            },
        );
        (self.log)(&printable(
            &format!(
                "quarantine: {} removed entry {entry} for good: {what_it_was}",
                who.user
            ),
            SAID_CHARS,
        ));
        if may_still_lie {
            self.log_what_the_mark_knew(&entry, &notes);
        }
        self.record_in_the_quarantine(
            &Change {
                at: now(),
                by: By::User,
                who: who.user.clone(),
                what: "quarantine.removed".to_owned(),
                from: removed.as_ref().map_or_else(
                    || json!({ "entry": entry }),
                    |info| {
                        json!({
                            "entry": entry,
                            "taken_from": printable(&info.original_path, LOGGED_CHARS),
                            "size": info.size,
                            "sha256": info.sha256,
                        })
                    },
                ),
                to: Value::Null,
                reason: None,
            },
            true,
        );
        caller.say(&ServerMessage::QuarantineDeleted { id, entry, notes })
    }

    /// Removes what a putting back that was cut off left behind: the
    /// file under its name of the moment, in the folder that the mark
    /// names as the system named it, reached by the way that a file is
    /// put back and with the same rights. Nothing but a file with a
    /// name of the quarantine's own making is removed, and nothing is
    /// looked for where the mark only has a path.
    ///
    /// Returns what there is to say, a sentence each, nothing if
    /// nothing lay there; and whether something may still lie there
    /// afterwards, because it was not looked for or did not go.
    fn clear_what_was_left(
        &self,
        mark: &PutBackCutOff,
        rights: Option<Arc<dyn Rights>>,
    ) -> (Vec<String>, bool) {
        let moment = printable(&mark.moment, NAME_CHARS);
        let not_looked = |why: &str| {
            (
                vec![format!(
                    "a putting back to \"{}\" was cut off: what it may have left in that \
                     folder under the name \"{moment}\" was not looked for, because {why}",
                    printable(&mark.path, LOGGED_CHARS)
                )],
                true,
            )
        };
        let Some(at) = BackAt::read(&mark.place) else {
            return not_looked(
                "the mark does not say the folder in a form that the service goes by",
            );
        };
        if !warden_quarantine::is_a_name_of_the_moment(&mark.moment) {
            return not_looked("the name is not one of the quarantine's own making");
        }
        let folder = printable(&self.system.written(&at.folder), LOGGED_CHARS);
        let held = match self.returns.open(&at.folder, rights) {
            Ok(held) => held,
            Err(no_way) => {
                let (_, why) = why_no_way(no_way, &folder);
                return not_looked(&why);
            }
        };
        match held.remove_file(&mark.moment) {
            Ok(true) => (
                vec![format!(
                    "a putting back into \"{folder}\" was cut off: what it had left there \
                     under the name \"{moment}\" was removed"
                )],
                false,
            ),
            Ok(false) => (Vec::new(), false),
            Err(error) => (
                vec![format!(
                    "a putting back into \"{folder}\" was cut off: what it left there under \
                     the name \"{moment}\" could not be removed ({error})"
                )],
                true,
            ),
        }
    }

    /// Writes into the log what a putting back that was cut off may
    /// have left behind, when the entry `entry` is gone and its mark
    /// with it. From then on nothing in the store says where that
    /// was, what a cut leaves has its content, and an answer can be
    /// read by nobody.
    fn log_what_the_mark_knew(&self, entry: &str, may_still_lie: &[String]) {
        for said in may_still_lie {
            (self.log)(&printable(
                &format!("quarantine: entry {entry} is gone, and its mark with it: {said}"),
                SAID_CHARS,
            ));
        }
    }

    /// What an administrator is told about the place of an entry that
    /// has a mark, from a look at it just now: with that caller's
    /// rights, by the way that a file is put back, and changing
    /// nothing. A sentence for each mark.
    pub(super) fn looked_at(&self, about: &About, reading: &Reading) -> Vec<String> {
        if about.cut_off.is_none() && about.back_cut_off.is_none() {
            return Vec::new();
        }
        let rights = match reading {
            Reading::AsItself => None,
            Reading::As(rights) => Some(Arc::clone(rights)),
            Reading::Refused(..) => {
                return vec![
                    "its place was not looked at: that is done with the caller's own rights, \
                     and this caller's are not to be had"
                        .to_owned(),
                ];
            }
        };
        let size = about.info.size;
        let mut said = Vec::new();
        if about.cut_off.is_some() {
            said.push(match &about.asked {
                Ok(asked) => match asked.place.names.split_last() {
                    Some((name, above)) => {
                        let folder = Place {
                            volume: asked.place.volume.clone(),
                            names: above.to_vec(),
                        };
                        format!(
                            "looked at just now: at its place, \"{}\", {}",
                            printable(&asked.written, LOGGED_CHARS),
                            self.what_is_at(&folder, name, size, rights.clone())
                        )
                    }
                    None => "its place was not looked at: its record names no file in a \
                             folder"
                        .to_owned(),
                },
                Err(why) => format!("its place was not looked at: {why}"),
            });
        }
        if let Some(mark) = &about.back_cut_off {
            said.push(match BackAt::read(&mark.place) {
                Some(at) => {
                    let folder = printable(&self.system.written(&at.folder), LOGGED_CHARS);
                    format!(
                        "looked at just now: in \"{folder}\", under the name \"{}\" {}; under \
                         the name \"{}\", which it had while it was written, {}",
                        printable(&at.name, NAME_CHARS),
                        self.what_is_at(&at.folder, &at.name, size, rights.clone()),
                        printable(&mark.moment, NAME_CHARS),
                        self.what_is_at(&at.folder, &mark.moment, size, rights.clone()),
                    )
                }
                None => "where it was being put back to was not looked at: the mark does not \
                         say the folder in a form that the service goes by"
                    .to_owned(),
            });
        }
        said
    }

    /// What has `name` in the folder at `folder`, in a clause that
    /// goes after the place: nothing, a file of the entry's size or of
    /// another, something else, or why it could not be told. The
    /// content is not read: a file of the entry's size is not said to
    /// be the entry's file.
    fn what_is_at(
        &self,
        folder: &Place,
        name: &str,
        size: u64,
        rights: Option<Arc<dyn Rights>>,
    ) -> String {
        match self.returns.look(folder, name, rights) {
            Ok(At::Nothing) => "nothing is there".to_owned(),
            Ok(At::File(there)) if there == size => {
                format!(
                    "a file of the entry's size is there ({size} bytes; its content was not read)"
                )
            }
            Ok(At::File(there)) => format!(
                "a file of another size is there ({there} bytes, and the entry's file has {size})"
            ),
            Ok(At::Other(what)) => format!("there is {what}"),
            Err(no_way) => {
                let (_, why) = why_no_way(
                    no_way,
                    &printable(&self.system.written(folder), LOGGED_CHARS),
                );
                format!("could not be looked at: {why}")
            }
        }
    }
}

/// What is said where an entry has a mark of a putting back that was
/// cut off, and the mark cannot be read: `why`. Nothing is looked for
/// then, because nothing says where; and the mark goes with the entry,
/// so this is the one time that anybody is told.
fn mark_not_read(why: &str) -> String {
    printable(
        &format!(
            "a putting back of this entry was cut off, and what it may have left where the \
             file was going was not looked for: the mark that says where cannot be read \
             ({why})"
        ),
        SAID_CHARS,
    )
}

/// Why the folder that a file was to go into was not opened, as a
/// code and words for the caller. `folder` is the folder, written for
/// a person.
fn why_no_way(no_way: NoWay, folder: &str) -> (ErrorCode, String) {
    let named = |name: &str| printable(name, NAME_CHARS);
    match no_way {
        NoWay::NoVolume => (
            ErrorCode::NotFound,
            format!("the volume that \"{folder}\" is on is not there"),
        ),
        NoWay::NotThere(name) if name.is_empty() => (
            ErrorCode::NotFound,
            format!("the folder \"{folder}\" is not there"),
        ),
        NoWay::NotThere(name) => (
            ErrorCode::NotFound,
            format!(
                "the folder \"{folder}\" is not there any more: nothing has the name \"{}\" \
                 on the way to it; --to names another place",
                named(&name)
            ),
        ),
        NoWay::Link(name) => (
            ErrorCode::ALinkOnTheWay,
            format!(
                "a link has the name \"{}\" on the way to \"{folder}\", where a folder was, \
                 and the service goes through no link to put a file back; --to names another \
                 place",
                named(&name)
            ),
        ),
        NoWay::NoFolder(name) if name.is_empty() => {
            (ErrorCode::NotFound, format!("\"{folder}\" is no folder"))
        }
        NoWay::NoFolder(name) => (
            ErrorCode::NotFound,
            format!(
                "what has the name \"{}\" on the way to \"{folder}\" is no folder; --to names \
                 another place",
                named(&name)
            ),
        ),
        NoWay::NotAllowed(error) => (
            ErrorCode::NotWithTheseRights,
            format!(
                "the system does not let this caller into \"{folder}\" to add a file \
                 ({error}), and the service opens the folder with the caller's own rights and \
                 no others"
            ),
        ),
        NoWay::Held => (
            ErrorCode::InUse,
            format!(
                "another program holds a folder on the way to \"{folder}\", and the service \
                 does not wait for that"
            ),
        ),
        NoWay::OnAnotherComputer => (
            ErrorCode::OnAnotherComputer,
            format!(
                "\"{folder}\" is on another computer, and the service puts files back on this \
                 one"
            ),
        ),
        NoWay::ReadOnlyMedium => (
            ErrorCode::ReadOnlyMedium,
            format!("\"{folder}\" lies on a medium that can only be read"),
        ),
        NoWay::Rights(error) => (
            ErrorCode::NotAllowed,
            format!(
                "the caller's rights could not be taken on ({error}), and nothing is opened \
                 with the service's own instead"
            ),
        ),
        NoWay::Failed(error) => (
            ErrorCode::NotPutBack,
            format!("the folder \"{folder}\" could not be opened: {error}"),
        ),
    }
}
