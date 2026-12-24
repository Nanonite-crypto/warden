//! Scans on a schedule: what an administrator set, and what the service
//! remembers about it.
//!
//! A schedule is a time of day by the computer's own clock, every day
//! or on one day of the week, and what to scan: everything, or up to
//! [`MAX_FOLDERS`] folders. There are at most [`MAX_SCHEDULES`]. A
//! schedule is not changed: it is taken back, and another is set.
//!
//! This module is both as they are kept, and what is decided from them
//! alone. The look at the clock and the scan that it starts are the
//! scheduler's, which is built on this.
//!
//! # Two files
//!
//! `schedules.json` is what an administrator set: [`Schedules`]. It is
//! a part of the state like the settings and the list of folders that
//! scans leave out, and changes only when an administrator changes it.
//!
//! `served.json` is what the service remembers: [`Served`]. About each
//! schedule, by its number, the last moment that was served, how many
//! scans were started for that moment, how the last scan ended, how
//! many in a row had no end, until when the schedule rests, and when a
//! scan last went through every place that the schedule names; and
//! about all of them together, when scans were last found without an
//! end. It changes with every scheduled scan.
//!
//! They are two files so that what somebody set is not a file that the
//! service writes every night. And nothing in `served.json` is what
//! somebody set: without it, every schedule counts as served up to now,
//! which makes up nothing and runs nothing twice.
//!
//! The two can disagree, because they are written one after the other
//! and either can be lost by itself. What is remembered about a number
//! that no schedule has is dropped ([`Served::agreeing_with`]), and a
//! schedule about which nothing is remembered counts as served up to
//! now. Setting a schedule writes what is remembered about its number
//! anew, whatever was there, and writes that first ([`Served::anew`]):
//! a number is given out once for as long as `schedules.json` lasts,
//! and after that file was put aside, a new first schedule must not
//! come into what an old one left.
//!
//! # A moment is what the clock shows
//!
//! A schedule names moments: this date's 03:00, the next date's. A
//! [`Moment`] is a date and a time of day as a clock shows them, and it
//! is kept and compared as that, never as a point in time. The question
//! is always whether this date's 03:00 was served, in whatever zone it
//! came, so the zone of the clock drops out: a user who may set the
//! zone cannot make 03:00 come twice. [`last_reached`] is the one
//! question that the rule asks of a schedule and a clock.
//!
//! # A scan that does not end
//!
//! The service writes down that a scan starts before it starts it, and
//! counts it among the scans without an end at that moment. So after
//! any end of the service, the notes say what was going on, and
//! [`turn`] is what follows from them for one schedule: a scan that was
//! stopped with the service, or under which the service ended, is run
//! once more for its moment, and no moment gets a third scan. After the
//! second scan in a row under which the service ended, the schedule
//! rests for [`REST`] and has one try after that
//! ([`Remembered::found_cut_off`]). And after two such scans within
//! [`A_DAY`], of whatever schedules, no scan on a schedule starts for
//! as long again ([`Served::none_until`]): that is as often as Windows
//! starts a service again in a day.
//!
//! A rest and a day without scans are times in UTC, and a clock can be
//! wrong when one is written. Neither holds for longer than it was
//! meant to from any look at a clock: one that lies further ahead than
//! that, with a day to spare, was left by a wrong clock and counts as
//! none.
//!
//! # What a schedule names is a place
//!
//! A scheduled scan reads with the service's own rights, so it must not
//! go where a user sends it. A folder that an administrator names is
//! kept as where it really was at that moment, its volume and the names
//! from the volume's top ([`Folder`]), and it is opened at that place
//! and nowhere else. Unlike an entry of the list of folders that scans
//! leave out, it keeps no number, no owner and no mark of the folder: a
//! schedule means what is in that place, and to scan too much is the
//! safe side.

use std::fs::File;

use serde::{Deserialize, Serialize};
use time::{Date, Duration, Month, OffsetDateTime, Weekday};
use warden_ipc::{Days, TimeOfDay};

use crate::exclusions::{PLACE_BYTES, WRITTEN_BYTES, is_a_name};
use crate::places::{NotOpened, Place, System};
use crate::state::Stored;

/// How many schedules there can be.
pub const MAX_SCHEDULES: usize = 16;

/// How many folders one schedule can name.
pub const MAX_FOLDERS: usize = 16;

/// The most schedules that `served.json` remembers something about. It
/// can know of more than there are, for a moment: of one that is being
/// set, and of those that were taken back since it was last written.
pub const MAX_REMEMBERED: usize = 4 * MAX_SCHEDULES;

/// How long a schedule rests after the second scan in a row under
/// which the service ended. A rest is for a file that ends the
/// service: a week is within what Windows starts again, a power cut
/// heals by itself, and so does a file that a later version can read.
pub const REST: Duration = Duration::days(7);

/// A day, for the two things that are counted by one: two scans on a
/// schedule under which the service ended within a day keep every
/// scheduled scan from starting until a day has passed since the
/// second; and neither that day nor a rest holds if it lies more than
/// a day further ahead of the clock than it can have been set.
pub const A_DAY: Duration = Duration::days(1);

/// One folder that a schedule names, as the file has it.
///
/// Every field has to be there. A field with a default would turn a
/// folder that lost its names into the top of its volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Folder {
    /// The volume it was on when it was named, as the system names one.
    pub volume: String,
    /// The names that led to it from the top of that volume, each as it
    /// was written on the disk.
    pub names: Vec<String>,
    /// The path by which it was named.
    #[serde(rename = "as")]
    pub written: String,
}

impl Folder {
    /// Where the folder was when it was named, which is where a scan of
    /// the schedule opens it.
    #[must_use]
    pub fn place(&self) -> Place {
        Place {
            volume: self.volume.clone(),
            names: self.names.clone(),
        }
    }
}

/// What a schedule scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    /// Every drive with a letter on a disk that is built into the
    /// computer, found anew for each scan.
    Everything,
    /// These folders, each at the place where it was when it was named.
    Folders(Vec<Folder>),
}

/// One schedule, as the file has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    /// The number by which it is taken back, and by which the service
    /// remembers what it did about it.
    pub id: u64,
    /// On which days it runs.
    pub days: Days,
    /// At which time of day, by the computer's own clock.
    pub at: TimeOfDay,
    /// What it scans.
    pub what: What,
    /// When it was set, in UTC.
    pub set: String,
    /// Who set it, in the form the system writes a user in.
    pub by: String,
}

/// The schedules, as they are kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UncheckedSchedules")]
pub struct Schedules {
    /// The number that the next schedule gets, unless that is zero: the
    /// first schedule is number one.
    next: u64,
    schedules: Vec<Schedule>,
}

/// The schedules as they are read from their file, before anybody has
/// looked at what the file says.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UncheckedSchedules {
    next: u64,
    schedules: Vec<Schedule>,
}

/// What is wrong with the folders of a schedule, if something is: as
/// the words after "the schedule with the number 3".
fn wrong_with(folders: &[Folder]) -> Option<&'static str> {
    if folders.is_empty() {
        return Some("names no folder");
    }
    if folders.len() > MAX_FOLDERS {
        return Some("names more folders than a schedule takes");
    }
    for folder in folders {
        if folder.volume.is_empty() || folder.volume.contains('\0') {
            return Some("has a folder that names no volume");
        }
        if !folder.names.iter().all(|name| is_a_name(name)) {
            return Some("has a folder with a name on its way that is no name of a file");
        }
        if folder.place().bytes() > PLACE_BYTES {
            return Some("has a folder with a place that is longer than a schedule takes");
        }
        if folder.written.len() > WRITTEN_BYTES {
            return Some("has a field that is longer than a schedule takes");
        }
    }
    None
}

impl TryFrom<UncheckedSchedules> for Schedules {
    type Error = String;

    /// A file that somebody wrote by hand, or that a disk damaged, is
    /// taken only if every schedule in it is one that the service
    /// could have written. What is wrong makes the file unusable, and
    /// then no scan runs on a schedule.
    fn try_from(read: UncheckedSchedules) -> Result<Self, String> {
        // The service comes to that number after more schedules than
        // anybody sets, so a file that has it was written by hand. The
        // number after it does not exist, and the next schedule would
        // need it.
        if read.next == u64::MAX {
            return Err(
                "the next number that it would give out is the last that there is".to_owned(),
            );
        }
        if read.schedules.len() > MAX_SCHEDULES {
            return Err(format!(
                "it has {} schedules, and there can be {MAX_SCHEDULES}",
                read.schedules.len()
            ));
        }
        for (index, schedule) in read.schedules.iter().enumerate() {
            let wrong = |what: &str| {
                Err(format!(
                    "the schedule with the number {} {what}",
                    schedule.id
                ))
            };
            if schedule.id == 0 || schedule.id >= read.next {
                return wrong("has a number that was not given out");
            }
            if read.schedules[..index]
                .iter()
                .any(|before| before.id == schedule.id)
            {
                return wrong("is there twice");
            }
            if let What::Folders(folders) = &schedule.what
                && let Some(what) = wrong_with(folders)
            {
                return wrong(what);
            }
            if schedule.set.len() > 64 || schedule.by.len() > 512 {
                return wrong("has a field that is longer than a schedule takes");
            }
        }
        Ok(Self {
            next: read.next,
            schedules: read.schedules,
        })
    }
}

impl Stored for Schedules {
    const FILE: &'static str = "schedules.json";
    const CALLED: &'static str = "the schedules";
    const LAYOUT: u32 = 1;
    const DEFAULTS: &'static str = "no scan runs on a schedule";
}

/// Why a schedule was not set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotSet {
    /// There are as many schedules as there can be.
    #[error(
        "there are {MAX_SCHEDULES} schedules, and there can be no more: take one back before \
         setting another"
    )]
    Full,
    /// It names no folder, and does not say "everything" either.
    #[error("a schedule names at least one folder, or everything")]
    NoFolders,
    /// It names more folders than one schedule takes.
    #[error(
        "a schedule names {MAX_FOLDERS} folders at the most: two schedules for the same time \
         scan more"
    )]
    TooManyFolders,
}

/// The folders of `named`, each place once: a folder that is named by
/// two paths which lead to one place is kept under the path that came
/// first.
#[must_use]
pub fn each_once(named: Vec<Folder>) -> Vec<Folder> {
    let mut folders: Vec<Folder> = Vec::with_capacity(named.len());
    for folder in named {
        if !folders.iter().any(|kept| kept.place() == folder.place()) {
            folders.push(folder);
        }
    }
    folders
}

/// Looks at a folder that a schedule is to name, and says where it
/// really is. `asked` is the folder as it was opened by the path that
/// the caller wrote, with the caller's rights. The place is asked of
/// that open folder, and then opened with the service's own rights, as
/// a scan of the schedule will open it.
///
/// # Errors
///
/// Why a schedule cannot name the folder, as the end of a sentence that
/// begins with the folder.
pub fn place_of(system: &dyn System, asked: &File) -> Result<Place, String> {
    match asked.metadata() {
        Ok(about) if about.is_dir() => {}
        Ok(_) => return Err("a schedule names folders, and this is a file".to_owned()),
        Err(error) => return Err(format!("the system does not say what it is: {error}")),
    }
    let place = system.place_of(asked).map_err(|error| {
        format!(
            "the system does not say where it really is ({error}), and a scan on a schedule \
             goes to a place and never by a path"
        )
    })?;
    if place.bytes() > PLACE_BYTES {
        return Err(format!(
            "the place where it really is takes {} bytes to write, and a schedule takes a \
             place of at most {PLACE_BYTES}",
            place.bytes()
        ));
    }
    // With the service's own rights from here on, and as a scan will
    // open it: a folder that the service cannot list by its place is
    // one that no scan on a schedule would read.
    let open = system
        .open_to_list(&place)
        .map_err(|not_opened| match not_opened {
            NotOpened::NotThere => "it is not there any more".to_owned(),
            NotOpened::NoVolume => "the drive that it is on is not there any more".to_owned(),
            NotOpened::NoFolder(what) => format!("there is {what} at its place now"),
            NotOpened::Failed(error) => format!(
                "the service itself cannot open it at its place ({error}), so no scan on a \
                 schedule could read it"
            ),
        })?;
    // The folder that the caller's path led to and the one at its place
    // are the same folder, unless one was put there between the two
    // openings. Where both say their number, that is seen. A schedule
    // keeps no number: it means whatever is at the place when its time
    // comes.
    if let (Ok(first), Ok(second)) = (system.number_of(asked), system.number_of(&open))
        && first != second
    {
        return Err(
            "what is at its place changed while it was looked at; nothing was set".to_owned(),
        );
    }
    Ok(place)
}

impl Schedules {
    /// The schedules, in the order in which they were set, which is the
    /// order of their numbers.
    #[must_use]
    pub fn schedules(&self) -> &[Schedule] {
        &self.schedules
    }

    /// The schedule with the number `id`, if there is one.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<&Schedule> {
        self.schedules.iter().find(|schedule| schedule.id == id)
    }

    /// The schedules with one more, and the number that it got. A
    /// number is not given out twice for as long as the file of the
    /// schedules lasts.
    ///
    /// A folder that is named twice, by two paths that lead to one
    /// place, is kept once, under the path that came first.
    ///
    /// # Errors
    ///
    /// If there are as many schedules as there can be, or if `what`
    /// names no folder or too many.
    pub fn with(
        &self,
        days: Days,
        at: TimeOfDay,
        what: What,
        set: &str,
        by: &str,
    ) -> Result<(Self, u64), NotSet> {
        let what = match what {
            What::Everything => What::Everything,
            What::Folders(named) => {
                let folders = each_once(named);
                if folders.is_empty() {
                    return Err(NotSet::NoFolders);
                }
                if folders.len() > MAX_FOLDERS {
                    return Err(NotSet::TooManyFolders);
                }
                What::Folders(folders)
            }
        };
        if self.schedules.len() >= MAX_SCHEDULES {
            return Err(NotSet::Full);
        }
        let id = self.next.max(1);
        let mut after = self.clone();
        after.schedules.push(Schedule {
            id,
            days,
            at,
            what,
            set: set.to_owned(),
            by: by.to_owned(),
        });
        after.next = id + 1;
        Ok((after, id))
    }

    /// The schedules without the one that has the number `id`, and that
    /// one. `None` if no schedule has it.
    #[must_use]
    pub fn without(&self, id: u64) -> Option<(Self, Schedule)> {
        let at = self
            .schedules
            .iter()
            .position(|schedule| schedule.id == id)?;
        let mut after = self.clone();
        let schedule = after.schedules.remove(at);
        Some((after, schedule))
    }
}

/// A date and a time of day, as a clock shows them and as a schedule
/// names them: "2026-12-24 03:00".
///
/// Two moments are compared as what they are called, the date first
/// and then the time of day. No moment is ever turned into a point in
/// time: which point that is depends on the zone of the clock, and a
/// user can set the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Moment {
    // The order of the two is the order in which they are compared.
    date: Date,
    at: TimeOfDay,
}

impl Moment {
    /// The moment that a clock shows as this year, month and day, at
    /// this time of day, if the calendar has that day in a year from 1
    /// to 9999.
    #[must_use]
    pub fn new(year: i32, month: u8, day: u8, at: TimeOfDay) -> Option<Self> {
        if !(1..=9999).contains(&year) {
            return None;
        }
        let date = Date::from_calendar_date(year, Month::try_from(month).ok()?, day).ok()?;
        Some(Self { date, at })
    }

    /// The date.
    #[must_use]
    pub const fn date(self) -> Date {
        self.date
    }

    /// The time of day.
    #[must_use]
    pub const fn at(self) -> TimeOfDay {
        self.at
    }

    /// How many minutes lie between the beginning of a calendar that
    /// has no zones and this moment. The difference of two of these is
    /// how far one moment is called from another. It is no point in
    /// time, and nothing makes one of it.
    #[must_use]
    pub fn minutes(self) -> i64 {
        i64::from(self.date.to_julian_day()) * 24 * 60
            + i64::from(self.at.hour()) * 60
            + i64::from(self.at.minute())
    }
}

impl std::fmt::Display for Moment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {}",
            self.date.year(),
            u8::from(self.date.month()),
            self.date.day(),
            self.at
        )
    }
}

/// What was written where a moment belongs is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a moment is written as a date and a time of day, as in 2026-12-24 03:00")]
pub struct NotAMoment;

impl std::str::FromStr for Moment {
    type Err = NotAMoment;

    fn from_str(written: &str) -> Result<Self, NotAMoment> {
        // Sixteen bytes, each where it belongs: four digits, two and
        // two with a hyphen between, a blank, and a time of day.
        let bytes = written.as_bytes();
        if bytes.len() != 16 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b' ' {
            return Err(NotAMoment);
        }
        let number = |from: usize, to: usize| -> Option<u32> {
            bytes[from..to].iter().try_fold(0_u32, |number, byte| {
                byte.is_ascii_digit()
                    .then(|| number * 10 + u32::from(byte - b'0'))
            })
        };
        let (Some(year), Some(month), Some(day)) = (number(0, 4), number(5, 7), number(8, 10))
        else {
            return Err(NotAMoment);
        };
        // The four pieces that were looked at are ASCII, so the rest
        // begins at a character.
        let at: TimeOfDay = written[11..].parse().map_err(|_| NotAMoment)?;
        let (Ok(year), Ok(month), Ok(day)) =
            (i32::try_from(year), u8::try_from(month), u8::try_from(day))
        else {
            return Err(NotAMoment);
        };
        Self::new(year, month, day, at).ok_or(NotAMoment)
    }
}

impl TryFrom<String> for Moment {
    type Error = NotAMoment;

    fn try_from(written: String) -> Result<Self, NotAMoment> {
        written.parse()
    }
}

impl From<Moment> for String {
    fn from(moment: Moment) -> Self {
        moment.to_string()
    }
}

/// The day of the week that `days` names, if it names one.
const fn weekday_of(days: Days) -> Option<Weekday> {
    match days {
        Days::Daily => None,
        Days::Monday => Some(Weekday::Monday),
        Days::Tuesday => Some(Weekday::Tuesday),
        Days::Wednesday => Some(Weekday::Wednesday),
        Days::Thursday => Some(Weekday::Thursday),
        Days::Friday => Some(Weekday::Friday),
        Days::Saturday => Some(Weekday::Saturday),
        Days::Sunday => Some(Weekday::Sunday),
    }
}

/// The last moment that a schedule for `days` at `at` names and that a
/// clock which shows `now` has reached: today's 03:00, or yesterday's,
/// or last Sunday's. If `now` is such a moment, it is that one.
///
/// This is the whole of what the rule for schedules asks of a clock. A
/// schedule is due when this moment is later than the one that it
/// remembers as served, and everything that a clock can do comes out
/// of that: a computer that was off is due at the first look after the
/// time, an hour that comes twice in a night is called the same both
/// times, and an hour that a night does not have has been passed when
/// the clock shows the next one.
///
/// `None` only where the calendar ends, in the first days of the year
/// 1, which no clock of a computer shows.
#[must_use]
pub fn last_reached(days: Days, at: TimeOfDay, now: Moment) -> Option<Moment> {
    let mut date = now.date;
    // Today's time of day has not come: the last one was on a day
    // before this one.
    if now.at < at {
        date = date.previous_day()?;
    }
    // And for one day of the week, on the last such day: within the six
    // days before that.
    if let Some(weekday) = weekday_of(days) {
        while date.weekday() != weekday {
            date = date.previous_day()?;
        }
    }
    Moment::new(date.year(), u8::from(date.month()), date.day(), at)
}

/// How far the two ends of the world's time zones are apart, in
/// minutes: 14 hours ahead of UTC and 12 behind it. No change of zone
/// moves what a clock shows by more.
const ZONES_APART: i64 = 26 * 60;

/// From one moment of a schedule to its next, in minutes.
const fn turn_of(days: Days) -> i64 {
    match days {
        Days::Daily => 24 * 60,
        _ => 7 * 24 * 60,
    }
}

/// What a look at a clock finds about one schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Nothing: the clock has reached no moment of the schedule that
    /// is later than the one that was served.
    Nothing,
    /// This moment is due: the last one that the clock has reached,
    /// however many were missed before it.
    Moment(Moment),
    /// The moment that is remembered as served lies further ahead of
    /// what the clock shows than a clock that was right can have put
    /// it: by more than a turn of the schedule and the 26 hours that
    /// the world's zones are apart. The clock was wrong when that
    /// moment was served. From here on the schedule counts as served up
    /// to this moment, the last one that the clock has reached, and it
    /// runs at its next time.
    ServedByAWrongClock(Moment),
}

/// The rule for schedules, for one schedule and one look at a clock:
/// what is due for a schedule for `days` at `at` that remembers
/// `served` as the last moment that was served, when the clock shows
/// `now`.
///
/// The schedule is due if the last moment that it names and that the
/// clock has reached is later than the one that was served. Moments
/// are compared as what they are called, so everything that a clock
/// does comes out of this one comparison:
///
/// | What happens | What the rule gives |
/// |---|---|
/// | The computer was off, or slept, at the time | The moment is due at the first look after it, once, however many were missed |
/// | The clocks go back in the night, and an hour comes twice | The second time is called what the first was, and that moment was served |
/// | The clocks go forward, and the night has no such hour | The clock has passed it when it shows the next hour, and it is due then |
/// | Somebody sets the clock forward, by a day or by a year | One moment is due: the last one before the new time |
/// | Somebody sets the clock back | Nothing is due until the clock passes the moment that was served. If that lies further ahead than a turn of the schedule and 26 hours, it was a wrong clock that served it: see [`Due::ServedByAWrongClock`] |
/// | A user sets another time zone | The clock shows another time, and the same rule holds: the 03:00 of one date is served once, in whatever zone it came |
///
/// Whoever looks at the clock acts on the answer only when it has not
/// just started and its clock has not just jumped: see
/// [`Wait`](crate::clock::Wait).
#[must_use]
pub fn due(days: Days, at: TimeOfDay, served: Moment, now: Moment) -> Due {
    let Some(reached) = last_reached(days, at, now) else {
        return Due::Nothing;
    };
    if reached > served {
        return Due::Moment(reached);
    }
    if served.minutes() - now.minutes() > turn_of(days) + ZONES_APART {
        return Due::ServedByAWrongClock(reached);
    }
    Due::Nothing
}

/// How a scheduled scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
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
}

/// The end of a scheduled scan, as it is remembered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct End {
    /// When, in UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// How.
    pub how: How,
    /// How many of the places that its schedule names it did not scan.
    pub not_scanned: u32,
    /// Whether it scanned nothing at all. Such a scan has an end, and
    /// has not come to it like one that read something.
    pub nothing_scanned: bool,
}

/// A scheduled scan, as it is remembered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scan {
    /// When it started, in UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub started: OffsetDateTime,
    /// How it ended. None while it runs, and none for good if the
    /// service ended under it: that is a scan without an end.
    #[serde(deserialize_with = "said")]
    pub ended: Option<End>,
    /// When the service found that the scan has no end, in UTC: at the
    /// first look at the clock at which it could say so, in a later run
    /// than the one that started the scan. None while the scan runs,
    /// and for a scan that has an end.
    ///
    /// It is what counts such a scan once: the look that finds it
    /// writes this, the time among those at which scans had no end
    /// ([`Served::no_end`]) and a rest if one is due, all in one file,
    /// and no later look finds the same scan again.
    #[serde(with = "time::serde::rfc3339::option")]
    pub cut_off: Option<OffsetDateTime>,
}

/// Why a scan is run once more for a moment that was served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Again {
    /// The scan for it was stopped because the service was stopped or
    /// the computer shut down.
    StoppedWithTheService,
    /// The service ended under the scan for it.
    CutOff,
}

/// What a look at a clock does about one schedule: the answer of
/// [`turn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// Nothing.
    Nothing,
    /// Nothing, because the schedule rests until this time, in UTC.
    Rests(OffsetDateTime),
    /// A scan for this moment, which has come: the first for it.
    Scan(Moment),
    /// A scan for this moment once more, which was served by a scan
    /// that did not come to its end.
    OnceMore(Moment, Again),
    /// As [`Due::ServedByAWrongClock`]: the schedule counts as served
    /// up to this moment from here on.
    ServedByAWrongClock(Moment),
    /// The schedule is remembered to rest until this time, which lies
    /// further ahead than a rest can ([`Remembered::rests_at`]): a
    /// clock that was wrong left it, or the clock is wrong now. The
    /// rest is thrown away, and the log says so.
    RestOfAWrongClock(OffsetDateTime),
}

/// The whole rule for one schedule and one look at a clock: what is to
/// be done about a schedule for `days` at `at`, about which
/// `remembered` is remembered, when the clock shows `local` and the
/// time in UTC is `utc`.
///
/// One rule stands above the rows, so that none of them is read alone:
/// **no moment gets more than two scans**, whatever ended the first of
/// them and whatever ended the second. A scan is run once more only if
/// it was the first for its moment.
///
/// | What is remembered | What the look does |
/// |---|---|
/// | The schedule rests, and the rest holds at `utc` | Nothing, whatever moment has come. The moment is due when the rest is over: one scan, however many were missed |
/// | It is remembered to rest until a time that lies further ahead than a rest can | The rest is thrown away ([`Turn::RestOfAWrongClock`]), and the look after this one goes by the rows below |
/// | A moment has come that is later than the one that was served | A scan for it ([`due`]) |
/// | No such moment. The last scan was the first for its moment, and it was stopped with the service | That moment once more. A second one that is stopped as well is left |
/// | No such moment. The last scan was the first for its moment, the service ended under it, and it is the first scan in a row without an end | That moment once more |
/// | Anything else: a scan that ran to its end, failed, was stopped by an administrator or was given up; a second scan for one moment, however it ended; a scan without an end that nobody has found to be one yet | Nothing until the next moment |
///
/// A schedule that has rested gets one scan, for the moment that came
/// while it rested: the count of scans without an end is still two or
/// more then, and that one is not run once more.
#[must_use]
pub fn turn(
    days: Days,
    at: TimeOfDay,
    remembered: &Remembered,
    local: Moment,
    utc: OffsetDateTime,
) -> Turn {
    if let Some(until) = remembered.rests_at(utc) {
        return Turn::Rests(until);
    }
    // A rest that lies ahead and does not hold lies too far ahead. One
    // that is over is left where it is until a scan starts.
    if let Some(until) = remembered.rests_until
        && until > utc
    {
        return Turn::RestOfAWrongClock(until);
    }
    match due(days, at, remembered.moment, local) {
        Due::Moment(moment) => Turn::Scan(moment),
        Due::ServedByAWrongClock(reached) => Turn::ServedByAWrongClock(reached),
        Due::Nothing => match remembered.again() {
            Some(why) => Turn::OnceMore(remembered.moment, why),
            None => Turn::Nothing,
        },
    }
}

/// Reads a field that may say "none" and has to say it: without this,
/// a field of that kind which is missing is read as "none".
fn said<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::deserialize(deserializer)
}

/// What the service remembers about one schedule.
///
/// Every field has to be there, also the ones that say "none": a file
/// that lost a field is not read as one that says less.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Remembered {
    /// The schedule's number.
    pub id: u64,
    /// The last moment of the schedule that was served. Up to this one,
    /// nothing is due.
    pub moment: Moment,
    /// How many scans were started for that moment.
    pub scans: u32,
    /// The last scan that was started for the schedule, if one was.
    #[serde(deserialize_with = "said")]
    pub last: Option<Scan>,
    /// How many scans in a row had no end. A scan is counted here
    /// before it starts, so that nothing which ends the service under
    /// it can lose the count, and the count is set back when it has
    /// run to its end.
    pub without_end: u32,
    /// Until when the schedule rests, in UTC, if it does.
    #[serde(with = "time::serde::rfc3339::option")]
    pub rests_until: Option<OffsetDateTime>,
    /// When a scan last scanned every place that the schedule names,
    /// in UTC, if one ever did.
    #[serde(with = "time::serde::rfc3339::option")]
    pub all_scanned: Option<OffsetDateTime>,
}

impl Remembered {
    /// What is remembered about a schedule that has just been set, or
    /// about which nothing was remembered: it counts as served up to
    /// `moment`, and nothing else is known of it.
    #[must_use]
    pub const fn served_up_to(id: u64, moment: Moment) -> Self {
        Self {
            id,
            moment,
            scans: 0,
            last: None,
            without_end: 0,
            rests_until: None,
            all_scanned: None,
        }
    }

    /// The same once a scan is about to start for `moment`, at
    /// `started`: the moment counts as served, the scan is the last
    /// one and has no end, and it is counted among the scans without
    /// an end. This is what is written before the scan starts, so that
    /// nothing which ends the service under the scan can lose it.
    ///
    /// A scan starts for a schedule that does not rest, so a rest that
    /// is remembered is over, and is not remembered after this.
    #[must_use]
    pub fn with_a_scan_started(&self, moment: Moment, started: OffsetDateTime) -> Self {
        Self {
            moment,
            scans: if self.moment == moment {
                self.scans.saturating_add(1)
            } else {
                1
            },
            last: Some(Scan {
                started,
                ended: None,
                cut_off: None,
            }),
            without_end: self.without_end.saturating_add(1),
            rests_until: None,
            ..self.clone()
        }
    }

    /// The same once the scan that started at `started` has ended as
    /// `end` says. `None` if the last scan that is remembered is not
    /// that scan, has an end already, or was found to have none: then
    /// this end is about nothing that is remembered, and is not to be
    /// written.
    ///
    /// A scan that ran to its end sets the count of scans without an
    /// end back to none, and nothing else does: any other end takes
    /// this one scan out of the count again, since it has an end, and
    /// leaves the ones before it. A scan that ran to its end and
    /// scanned every place of its schedule is when all of them were
    /// last scanned.
    #[must_use]
    pub fn with_its_end(&self, started: OffsetDateTime, end: End) -> Option<Self> {
        let last = self.last.as_ref()?;
        if last.started != started || last.ended.is_some() || last.cut_off.is_some() {
            return None;
        }
        let finished = end.how == How::Finished;
        let all = finished && end.not_scanned == 0 && !end.nothing_scanned;
        Some(Self {
            without_end: if finished {
                0
            } else {
                self.without_end.saturating_sub(1)
            },
            all_scanned: if all { Some(end.at) } else { self.all_scanned },
            last: Some(Scan {
                started,
                ended: Some(end),
                cut_off: None,
            }),
            ..self.clone()
        })
    }

    /// The same once the service has found, at `at`, that the last
    /// scan has no end: the service ended under it. `None` if there is
    /// no last scan, if it has an end, or if it was found so before.
    ///
    /// Whoever calls this knows that the scan does not run: a scan
    /// that runs has no end either.
    ///
    /// The scan was counted among those without an end before it
    /// started. If it is the second in a row or a later one, the
    /// schedule rests from `at` for [`REST`].
    #[must_use]
    pub fn found_cut_off(&self, at: OffsetDateTime) -> Option<Self> {
        let last = self.last.as_ref()?;
        if last.ended.is_some() || last.cut_off.is_some() {
            return None;
        }
        Some(Self {
            last: Some(Scan {
                cut_off: Some(at),
                ..last.clone()
            }),
            rests_until: if self.without_end >= 2 {
                Some(at + REST)
            } else {
                self.rests_until
            },
            ..self.clone()
        })
    }

    /// Until when the schedule rests, if it rests at `now`.
    ///
    /// A rest is written as the time of a look and [`REST`], so it
    /// lies no further ahead of a right clock than that. One that lies
    /// more than [`A_DAY`] further ahead was left by a clock that was
    /// wrong, or is read by one, and is none: a rest never holds for
    /// longer than a week and a day from any look.
    #[must_use]
    pub fn rests_at(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        let until = self.rests_until?;
        (now < until && until - now <= REST + A_DAY).then_some(until)
    }

    /// The same with no rest remembered: for a rest that a wrong clock
    /// left ([`Turn::RestOfAWrongClock`]).
    #[must_use]
    pub fn without_its_rest(&self) -> Self {
        Self {
            rests_until: None,
            ..self.clone()
        }
    }

    /// Why the last scan is to be run once more for its moment, if it
    /// is: it was the first scan for that moment, and it was stopped
    /// with the service, or the service ended under it and it is the
    /// first scan in a row without an end. See [`turn`].
    #[must_use]
    pub fn again(&self) -> Option<Again> {
        let last = self.last.as_ref()?;
        if self.scans != 1 {
            return None;
        }
        match &last.ended {
            Some(end) if end.how == How::WithTheService => Some(Again::StoppedWithTheService),
            Some(_) => None,
            None if last.cut_off.is_some() && self.without_end < 2 => Some(Again::CutOff),
            None => None,
        }
    }

    /// The same with `moment` as the last that was served, and nothing
    /// else changed: for a moment that came while the schedule's scan
    /// for the moment before still ran, and for a moment that a wrong
    /// clock left far ahead.
    #[must_use]
    pub fn served_also(&self, moment: Moment) -> Self {
        Self {
            moment,
            ..self.clone()
        }
    }
}

/// What the service remembers about its schedules, as it is kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UncheckedServed")]
pub struct Served {
    /// The version of the program that wrote this. A rest is for the
    /// program that ran into it.
    by: String,
    /// What is remembered, a schedule each, in the order of their
    /// numbers.
    of: Vec<Remembered>,
    /// When scheduled scans were last found to have had no end, of
    /// whatever schedules: the last two times, the older first.
    #[serde(with = "times")]
    no_end: Vec<OffsetDateTime>,
}

/// What is remembered as it is read from its file, before anybody has
/// looked at what the file says.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UncheckedServed {
    by: String,
    of: Vec<Remembered>,
    #[serde(with = "times")]
    no_end: Vec<OffsetDateTime>,
}

/// A list of times, each written as a time is everywhere else in the
/// file.
mod times {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use time::OffsetDateTime;

    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    struct One(#[serde(with = "time::serde::rfc3339")] OffsetDateTime);

    pub(super) fn serialize<S: Serializer>(
        times: &[OffsetDateTime],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(times.iter().copied().map(One))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<OffsetDateTime>, D::Error> {
        Ok(Vec::<One>::deserialize(deserializer)?
            .into_iter()
            .map(|One(time)| time)
            .collect())
    }
}

impl TryFrom<UncheckedServed> for Served {
    type Error = String;

    /// As for the schedules: the file is taken only if the service
    /// could have written it. What is wrong makes it unusable, and
    /// then every schedule counts as served up to now.
    fn try_from(read: UncheckedServed) -> Result<Self, String> {
        if read.by.len() > 64 {
            return Err("it names a version that is longer than a version is".to_owned());
        }
        if read.of.len() > MAX_REMEMBERED {
            return Err(format!(
                "it remembers {} schedules, and it never remembers more than {MAX_REMEMBERED}",
                read.of.len()
            ));
        }
        for (index, one) in read.of.iter().enumerate() {
            if one.id == 0 {
                return Err("it remembers a schedule with the number 0, which none has".to_owned());
            }
            // In the order of their numbers, which also says that no
            // number is there twice.
            if index > 0 && read.of[index - 1].id >= one.id {
                return Err(format!(
                    "what it remembers about the schedule with the number {} is out of its \
                     order or there twice",
                    one.id
                ));
            }
        }
        if read.no_end.len() > 2 || read.no_end.windows(2).any(|pair| pair[0] > pair[1]) {
            return Err(
                "it has more than two times at which a scan had no end, or has them out of \
                 their order"
                    .to_owned(),
            );
        }
        Ok(Self {
            by: read.by,
            of: read.of,
            no_end: read.no_end,
        })
    }
}

impl Stored for Served {
    const FILE: &'static str = "served.json";
    const CALLED: &'static str = "the service's notes on its schedules";
    const LAYOUT: u32 = 1;
    // A scan on a schedule starts only once its start is written to
    // these notes, so where their file cannot be used, none starts.
    // Once it is gone or put aside, every schedule counts as served up
    // to then.
    const DEFAULTS: &'static str = "no scan on a schedule starts";
    const WHILE_UNREAD: Option<&'static str> = Some(
        "no scan on a schedule starts until they could be, the service reads them again with \
         every look at its clock",
    );
    // Nobody sets these notes as themselves. An administrator's change
    // of the schedules writes them anew, and that is what sees to a
    // file of them.
    const SAID_UNTIL: Option<&'static str> =
        Some("an administrator has set a schedule or taken one back");
    const REPLACED_BY: Option<&'static str> =
        Some("The next schedule that an administrator sets or takes back");
}

impl Served {
    /// What is remembered, a schedule each, in the order of their
    /// numbers.
    #[must_use]
    pub fn of_all(&self) -> &[Remembered] {
        &self.of
    }

    /// What is remembered about the schedule with the number `id`, if
    /// something is.
    #[must_use]
    pub fn of(&self, id: u64) -> Option<&Remembered> {
        self.of.iter().find(|one| one.id == id)
    }

    /// The version of the program that wrote what is remembered. Empty
    /// if nothing was ever written.
    #[must_use]
    pub fn written_by(&self) -> &str {
        &self.by
    }

    /// When scheduled scans were last found to have had no end: the
    /// last two times, the older first.
    #[must_use]
    pub fn no_end(&self) -> &[OffsetDateTime] {
        &self.no_end
    }

    /// The same with `one` in the place of whatever was remembered
    /// about its schedule, and written by the program of the version
    /// `by`.
    #[must_use]
    pub fn with(&self, one: Remembered, by: &str) -> Self {
        let mut after = self.clone();
        by.clone_into(&mut after.by);
        match after.of.binary_search_by_key(&one.id, |there| there.id) {
            Ok(at) => after.of[at] = one,
            Err(at) => after.of.insert(at, one),
        }
        after
    }

    /// The same for a schedule that is being set under the number
    /// `id`: it counts as served up to `moment`, and whatever was
    /// remembered under that number is gone.
    ///
    /// A number is given out once for as long as the file of the
    /// schedules lasts. Once that file was put aside, numbers begin
    /// anew, and the first new schedule must not come into the rest or
    /// the count of a schedule that had its number before.
    #[must_use]
    pub fn anew(&self, id: u64, moment: Moment, by: &str) -> Self {
        self.with(Remembered::served_up_to(id, moment), by)
    }

    /// The same without what is remembered about schedules that
    /// `schedules` does not have, and the numbers of those. A schedule
    /// that was taken back is not remembered, and neither is one whose
    /// setting was not written.
    #[must_use]
    pub fn agreeing_with(&self, schedules: &Schedules) -> (Self, Vec<u64>) {
        let mut after = self.clone();
        let mut dropped = Vec::new();
        after.of.retain(|one| {
            let there = schedules.get(one.id).is_some();
            if !there {
                dropped.push(one.id);
            }
            there
        });
        (after, dropped)
    }

    /// The same with no schedule resting, as written by the program of
    /// the version `by`. `None` if none rests.
    ///
    /// A rest is for the program that ran into it: a file that ended
    /// one version of the service under a scan may be one that the
    /// next version reads. But the file says once, for all that is in
    /// it, which version wrote it, and every change is written with the
    /// version of the program that makes it. So a service that finds
    /// notes of another version lifts the rests in them when it starts,
    /// before anything else is written there, and before a rest of the
    /// other version's could pass for one of its own.
    #[must_use]
    pub fn without_rests(&self, by: &str) -> Option<Self> {
        if self.of.iter().all(|one| one.rests_until.is_none()) {
            return None;
        }
        let mut after = self.clone();
        by.clone_into(&mut after.by);
        for one in &mut after.of {
            one.rests_until = None;
        }
        Some(after)
    }

    /// Until when no scan on a schedule starts, if none does at `now`:
    /// the last two times at which a scan was found to have had no end
    /// lie no more than [`A_DAY`] apart, and a day has not passed since
    /// the second.
    ///
    /// The registration is laid out to have Windows start a service
    /// that ended by itself twice in a day and not a third time. It
    /// does not say so yet. Once it does, a third scan that ends the
    /// service would leave the computer without the service until
    /// somebody starts it. Two schedules over one file would each end
    /// it twice, which is why this counts over all of them.
    ///
    /// As with a rest, a time that lies more than a day ahead of `now`
    /// was left by a wrong clock and holds nothing back: no scan waits
    /// for longer than two days from any look.
    #[must_use]
    pub fn none_until(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        let [first, second] = self.no_end[..] else {
            return None;
        };
        if second - first > A_DAY || second - now > A_DAY {
            return None;
        }
        let until = second + A_DAY;
        (now < until).then_some(until)
    }

    /// The same with one more time at which a scan was found to have
    /// had no end. The last two are kept.
    ///
    /// A time that lies more than [`A_DAY`] after `when` is forgotten
    /// first: a clock that was wrong wrote it, or the clock is wrong
    /// now. Kept, it would be the later of the two for as long as the
    /// clock does not come to it, every time that is written after it
    /// would lie more than a day before it, and
    /// [`none_until`](Self::none_until) would hold nothing back in all
    /// that time. A day is the measure that `none_until` has for a
    /// time that lies ahead, and a clock that was set back by less
    /// leaves what is kept as it is.
    #[must_use]
    pub fn with_no_end_at(&self, when: OffsetDateTime, by: &str) -> Self {
        let mut after = self.clone();
        by.clone_into(&mut after.by);
        after.no_end.retain(|kept| *kept - when <= A_DAY);
        after.no_end.push(when);
        after.no_end.sort_unstable();
        if after.no_end.len() > 2 {
            after.no_end.remove(0);
        }
        after
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::state::Part;

    fn at(written: &str) -> TimeOfDay {
        written.parse().unwrap()
    }

    fn moment(written: &str) -> Moment {
        written.parse().unwrap()
    }

    fn utc(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).unwrap()
    }

    fn folder(names: &[&str]) -> Folder {
        Folder {
            volume: "/dev/one".to_owned(),
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            written: format!("/{}", names.join("/")),
        }
    }

    fn everything(schedules: &Schedules, days: Days, time: &str) -> (Schedules, u64) {
        schedules
            .with(
                days,
                at(time),
                What::Everything,
                "2026-12-24T10:00:00Z",
                "somebody",
            )
            .unwrap()
    }

    /// A file of schedules as JSON, with one schedule that is as it
    /// should be: a test changes one thing in it.
    fn a_file() -> Value {
        json!({
            "next": 3,
            "schedules": [{
                "id": 2,
                "days": "sunday",
                "at": "03:00",
                "what": {"folders": [
                    {"volume": "/dev/one", "names": ["home", "a"], "as": "/home/a"}
                ]},
                "set": "2026-12-24T10:00:00Z",
                "by": "somebody"
            }]
        })
    }

    #[test]
    fn the_first_schedule_is_number_one_and_a_number_is_not_given_out_twice() {
        let none = Schedules::default();
        assert!(none.schedules().is_empty());
        let (one, first) = everything(&none, Days::Daily, "03:00");
        assert_eq!(first, 1);
        let (two, second) = everything(&one, Days::Sunday, "04:30");
        assert_eq!(second, 2);
        assert_eq!(
            two.schedules()
                .iter()
                .map(|schedule| (schedule.id, schedule.days, schedule.at))
                .collect::<Vec<_>>(),
            [
                (1, Days::Daily, at("03:00")),
                (2, Days::Sunday, at("04:30"))
            ]
        );
        assert_eq!(two.get(2).map(|schedule| schedule.days), Some(Days::Sunday));
        assert!(two.get(3).is_none());
        // The newest is taken back, and the next one does not get its
        // number: what the service remembers under 2 is about the
        // schedule that is gone.
        let (after, taken) = two.without(2).unwrap();
        assert_eq!(taken.id, 2);
        assert_eq!(after.schedules().len(), 1);
        assert!(after.without(2).is_none());
        let (again, third) = everything(&after, Days::Monday, "05:00");
        assert_eq!(third, 3);
        assert_eq!(
            again
                .schedules()
                .iter()
                .map(|schedule| schedule.id)
                .collect::<Vec<_>>(),
            [1, 3]
        );
        // What was there is not changed by any of it.
        assert_eq!(two.schedules().len(), 2);
        assert!(none.schedules().is_empty());
    }

    #[test]
    fn there_are_sixteen_schedules_at_the_most_and_sixteen_folders_in_one() {
        let mut schedules = Schedules::default();
        for _ in 0..MAX_SCHEDULES {
            schedules = everything(&schedules, Days::Daily, "03:00").0;
        }
        assert_eq!(schedules.schedules().len(), 16);
        assert_eq!(
            schedules
                .with(Days::Daily, at("03:00"), What::Everything, "", "")
                .unwrap_err(),
            NotSet::Full
        );
        // One is taken back, and there is room for one.
        let (fewer, _) = schedules.without(7).unwrap();
        assert_eq!(everything(&fewer, Days::Daily, "03:00").1, 17);

        let names: Vec<String> = (0..=MAX_FOLDERS).map(|n| format!("f{n}")).collect();
        let many: Vec<Folder> = names.iter().map(|name| folder(&[name.as_str()])).collect();
        let none = Schedules::default();
        let with = |folders: &[Folder]| {
            none.with(
                Days::Daily,
                at("03:00"),
                What::Folders(folders.to_vec()),
                "",
                "",
            )
        };
        assert_eq!(with(&many).unwrap_err(), NotSet::TooManyFolders);
        assert_eq!(with(&[]).unwrap_err(), NotSet::NoFolders);
        let (set, _) = with(&many[..MAX_FOLDERS]).unwrap();
        let What::Folders(kept) = &set.schedules()[0].what else {
            panic!("the schedule names folders");
        };
        assert_eq!(kept.len(), 16);
        // What is refused for its folders is refused for them also when
        // there is no room: the answer that helps comes first.
        assert_eq!(
            schedules
                .with(Days::Daily, at("03:00"), What::Folders(Vec::new()), "", "")
                .unwrap_err(),
            NotSet::NoFolders
        );
    }

    #[test]
    fn a_folder_that_is_named_by_two_paths_is_in_a_schedule_once() {
        let mut twice = folder(&["home", "a"]);
        twice.written = "/link/to/a".to_owned();
        let (set, _) = Schedules::default()
            .with(
                Days::Daily,
                at("03:00"),
                What::Folders(vec![
                    folder(&["home", "a"]),
                    folder(&["home", "b"]),
                    twice.clone(),
                ]),
                "",
                "",
            )
            .unwrap();
        assert_eq!(
            set.schedules()[0].what,
            What::Folders(vec![folder(&["home", "a"]), folder(&["home", "b"])])
        );
        // Seventeen paths to sixteen places are sixteen folders.
        let names: Vec<String> = (0..MAX_FOLDERS).map(|n| format!("f{n}")).collect();
        let mut folders: Vec<Folder> = names.iter().map(|name| folder(&[name.as_str()])).collect();
        folders.push(folders[0].clone());
        assert!(
            Schedules::default()
                .with(Days::Daily, at("03:00"), What::Folders(folders), "", "")
                .is_ok()
        );
        // The same names on another volume are another place.
        let mut elsewhere = folder(&["home", "a"]);
        elsewhere.volume = "/dev/two".to_owned();
        let (set, _) = Schedules::default()
            .with(
                Days::Daily,
                at("03:00"),
                What::Folders(vec![folder(&["home", "a"]), elsewhere]),
                "",
                "",
            )
            .unwrap();
        let What::Folders(kept) = &set.schedules()[0].what else {
            panic!("the schedule names folders");
        };
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn the_file_of_the_schedules_is_laid_out_as_a_person_would_write_one() {
        let (one, _) = everything(&Schedules::default(), Days::Daily, "03:00");
        let (two, _) = one
            .with(
                Days::Sunday,
                at("23:59"),
                What::Folders(vec![folder(&["home", "a"])]),
                "2026-12-24T11:00:00Z",
                "S-1-5-21-1-2-3-1001",
            )
            .unwrap();
        assert_eq!(
            serde_json::to_value(&two).unwrap(),
            json!({
                "next": 3,
                "schedules": [
                    {
                        "id": 1,
                        "days": "daily",
                        "at": "03:00",
                        "what": "everything",
                        "set": "2026-12-24T10:00:00Z",
                        "by": "somebody"
                    },
                    {
                        "id": 2,
                        "days": "sunday",
                        "at": "23:59",
                        "what": {"folders": [
                            {"volume": "/dev/one", "names": ["home", "a"], "as": "/home/a"}
                        ]},
                        "set": "2026-12-24T11:00:00Z",
                        "by": "S-1-5-21-1-2-3-1001"
                    }
                ]
            })
        );
        // And it is read back as what was set.
        let read: Schedules = serde_json::from_value(serde_json::to_value(&two).unwrap()).unwrap();
        assert_eq!(read, two);
        assert_eq!(
            serde_json::from_value::<Schedules>(a_file())
                .unwrap()
                .schedules()[0]
                .id,
            2
        );
    }

    #[test]
    fn what_was_set_is_there_for_the_next_run_and_a_broken_file_means_no_schedule() {
        let dir = tempfile::tempdir().unwrap();
        let mut part: Part<Schedules> = Part::load(dir.path());
        assert!(part.get().schedules().is_empty());
        let (one, _) = everything(part.get(), Days::Daily, "03:00");
        part.set(one.clone()).unwrap();
        assert!(dir.path().join("schedules.json").is_file());
        let again: Part<Schedules> = Part::load(dir.path());
        assert_eq!(again.get(), &one);
        assert!(again.notes().is_empty());

        // A file with a schedule that the service could not have
        // written is put aside, and then there is no schedule: none of
        // the others in the file runs either.
        let mut broken = a_file();
        broken["layout"] = json!(1);
        broken["schedules"][0]["id"] = json!(0);
        std::fs::write(
            dir.path().join("schedules.json"),
            serde_json::to_vec(&broken).unwrap(),
        )
        .unwrap();
        let after: Part<Schedules> = Part::load(dir.path());
        assert!(after.get().schedules().is_empty());
        let notes = after.notes().join(" | ");
        assert!(notes.contains("the schedules"), "{notes}");
        assert!(after.just_put_aside().is_some());
    }

    #[test]
    fn a_file_of_schedules_that_the_service_could_not_have_written_is_not_used() {
        let refused = |change: &dyn Fn(&mut Value), why: &str| {
            let mut file = a_file();
            change(&mut file);
            let error = serde_json::from_value::<Schedules>(file.clone())
                .err()
                .unwrap_or_else(|| panic!("this file was taken: {file}"))
                .to_string();
            assert!(error.contains(why), "{error:?} does not say {why:?}");
        };
        // The file as it is is taken: what follows is each one change.
        serde_json::from_value::<Schedules>(a_file()).unwrap();

        refused(
            &|file| file["schedules"][0]["id"] = json!(0),
            "has a number that was not given out",
        );
        refused(
            &|file| file["schedules"][0]["id"] = json!(3),
            "has a number that was not given out",
        );
        // The last number that there is has none after it for the
        // next schedule. The one before it is a number like any other.
        refused(
            &|file| file["next"] = json!(u64::MAX),
            "the next number that it would give out is the last that there is",
        );
        refused(
            &|file| {
                let twin = file["schedules"][0].clone();
                file["schedules"].as_array_mut().unwrap().push(twin);
            },
            "the schedule with the number 2 is there twice",
        );
        refused(
            &|file| {
                let one = file["schedules"][0].clone();
                let many: Vec<Value> = (1..=17)
                    .map(|id| {
                        let mut schedule = one.clone();
                        schedule["id"] = json!(id);
                        schedule
                    })
                    .collect();
                file["schedules"] = json!(many);
                file["next"] = json!(18);
            },
            "it has 17 schedules, and there can be 16",
        );
        refused(
            &|file| file["schedules"][0]["what"]["folders"] = json!([]),
            "names no folder",
        );
        refused(
            &|file| {
                let one = file["schedules"][0]["what"]["folders"][0].clone();
                let many: Vec<Value> = (0..17)
                    .map(|n| {
                        let mut folder = one.clone();
                        folder["names"] = json!([format!("f{n}")]);
                        folder
                    })
                    .collect();
                file["schedules"][0]["what"]["folders"] = json!(many);
            },
            "names more folders than a schedule takes",
        );
        refused(
            &|file| file["schedules"][0]["what"]["folders"][0]["volume"] = json!(""),
            "has a folder that names no volume",
        );
        refused(
            &|file| file["schedules"][0]["what"]["folders"][0]["volume"] = json!("a\0b"),
            "has a folder that names no volume",
        );
        for name in ["", ".", "..", "a/b", "a\0"] {
            refused(
                &|file| file["schedules"][0]["what"]["folders"][0]["names"] = json!(["home", name]),
                "has a folder with a name on its way that is no name of a file",
            );
        }
        refused(
            &|file| {
                file["schedules"][0]["what"]["folders"][0]["names"] =
                    json!(vec!["n".repeat(200); 10]);
            },
            "has a folder with a place that is longer than a schedule takes",
        );
        refused(
            &|file| {
                file["schedules"][0]["what"]["folders"][0]["as"] = json!("p".repeat(2001));
            },
            "has a field that is longer than a schedule takes",
        );
        refused(
            &|file| file["schedules"][0]["set"] = json!("t".repeat(65)),
            "has a field that is longer than a schedule takes",
        );
        refused(
            &|file| file["schedules"][0]["by"] = json!("u".repeat(513)),
            "has a field that is longer than a schedule takes",
        );
        // What is exactly as large as it may be is taken: sixteen
        // schedules, sixteen folders, a place and a path of 2,000 bytes
        // (the volume here is 8, and a name counts one more than its
        // length), and the two short fields at their bounds.
        let taken = |change: &dyn Fn(&mut Value)| {
            let mut file = a_file();
            change(&mut file);
            serde_json::from_value::<Schedules>(file.clone())
                .unwrap_or_else(|error| panic!("this file was refused ({error}): {file}"))
        };
        let full = taken(&|file| {
            let one = file["schedules"][0].clone();
            let many: Vec<Value> = (1..=16)
                .map(|id| {
                    let mut schedule = one.clone();
                    schedule["id"] = json!(id);
                    schedule
                })
                .collect();
            file["schedules"] = json!(many);
            file["next"] = json!(17);
        });
        assert_eq!(full.schedules().len(), MAX_SCHEDULES);
        taken(&|file| {
            let one = file["schedules"][0]["what"]["folders"][0].clone();
            let many: Vec<Value> = (0..16)
                .map(|n| {
                    let mut folder = one.clone();
                    folder["names"] = json!([format!("f{n}")]);
                    folder
                })
                .collect();
            file["schedules"][0]["what"]["folders"] = json!(many);
        });
        taken(&|file| {
            file["schedules"][0]["what"]["folders"][0]["names"] = json!(["n".repeat(1991)]);
        });
        refused(
            &|file| {
                file["schedules"][0]["what"]["folders"][0]["names"] = json!(["n".repeat(1992)]);
            },
            "has a folder with a place that is longer than a schedule takes",
        );
        taken(&|file| {
            file["schedules"][0]["what"]["folders"][0]["as"] = json!("p".repeat(2000));
        });
        taken(&|file| file["schedules"][0]["set"] = json!("t".repeat(64)));
        taken(&|file| file["schedules"][0]["by"] = json!("u".repeat(512)));
        // And the number before the last that there is: the schedule
        // that is set then gets it, and that is the end of the numbers.
        let last = taken(&|file| file["next"] = json!(u64::MAX - 1));
        let (after, id) = last
            .with(Days::Daily, at("03:00"), What::Everything, "then", "uid 0")
            .unwrap();
        assert_eq!(id, u64::MAX - 1);
        assert!(
            serde_json::from_value::<Schedules>(serde_json::to_value(&after).unwrap()).is_err(),
            "a file whose next number is the last that there is was taken"
        );
        // What the reader of the fields refuses by itself: a time that
        // no clock shows, days that are none, a field that this program
        // does not know, and a field that is missing.
        refused(&|file| file["schedules"][0]["at"] = json!("24:00"), "");
        refused(&|file| file["schedules"][0]["at"] = json!("3:00"), "");
        refused(&|file| file["schedules"][0]["days"] = json!("weekly"), "");
        refused(&|file| file["schedules"][0]["what"] = json!("nothing"), "");
        refused(&|file| file["schedules"][0]["more"] = json!(1), "more");
        refused(&|file| file["more"] = json!(1), "more");
        refused(
            &|file| {
                file["schedules"][0]["what"]["folders"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("names");
            },
            "names",
        );
        refused(
            &|file| {
                file.as_object_mut().unwrap().remove("next");
            },
            "next",
        );
    }

    #[test]
    fn a_moment_is_written_as_a_date_and_a_time_of_day() {
        for written in [
            "2026-12-24 03:00",
            "2024-02-29 23:59",
            "0001-01-01 00:00",
            "9999-12-31 23:59",
        ] {
            let read = moment(written);
            assert_eq!(read.to_string(), written);
            assert_eq!(serde_json::to_value(read).unwrap(), json!(written));
            assert_eq!(
                serde_json::from_value::<Moment>(json!(written)).unwrap(),
                read
            );
        }
        let read = moment("2026-12-24 03:07");
        assert_eq!(
            (
                read.date().year(),
                u8::from(read.date().month()),
                read.date().day()
            ),
            (2026, 12, 24)
        );
        assert_eq!(read.at(), at("03:07"));
        assert_eq!(Moment::new(2026, 12, 24, at("03:07")), Some(read));
    }

    #[test]
    fn what_is_no_moment_is_refused() {
        for written in [
            "",
            "2026-12-24",
            "03:00",
            "2026-12-24T03:00",
            "2026-12-24  03:00",
            "2026-12-24 3:00",
            "2026-12-24 03:00 ",
            " 2026-12-24 03:00",
            "2026-12-24 03:00:00",
            "26-12-24 03:00",
            "2026/12/24 03:00",
            "2026/12-24 03:00",
            "2026-12/24 03:00",
            "2026-13-01 03:00",
            "2026-00-10 03:00",
            "2026-12-00 03:00",
            "2026-12-32 03:00",
            // A day that the month does not have, and one that this
            // year's February does not have.
            "2026-11-31 03:00",
            "2026-02-29 03:00",
            "2026-12-24 24:00",
            "0000-01-01 03:00",
            "+026-12-24 03:00",
            "-026-12-24 03:00",
            "2026-1a-24 03:00",
            // Sixteen bytes that are not sixteen characters, with the
            // odd one in the date and in the time of day.
            "20é6-12-24 03:0",
            "2026-12-24 é3:0",
            // And sixteen characters that are more bytes.
            "٢٠٢٦-12-24 03:00",
        ] {
            assert_eq!(written.parse::<Moment>(), Err(NotAMoment), "{written:?}");
            assert!(
                serde_json::from_value::<Moment>(json!(written)).is_err(),
                "{written:?}"
            );
        }
        assert_eq!(Moment::new(0, 1, 1, at("00:00")), None);
        assert_eq!(Moment::new(10_000, 1, 1, at("00:00")), None);
        assert_eq!(Moment::new(-1, 1, 1, at("00:00")), None);
        assert_eq!(Moment::new(2026, 2, 29, at("00:00")), None);
        assert_eq!(Moment::new(2026, 13, 1, at("00:00")), None);
    }

    #[test]
    fn moments_are_compared_as_what_they_are_called() {
        assert!(moment("2026-12-24 03:00") < moment("2026-12-24 03:01"));
        assert!(moment("2026-12-24 23:59") < moment("2026-12-25 00:00"));
        // The date counts before the time of day.
        assert!(moment("2026-12-24 23:59") < moment("2026-12-25 03:00"));
        assert!(moment("2026-12-31 23:59") < moment("2027-01-01 00:00"));
        assert!(moment("2026-09-30 12:00") < moment("2026-10-01 00:00"));
        assert_eq!(moment("2026-12-24 03:00"), moment("2026-12-24 03:00"));
    }

    #[test]
    fn a_daily_schedule_has_reached_todays_time_or_yesterdays() {
        let reached = |now: &str| last_reached(Days::Daily, at("03:00"), moment(now)).unwrap();
        // Before the time: yesterday's. At it and after it: today's.
        assert_eq!(reached("2026-12-24 00:00"), moment("2026-12-23 03:00"));
        assert_eq!(reached("2026-12-24 02:59"), moment("2026-12-23 03:00"));
        assert_eq!(reached("2026-12-24 03:00"), moment("2026-12-24 03:00"));
        assert_eq!(reached("2026-12-24 03:01"), moment("2026-12-24 03:00"));
        assert_eq!(reached("2026-12-24 23:59"), moment("2026-12-24 03:00"));
        // Over the first of a month, of a year, and of a March.
        assert_eq!(reached("2026-12-01 01:00"), moment("2026-11-30 03:00"));
        assert_eq!(reached("2027-01-01 01:00"), moment("2026-12-31 03:00"));
        assert_eq!(reached("2024-03-01 01:00"), moment("2024-02-29 03:00"));
        assert_eq!(reached("2026-03-01 01:00"), moment("2026-02-28 03:00"));
        // A schedule for midnight has always reached today's.
        assert_eq!(
            last_reached(Days::Daily, at("00:00"), moment("2026-12-24 00:00")),
            Some(moment("2026-12-24 00:00"))
        );
        // And one for the last minute of the day has reached it only
        // in that minute.
        assert_eq!(
            last_reached(Days::Daily, at("23:59"), moment("2026-12-24 23:58")),
            Some(moment("2026-12-23 23:59"))
        );
        assert_eq!(
            last_reached(Days::Daily, at("23:59"), moment("2026-12-24 23:59")),
            Some(moment("2026-12-24 23:59"))
        );
    }

    #[test]
    fn a_weekly_schedule_has_reached_the_last_such_day_at_its_time() {
        // The 20th of December 2026 is a Sunday.
        assert_eq!(moment("2026-12-20 00:00").date().weekday(), Weekday::Sunday);
        let reached = |now: &str| last_reached(Days::Sunday, at("03:00"), moment(now)).unwrap();
        // On the day, before the time: the Sunday a week before.
        assert_eq!(reached("2026-12-20 02:59"), moment("2026-12-13 03:00"));
        assert_eq!(reached("2026-12-20 03:00"), moment("2026-12-20 03:00"));
        assert_eq!(reached("2026-12-20 23:59"), moment("2026-12-20 03:00"));
        // On each day after it, at any time of day: that Sunday.
        for day in 21..=26 {
            for time in ["00:00", "02:59", "03:00", "12:00"] {
                assert_eq!(
                    reached(&format!("2026-12-{day} {time}")),
                    moment("2026-12-20 03:00"),
                    "on the {day}th at {time}"
                );
            }
        }
        assert_eq!(reached("2026-12-27 02:59"), moment("2026-12-20 03:00"));
        assert_eq!(reached("2026-12-27 03:00"), moment("2026-12-27 03:00"));
        // Over the first of a year: the 3rd of January 2027 is a
        // Sunday, and the one before it is in the year before.
        assert_eq!(reached("2027-01-02 12:00"), moment("2026-12-27 03:00"));
        // Every day of the week, asked on a Wednesday at noon.
        let on_wednesday = moment("2026-12-23 12:00");
        for (days, day) in [
            (Days::Thursday, 17),
            (Days::Friday, 18),
            (Days::Saturday, 19),
            (Days::Sunday, 20),
            (Days::Monday, 21),
            (Days::Tuesday, 22),
            (Days::Wednesday, 23),
        ] {
            assert_eq!(
                last_reached(days, at("03:00"), on_wednesday),
                Some(moment(&format!("2026-12-{day} 03:00"))),
                "{days}"
            );
        }
    }

    /// What is due for a schedule for `days` at `time` that remembers
    /// `served`, at a look at a clock that shows `now`.
    fn due_at(days: Days, time: &str, served: &str, now: &str) -> Due {
        due(days, at(time), moment(served), moment(now))
    }

    #[test]
    fn the_rule_for_moments_row_by_row() {
        let is_due = |when: &str| Due::Moment(moment(when));

        // Before its time, at it, and after it.
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-23 03:00", "2026-12-24 02:59"),
            Due::Nothing
        );
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-23 03:00", "2026-12-24 03:00"),
            is_due("2026-12-24 03:00")
        );
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-24 03:00", "2026-12-24 03:01"),
            Due::Nothing
        );

        // The computer was off for days: one moment is due at the
        // first look, the last one, however many were missed.
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-20 03:00", "2026-12-24 10:00"),
            is_due("2026-12-24 03:00")
        );
        // The 24th is a Thursday. A schedule for Sundays that was last
        // served three Sundays ago is due for the last Sunday.
        assert_eq!(
            due_at(
                Days::Sunday,
                "03:00",
                "2026-11-29 03:00",
                "2026-12-24 10:00"
            ),
            is_due("2026-12-20 03:00")
        );
        assert_eq!(
            due_at(
                Days::Sunday,
                "03:00",
                "2026-12-20 03:00",
                "2026-12-24 10:00"
            ),
            Due::Nothing
        );

        // The clocks go back in the night and 02:30 comes twice: the
        // second is called what the first was, and that was served.
        assert_eq!(
            due_at(Days::Daily, "02:30", "2026-10-25 02:30", "2026-10-25 02:30"),
            Due::Nothing
        );
        assert_eq!(
            due_at(Days::Daily, "02:30", "2026-10-25 02:30", "2026-10-25 02:00"),
            Due::Nothing
        );
        // The clocks go forward and the night has no 02:30: at 03:00
        // the clock has passed it.
        assert_eq!(
            due_at(Days::Daily, "02:30", "2026-03-28 02:30", "2026-03-29 01:59"),
            Due::Nothing
        );
        assert_eq!(
            due_at(Days::Daily, "02:30", "2026-03-28 02:30", "2026-03-29 03:00"),
            is_due("2026-03-29 02:30")
        );

        // Somebody sets the clock forward by a year: one moment is due.
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-23 03:00", "2027-12-24 05:00"),
            is_due("2027-12-24 03:00")
        );
        // Somebody sets it back by a day: nothing is due until the
        // clock passes the moment that was served.
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-24 03:00", "2026-12-23 10:00"),
            Due::Nothing
        );
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-24 03:00", "2026-12-24 03:00"),
            Due::Nothing
        );
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-24 03:00", "2026-12-25 03:00"),
            is_due("2026-12-25 03:00")
        );

        // A user far in the west, at 02:00 of the 24th, with the 03:00
        // of the 23rd served, sets a zone far in the east: the clock
        // shows 04:00 of the 25th, and its 03:00 is due.
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-23 03:00", "2026-12-25 04:00"),
            is_due("2026-12-25 03:00")
        );
        // Back in the west, the 03:00 of the 24th is earlier than what
        // was served, and so is the 25th's when it comes: two dates,
        // one scan. The 26th's is due.
        for west in ["2026-12-24 02:01", "2026-12-24 03:00", "2026-12-25 03:00"] {
            assert_eq!(
                due_at(Days::Daily, "03:00", "2026-12-25 03:00", west),
                Due::Nothing,
                "{west}"
            );
        }
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-25 03:00", "2026-12-26 03:00"),
            is_due("2026-12-26 03:00")
        );

        // Where the calendar ends, nothing was reached.
        assert_eq!(
            due_at(Days::Daily, "03:00", "0001-01-01 03:00", "0001-01-01 02:00"),
            Due::Nothing
        );
    }

    #[test]
    fn a_moment_served_by_a_wrong_clock_lies_further_ahead_than_a_turn_and_26_hours() {
        // A clock that showed the next year served a moment there, and
        // shows this year again: the schedule counts as served up to
        // the last moment before now, and runs at its next time.
        assert_eq!(
            due_at(Days::Daily, "03:00", "2027-12-24 03:00", "2026-12-24 10:00"),
            Due::ServedByAWrongClock(moment("2026-12-24 03:00"))
        );
        assert_eq!(
            due_at(
                Days::Sunday,
                "03:00",
                "2027-12-26 03:00",
                "2026-12-24 10:00"
            ),
            Due::ServedByAWrongClock(moment("2026-12-20 03:00"))
        );

        // Every day: a day and 26 hours ahead is what a clock that was
        // right can show, and a minute more is not.
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-26 03:00", "2026-12-24 01:00"),
            Due::Nothing
        );
        assert_eq!(
            due_at(Days::Daily, "03:00", "2026-12-26 03:00", "2026-12-24 00:59"),
            Due::ServedByAWrongClock(moment("2026-12-23 03:00"))
        );
        // Once a week: a week and 26 hours.
        assert_eq!(
            due_at(
                Days::Sunday,
                "03:00",
                "2027-01-03 03:00",
                "2026-12-26 01:00"
            ),
            Due::Nothing
        );
        assert_eq!(
            due_at(
                Days::Sunday,
                "03:00",
                "2027-01-03 03:00",
                "2026-12-26 00:59"
            ),
            Due::ServedByAWrongClock(moment("2026-12-20 03:00"))
        );
    }

    /// The moment that is so many minutes from the beginning of a
    /// calendar without zones: the other way round from
    /// [`Moment::minutes`].
    fn moment_at(minutes: i64) -> Moment {
        let date = Date::from_julian_day(i32::try_from(minutes.div_euclid(1440)).unwrap()).unwrap();
        let in_the_day = u8::try_from(minutes.rem_euclid(1440) / 60).unwrap();
        let in_the_hour = u8::try_from(minutes.rem_euclid(60)).unwrap();
        Moment::new(
            date.year(),
            u8::from(date.month()),
            date.day(),
            TimeOfDay::new(in_the_day, in_the_hour).unwrap(),
        )
        .unwrap()
    }

    /// A user who may set the zone of the clock can make two
    /// neighbouring moments into one, and never more than two; a scan
    /// can come up to 26 hours early; and no moment is served twice. So
    /// over a month in which the zone is set at random, a schedule for
    /// every day runs on no fewer than half of the days and on no more
    /// than two above them, and never because a clock was taken for a
    /// wrong one.
    #[test]
    fn changes_of_zone_at_random_over_a_month_take_no_more_than_every_second_scan() {
        const DAYS: i64 = 30;
        let begins = moment("2026-12-01 00:00").minutes();
        for seed in 1..=40_u64 {
            // A count that is good enough to make up zones with.
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut next = move || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            };
            // The zone, in minutes ahead of UTC: any quarter of an hour
            // between the two ends of the world.
            let any_zone = |made_up: u64| i64::try_from(made_up % 105).unwrap() * 15 - 12 * 60;
            let mut zone = any_zone(next());
            let mut served =
                last_reached(Days::Daily, at("03:00"), moment_at(begins + zone)).unwrap();
            let mut scans = 0;
            let mut every_served = vec![served];
            for minute in 0..DAYS * 1440 {
                // About four times a day, and for some seeds at every
                // look, the zone is another one.
                if seed % 8 == 0 || next() % 360 == 0 {
                    zone = any_zone(next());
                }
                match due(
                    Days::Daily,
                    at("03:00"),
                    served,
                    moment_at(begins + minute + zone),
                ) {
                    Due::Nothing => {}
                    Due::Moment(now_served) => {
                        assert!(now_served > served);
                        served = now_served;
                        every_served.push(served);
                        scans += 1;
                    }
                    Due::ServedByAWrongClock(_) => {
                        panic!(
                            "seed {seed}, minute {minute}: a change of zone was taken for a wrong clock"
                        )
                    }
                }
            }
            assert!(
                scans * 2 >= DAYS && scans <= DAYS + 2,
                "seed {seed}: {scans} scans in {DAYS} days"
            );
            // No moment twice.
            assert!(every_served.windows(2).all(|pair| pair[0] < pair[1]));
        }
    }

    /// The one who does it on purpose: far in the west, an hour before
    /// the time of day, the zone is set far in the east, where the
    /// clock shows the next day and an hour after the time. That day's
    /// moment is served, 25 hours early, and back in the west this
    /// day's moment and the next day's are both no later than it: two
    /// dates, one scan. Done on every second day, every second moment
    /// is lost, and no more than that can be. Done every day, a scan
    /// runs every day, each a day early.
    #[test]
    fn a_zone_that_is_moved_to_lose_scans_loses_every_second_one_and_no_more() {
        const DAYS: i64 = 30;
        let (west, east) = (-12 * 60, 14 * 60);
        // Noon in UTC is midnight far in the west.
        let begins = moment("2026-12-01 12:00").minutes();
        let time = at("03:00");
        let scans_when = |on_which_days: i64| {
            let mut served = last_reached(Days::Daily, time, moment_at(begins + west)).unwrap();
            let mut scans = 0;
            for minute in 0..DAYS * 1440 {
                let in_utc = begins + minute;
                let west_shows = moment_at(in_utc + west);
                let a_day_for_it = (minute / 1440) % on_which_days == 0;
                let zone = if a_day_for_it && west_shows.at() == at("02:00") {
                    east
                } else {
                    west
                };
                match due(Days::Daily, time, served, moment_at(in_utc + zone)) {
                    Due::Nothing => {}
                    Due::Moment(now_served) => {
                        served = now_served;
                        scans += 1;
                    }
                    Due::ServedByAWrongClock(_) => panic!("minute {minute}"),
                }
            }
            scans
        };
        // Every second day: half of the scans.
        assert_eq!(scans_when(2), DAYS / 2);
        // Every day: as many scans as days, each for the next day's
        // moment.
        assert_eq!(scans_when(1), DAYS);
        // Every third day: two scans in three days.
        assert_eq!(scans_when(3), DAYS * 2 / 3);
    }

    #[test]
    fn under_a_zone_that_is_moved_at_every_look_a_scan_that_is_due_still_starts() {
        // Between UTC and an hour ahead of it, at every look for an
        // hour around the time of day: the first look at which the
        // clock shows 03:00 or later has the moment due.
        let begins = moment("2026-12-24 01:30").minutes();
        let time = at("03:00");
        let served = moment("2026-12-23 03:00");
        let mut first = None;
        for minute in 0..120 {
            let zone = if minute % 2 == 0 { 0 } else { 60 };
            let now = moment_at(begins + minute + zone);
            match due(Days::Daily, time, served, now) {
                Due::Nothing => assert!(first.is_none() || now.at() < time, "{now}"),
                Due::Moment(due) => {
                    assert_eq!(due, moment("2026-12-24 03:00"));
                    first.get_or_insert(now);
                }
                Due::ServedByAWrongClock(_) => panic!("{now}"),
            }
        }
        // 01:30 and thirty-one minutes, in the zone that is an hour
        // ahead: the clock shows 03:01.
        assert_eq!(first, Some(moment("2026-12-24 03:01")));
    }

    #[test]
    fn the_last_moment_reached_is_the_schedules_and_no_later_one_lies_before_now() {
        // Every minute of nine days, for every kind of schedule and
        // three times of day.
        for days in Days::ALL {
            for time in ["00:00", "03:00", "23:59"] {
                let time = at(time);
                let turn_minutes: i64 = if days == Days::Daily { 1440 } else { 7 * 1440 };
                for day in 10..19 {
                    for hour in 0..24 {
                        for minute in 0..60 {
                            let now =
                                Moment::new(2026, 12, day, TimeOfDay::new(hour, minute).unwrap())
                                    .unwrap();
                            let last = last_reached(days, time, now).unwrap();
                            // It is a moment of the schedule.
                            assert_eq!(last.at(), time);
                            if let Some(weekday) = weekday_of(days) {
                                assert_eq!(last.date().weekday(), weekday);
                            }
                            // The clock has reached it.
                            assert!(last <= now, "{last} is after {now}");
                            // And not the one after it: that lies one
                            // turn of the schedule later, counted on a
                            // calendar without zones.
                            let minutes = |moment: Moment| {
                                i64::from(moment.date().to_julian_day()) * 1440
                                    + i64::from(moment.at().hour()) * 60
                                    + i64::from(moment.at().minute())
                            };
                            assert!(
                                minutes(last) + turn_minutes > minutes(now),
                                "{days} {time}: a later moment than {last} lies before {now}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn where_the_calendar_ends_no_moment_was_reached() {
        // The first day of the year 1 has no day before it that a
        // moment can name.
        assert_eq!(
            last_reached(Days::Daily, at("03:00"), moment("0001-01-01 02:59")),
            None
        );
        assert_eq!(
            last_reached(Days::Daily, at("03:00"), moment("0001-01-01 03:00")),
            Some(moment("0001-01-01 03:00"))
        );
        // That day is a Monday, and no Sunday is before it.
        assert_eq!(moment("0001-01-01 00:00").date().weekday(), Weekday::Monday);
        assert_eq!(
            last_reached(Days::Sunday, at("03:00"), moment("0001-01-01 12:00")),
            None
        );
        assert_eq!(
            last_reached(Days::Monday, at("03:00"), moment("0001-01-01 12:00")),
            Some(moment("0001-01-01 03:00"))
        );
    }

    fn remembered() -> Remembered {
        Remembered {
            id: 2,
            moment: moment("2026-12-24 03:00"),
            scans: 1,
            last: Some(Scan {
                started: utc(1_798_081_200),
                ended: Some(End {
                    at: utc(1_798_084_800),
                    how: How::Finished,
                    not_scanned: 1,
                    nothing_scanned: false,
                }),
                cut_off: None,
            }),
            without_end: 0,
            rests_until: None,
            all_scanned: Some(utc(1_797_998_400)),
        }
    }

    /// A file of what is remembered, as JSON, that is as it should be.
    fn a_file_of_notes() -> Value {
        json!({
            "by": "0.1.0",
            "of": [{
                "id": 2,
                "moment": "2026-12-24 03:00",
                "scans": 1,
                "last": {
                    "started": "2026-12-24T03:00:00Z",
                    "ended": {
                        "at": "2026-12-24T04:00:00Z",
                        "how": "finished",
                        "not_scanned": 1,
                        "nothing_scanned": false
                    },
                    "cut_off": null
                },
                "without_end": 0,
                "rests_until": null,
                "all_scanned": "2026-12-23T04:00:00Z"
            }],
            "no_end": ["2026-12-20T03:10:00Z"]
        })
    }

    #[test]
    fn the_file_of_what_is_remembered_says_each_thing_in_words() {
        let served = Served::default()
            .with(remembered(), "0.1.0")
            .with_no_end_at(utc(1_797_736_200), "0.1.0");
        assert_eq!(serde_json::to_value(&served).unwrap(), a_file_of_notes());
        let read: Served = serde_json::from_value(a_file_of_notes()).unwrap();
        assert_eq!(read, served);
        assert_eq!(read.written_by(), "0.1.0");
        assert_eq!(read.of(2), Some(&remembered()));
        assert_eq!(read.of(1), None);
        assert_eq!(read.no_end(), [utc(1_797_736_200)]);
        // Every way in which a scan can end has a word of its own.
        for (how, word) in [
            (How::Finished, "finished"),
            (How::Failed, "failed"),
            (How::Stopped, "stopped"),
            (How::GivenUp, "given_up"),
            (How::WithTheService, "with_the_service"),
        ] {
            assert_eq!(serde_json::to_value(how).unwrap(), json!(word));
        }
        // A scan that runs, or that the service ended under, has no
        // end, and a schedule that was only set has no scan.
        let mut running = remembered();
        running.last.as_mut().unwrap().ended = None;
        running.rests_until = Some(utc(1_798_686_000));
        let value = serde_json::to_value(&running).unwrap();
        assert_eq!(value["last"]["ended"], Value::Null);
        assert_eq!(value["last"]["cut_off"], Value::Null);
        assert_eq!(value["rests_until"], json!("2026-12-31T03:00:00Z"));
        assert_eq!(
            serde_json::from_value::<Remembered>(value).unwrap(),
            running
        );
        // And one that the service found to have none says when it
        // found that.
        let found = running.found_cut_off(utc(1_798_081_500)).unwrap();
        let value = serde_json::to_value(&found).unwrap();
        assert_eq!(value["last"]["ended"], Value::Null);
        assert_eq!(value["last"]["cut_off"], json!("2026-12-24T03:05:00Z"));
        assert_eq!(serde_json::from_value::<Remembered>(value).unwrap(), found);
        let set = Remembered::served_up_to(5, moment("2026-12-23 03:00"));
        assert_eq!(
            serde_json::to_value(&set).unwrap(),
            json!({
                "id": 5,
                "moment": "2026-12-23 03:00",
                "scans": 0,
                "last": null,
                "without_end": 0,
                "rests_until": null,
                "all_scanned": null
            })
        );
    }

    #[test]
    fn what_is_remembered_is_there_for_the_next_run_and_without_its_file_nothing_is() {
        let dir = tempfile::tempdir().unwrap();
        let mut part: Part<Served> = Part::load(dir.path());
        assert_eq!(part.get(), &Served::default());
        assert!(part.get().of_all().is_empty());
        assert_eq!(part.get().written_by(), "");
        let served = part.get().with(remembered(), "0.1.0");
        part.set_by_the_service(served.clone()).unwrap();
        assert!(dir.path().join("served.json").is_file());
        let again: Part<Served> = Part::load(dir.path());
        assert_eq!(again.get(), &served);
        assert!(again.notes().is_empty());

        // A file that is not what it should be is put aside. Then
        // nothing is remembered: no schedule rests, and none has a scan
        // without an end.
        let mut broken = a_file_of_notes();
        broken["layout"] = json!(1);
        broken["of"][0]["id"] = json!(0);
        std::fs::write(
            dir.path().join("served.json"),
            serde_json::to_vec(&broken).unwrap(),
        )
        .unwrap();
        let after: Part<Served> = Part::load(dir.path());
        assert_eq!(after.get(), &Served::default());
        let notes = after.notes().join(" | ");
        assert!(
            notes.contains("the service's notes on its schedules"),
            "{notes}"
        );
    }

    #[test]
    fn notes_that_are_in_the_way_say_in_their_own_words_what_puts_a_new_file_in_their_place() {
        // A file of the notes that somebody else could have written,
        // and that cannot be put aside: nobody sets the notes as
        // themselves, so what is said about the file names the change
        // that does write them.
        let dir = tempfile::tempdir().unwrap();
        let mut part: Part<Served> = Part::load(dir.path());
        part.set_by_the_service(Served::default().with(remembered(), "0.1.0"))
            .unwrap();
        std::fs::write(
            dir.path().join(format!("served.json.broken-{}", u32::MAX)),
            "",
        )
        .unwrap();
        let open_to_others = |_: &std::path::Path| -> std::io::Result<Result<(), String>> {
            Ok(Err("the stand-in says that others can write it".to_owned()))
        };
        let part: Part<Served> =
            Part::load_with(dir.path(), std::time::Duration::ZERO, Some(&open_to_others));
        assert_eq!(part.get(), &Served::default());
        let crate::state::Standing::InTheWay(reason) = part.standing().clone() else {
            panic!("{:?}", part.standing());
        };
        assert_eq!(
            part.notes()[0],
            format!(
                "the file of the service's notes on its schedules could not be used \
                 ({reason}): no scan on a schedule starts. The next schedule \
                 that an administrator sets or takes back tries to put a new file in the \
                 place of served.json, and what that file holds is then gone"
            )
        );
    }

    #[test]
    fn notes_without_the_mark_of_a_scan_that_was_cut_off_go_the_way_of_a_file_that_cannot_be_used()
    {
        // A file as a build wrote it that did not have the mark yet.
        // No such build was given to anybody, and the layout's number
        // is the same: the file is not read as one whose scans were
        // never found cut off. It is put aside, and nothing is
        // remembered.
        let dir = tempfile::tempdir().unwrap();
        let mut file = a_file_of_notes();
        file["layout"] = json!(1);
        file["of"][0]["last"]
            .as_object_mut()
            .unwrap()
            .remove("cut_off");
        std::fs::write(
            dir.path().join("served.json"),
            serde_json::to_string_pretty(&file).unwrap(),
        )
        .unwrap();
        let part: Part<Served> = Part::load(dir.path());
        assert_eq!(part.get(), &Served::default());
        assert_eq!(part.standing(), &crate::state::Standing::Sound);
        let (name, what) = part.just_put_aside().unwrap();
        assert_eq!(name, "served.json.broken-1");
        assert!(what.contains("cut_off"), "{what}");
        // With the mark it is read.
        file["of"][0]["last"]["cut_off"] = json!(null);
        std::fs::write(
            dir.path().join("served.json"),
            serde_json::to_string_pretty(&file).unwrap(),
        )
        .unwrap();
        let part: Part<Served> = Part::load(dir.path());
        assert_eq!(part.get().of(2), Some(&remembered()));
    }

    #[test]
    fn notes_that_could_not_be_read_say_that_they_are_read_again_and_are() {
        // A file of the notes that the look could not look at when the
        // service started, as one that another program holds: nothing
        // of it is used, it is left as it is, and what is said of it
        // says what the service does about it by itself.
        let dir = tempfile::tempdir().unwrap();
        let mut part: Part<Served> = Part::load(dir.path());
        let noted = Served::default().with(remembered(), "0.1.0");
        part.set_by_the_service(noted.clone()).unwrap();
        let held = |_: &std::path::Path| -> std::io::Result<Result<(), String>> {
            Err(std::io::Error::other("the stand-in holds it"))
        };
        let passes = |_: &std::path::Path| -> std::io::Result<Result<(), String>> { Ok(Ok(())) };
        let mut part: Part<Served> =
            Part::load_with(dir.path(), std::time::Duration::ZERO, Some(&held));
        assert_eq!(part.get(), &Served::default());
        assert_eq!(
            part.notes(),
            [
                "the service's notes on its schedules could not be read (the stand-in holds \
                 it): no scan on a schedule starts until they could be, the service reads \
                 them again with every look at its clock, and the file served.json is left \
                 as it is"
            ]
        );
        // Read again while it is held: nothing changes.
        assert!(!part.read_again(Some(&held)));
        assert_eq!(part.get(), &Served::default());
        assert!(part.can_be_set().is_err());
        // And once it can be read, it is what was written.
        assert!(part.read_again(Some(&passes)));
        assert_eq!(part.get(), &noted);
        assert_eq!(part.standing(), &crate::state::Standing::Sound);
        assert_eq!(part.notes(), [""; 0]);
        // A part that is as it should be is not read again: what the
        // service holds is what it wrote.
        std::fs::remove_file(dir.path().join("served.json")).unwrap();
        assert!(!part.read_again(Some(&passes)));
        assert_eq!(part.get(), &noted);
        // Nor where its file could not be looked at now: nothing asks.
        part.set_by_the_service(noted.clone()).unwrap();
        assert!(!part.read_again(Some(&held)));
        assert_eq!(part.get(), &noted);
        assert_eq!(part.standing(), &crate::state::Standing::Sound);
        assert_eq!(part.notes(), [""; 0]);
    }

    #[test]
    fn notes_that_are_in_the_way_are_tried_to_be_put_aside_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut part: Part<Served> = Part::load(dir.path());
        part.set_by_the_service(Served::default().with(remembered(), "0.1.0"))
            .unwrap();
        // The last number that a file put aside can have is taken, so
        // the file cannot be put aside.
        let taken = dir.path().join(format!("served.json.broken-{}", u32::MAX));
        std::fs::write(&taken, "").unwrap();
        let open_to_others = |_: &std::path::Path| -> std::io::Result<Result<(), String>> {
            Ok(Err("the stand-in says that others can write it".to_owned()))
        };
        let mut part: Part<Served> =
            Part::load_with(dir.path(), std::time::Duration::ZERO, Some(&open_to_others));
        assert!(matches!(
            part.standing(),
            crate::state::Standing::InTheWay(_)
        ));
        // Tried again, and still not to be put aside: as before.
        assert!(!part.read_again(Some(&open_to_others)));
        assert!(matches!(
            part.standing(),
            crate::state::Standing::InTheWay(_)
        ));
        assert!(dir.path().join("served.json").exists());
        // Once it can be put aside, it is, and nothing of it is used.
        std::fs::remove_file(&taken).unwrap();
        assert!(part.read_again(Some(&open_to_others)));
        assert_eq!(part.standing(), &crate::state::Standing::Sound);
        assert_eq!(part.get(), &Served::default());
        let (name, what) = part.just_put_aside().unwrap();
        assert_eq!(name, "served.json.broken-1");
        assert!(what.contains("the stand-in says that others can write it"));
        assert!(!dir.path().join("served.json").exists());
        assert!(dir.path().join("served.json.broken-1").exists());
    }

    #[test]
    fn a_file_of_notes_that_the_service_could_not_have_written_is_not_used() {
        let refused = |change: &dyn Fn(&mut Value), why: &str| {
            let mut file = a_file_of_notes();
            change(&mut file);
            let error = serde_json::from_value::<Served>(file.clone())
                .err()
                .unwrap_or_else(|| panic!("this file was taken: {file}"))
                .to_string();
            assert!(error.contains(why), "{error:?} does not say {why:?}");
        };
        serde_json::from_value::<Served>(a_file_of_notes()).unwrap();

        refused(
            &|file| file["of"][0]["id"] = json!(0),
            "the number 0, which none has",
        );
        refused(
            &|file| {
                let twin = file["of"][0].clone();
                file["of"].as_array_mut().unwrap().push(twin);
            },
            "is out of its order or there twice",
        );
        refused(
            &|file| {
                let mut before = file["of"][0].clone();
                before["id"] = json!(1);
                file["of"].as_array_mut().unwrap().push(before);
            },
            "about the schedule with the number 1 is out of its order or there twice",
        );
        refused(
            &|file| {
                let one = file["of"][0].clone();
                let many: Vec<Value> = (1..=65)
                    .map(|id| {
                        let mut entry = one.clone();
                        entry["id"] = json!(id);
                        entry
                    })
                    .collect();
                file["of"] = json!(many);
            },
            "it remembers 65 schedules",
        );
        refused(
            &|file| file["by"] = json!("v".repeat(65)),
            "a version that is longer than a version is",
        );
        let mut long = a_file_of_notes();
        long["by"] = json!("v".repeat(64));
        assert_eq!(
            serde_json::from_value::<Served>(long)
                .unwrap()
                .written_by()
                .len(),
            64
        );
        refused(
            &|file| {
                file["no_end"] = json!([
                    "2026-12-20T03:10:00Z",
                    "2026-12-21T03:10:00Z",
                    "2026-12-22T03:10:00Z"
                ]);
            },
            "more than two times",
        );
        refused(
            &|file| file["no_end"] = json!(["2026-12-21T03:10:00Z", "2026-12-20T03:10:00Z"]),
            "out of their order",
        );
        // What the reader of the fields refuses by itself: a time or a
        // moment that is none, a way to end that is none, a field that
        // this program does not know, and a field that is missing,
        // also where what it says is "none".
        refused(&|file| file["no_end"] = json!(["yesterday"]), "");
        refused(
            &|file| file["of"][0]["moment"] = json!("2026-12-24T03:00"),
            "",
        );
        refused(
            &|file| file["of"][0]["last"]["started"] = json!("03:00"),
            "",
        );
        refused(&|file| file["of"][0]["rests_until"] = json!("never"), "");
        refused(
            &|file| file["of"][0]["last"]["cut_off"] = json!("in the night"),
            "",
        );
        refused(
            &|file| file["of"][0]["last"]["ended"]["how"] = json!("well"),
            "",
        );
        refused(&|file| file["of"][0]["more"] = json!(1), "more");
        refused(
            &|file| file["of"][0]["last"]["ended"]["more"] = json!(1),
            "more",
        );
        refused(&|file| file["more"] = json!(1), "more");
        for field in [
            "id",
            "moment",
            "scans",
            "last",
            "without_end",
            "rests_until",
            "all_scanned",
        ] {
            refused(
                &|file| {
                    file["of"][0].as_object_mut().unwrap().remove(field);
                },
                field,
            );
        }
        for field in ["started", "ended", "cut_off"] {
            refused(
                &|file| {
                    file["of"][0]["last"].as_object_mut().unwrap().remove(field);
                },
                field,
            );
        }
        refused(
            &|file| {
                file.as_object_mut().unwrap().remove("no_end");
            },
            "no_end",
        );
        // As many as there can be at the most are taken.
        let one = a_file_of_notes()["of"][0].clone();
        let many: Vec<Value> = (1..=64)
            .map(|id| {
                let mut entry = one.clone();
                entry["id"] = json!(id);
                entry
            })
            .collect();
        let mut file = a_file_of_notes();
        file["of"] = json!(many);
        assert_eq!(
            serde_json::from_value::<Served>(file)
                .unwrap()
                .of_all()
                .len(),
            MAX_REMEMBERED
        );
    }

    #[test]
    fn a_scan_is_counted_before_it_starts_and_its_end_is_written_to_that_scan_only() {
        let before = Remembered {
            all_scanned: Some(utc(50)),
            ..Remembered::served_up_to(3, moment("2026-12-23 03:00"))
        };
        // The start: the moment is served, the scan has no end, and it
        // is counted as one without an end before it has run.
        let started = before.with_a_scan_started(moment("2026-12-24 03:00"), utc(100));
        assert_eq!(
            started,
            Remembered {
                id: 3,
                moment: moment("2026-12-24 03:00"),
                scans: 1,
                last: Some(Scan {
                    started: utc(100),
                    ended: None,
                    cut_off: None,
                }),
                without_end: 1,
                rests_until: None,
                all_scanned: Some(utc(50)),
            }
        );
        // A second scan for the same moment is the second for it.
        let again = started.with_a_scan_started(moment("2026-12-24 03:00"), utc(200));
        assert_eq!((again.scans, again.without_end), (2, 2));
        // One for another moment is the first for that.
        let next = started.with_a_scan_started(moment("2026-12-25 03:00"), utc(300));
        assert_eq!((next.scans, next.without_end), (1, 2));

        let end = |how: How, not_scanned: u32, nothing_scanned: bool| End {
            at: utc(160),
            how,
            not_scanned,
            nothing_scanned,
        };
        // It ran to its end and scanned every place: the count is set
        // back, and this is when all places were last scanned.
        let finished = started
            .with_its_end(utc(100), end(How::Finished, 0, false))
            .unwrap();
        assert_eq!(
            (finished.without_end, finished.all_scanned),
            (0, Some(utc(160)))
        );
        assert_eq!(
            finished.last,
            Some(Scan {
                started: utc(100),
                ended: Some(end(How::Finished, 0, false)),
                cut_off: None,
            })
        );
        assert_eq!(finished.moment, started.moment);
        // It ran to its end and passed a place over, or scanned
        // nothing, be it for places that it could not open or because
        // all of it was left out: it has an end, and the date stays
        // what it was.
        for end in [
            end(How::Finished, 1, false),
            end(How::Finished, 2, true),
            end(How::Finished, 0, true),
        ] {
            let passed = started.with_its_end(utc(100), end).unwrap();
            assert_eq!((passed.without_end, passed.all_scanned), (0, Some(utc(50))));
        }
        // Any other end takes this scan out of the count, and leaves
        // the ones before it: only a scan that ran to its end sets the
        // count back.
        for how in [How::Failed, How::Stopped, How::GivenUp, How::WithTheService] {
            let ended = again.with_its_end(utc(200), end(how, 0, false)).unwrap();
            assert_eq!(ended.without_end, 1, "{how:?}");
            assert_eq!(ended.all_scanned, Some(utc(50)), "{how:?}");
        }
        assert_eq!(
            again
                .with_its_end(utc(200), end(How::Finished, 0, false))
                .unwrap()
                .without_end,
            0
        );

        // An end is written to the scan that it is the end of, and to
        // no other: not to a scan that started at another time, not to
        // one that has its end, and not where no scan is remembered.
        assert_eq!(
            started.with_its_end(utc(101), end(How::Finished, 0, false)),
            None
        );
        assert_eq!(
            finished.with_its_end(utc(100), end(How::Failed, 0, false)),
            None
        );
        assert_eq!(
            before.with_its_end(utc(100), end(How::Finished, 0, false)),
            None
        );
        // And not to a scan that the service has found to have none: no
        // end comes after that.
        assert_eq!(
            started
                .found_cut_off(utc(400))
                .unwrap()
                .with_its_end(utc(100), end(How::Finished, 0, false)),
            None
        );
        // A scan that starts ends a rest that was remembered, and has
        // no mark of its own.
        let rested = Remembered {
            rests_until: Some(utc(90)),
            ..started.found_cut_off(utc(80)).unwrap()
        };
        let after = rested.with_a_scan_started(moment("2026-12-31 03:00"), utc(500));
        assert_eq!(after.rests_until, None);
        assert_eq!(
            after.last,
            Some(Scan {
                started: utc(500),
                ended: None,
                cut_off: None,
            })
        );

        // A moment that the scan which runs serves as well changes the
        // moment, and nothing else.
        assert_eq!(
            started.served_also(moment("2026-12-25 03:00")),
            Remembered {
                moment: moment("2026-12-25 03:00"),
                ..started.clone()
            }
        );
    }

    /// What is remembered about a schedule whose first scan for
    /// 2026-12-24 03:00 started at `utc(100)` and has no end, counted
    /// as the `without_end`th in a row.
    fn cut(without_end: u32) -> Remembered {
        Remembered {
            id: 3,
            moment: moment("2026-12-24 03:00"),
            scans: 1,
            last: Some(Scan {
                started: utc(100),
                ended: None,
                cut_off: None,
            }),
            without_end,
            rests_until: None,
            all_scanned: None,
        }
    }

    #[test]
    fn a_scan_without_an_end_is_found_once_and_the_second_in_a_row_begins_a_rest() {
        // The first in a row: it is marked, and nothing rests.
        let first = cut(1).found_cut_off(utc(1_000)).unwrap();
        assert_eq!(
            first,
            Remembered {
                last: Some(Scan {
                    started: utc(100),
                    ended: None,
                    cut_off: Some(utc(1_000)),
                }),
                ..cut(1)
            }
        );
        // Found once: a later look finds nothing to find.
        assert_eq!(first.found_cut_off(utc(2_000)), None);
        // The second in a row, and every one after it: the schedule
        // rests for a week from when it was found.
        for count in [2, 3, 40] {
            let found = cut(count).found_cut_off(utc(1_000)).unwrap();
            assert_eq!(
                found.rests_until,
                Some(utc(1_000 + 7 * 24 * 3600)),
                "{count}"
            );
            assert_eq!(found.without_end, count);
            assert_eq!(
                found.last.unwrap().cut_off,
                Some(utc(1_000)),
                "the mark of {count}"
            );
        }
        // A rest that was there is left by a scan that begins none.
        let rested = Remembered {
            rests_until: Some(utc(7)),
            ..cut(1)
        };
        assert_eq!(
            rested.found_cut_off(utc(1_000)).unwrap().rests_until,
            Some(utc(7))
        );
        // Nothing is found where a scan has its end, and where there
        // is no scan.
        assert_eq!(remembered().found_cut_off(utc(1_000)), None);
        assert_eq!(
            Remembered::served_up_to(3, moment("2026-12-24 03:00")).found_cut_off(utc(1_000)),
            None
        );
    }

    #[test]
    fn a_rest_holds_until_its_time_and_never_longer_than_a_week_and_a_day() {
        let week = 7 * 24 * 3600;
        let day = 24 * 3600;
        let rests = |until: i64| Remembered {
            rests_until: Some(utc(until)),
            ..cut(2)
        };
        let set_at = 1_000_000;
        let one = rests(set_at + week);
        // From the look that wrote it to the second before it is over.
        assert_eq!(one.rests_at(utc(set_at)), Some(utc(set_at + week)));
        assert_eq!(
            one.rests_at(utc(set_at + week - 1)),
            Some(utc(set_at + week))
        );
        assert_eq!(one.rests_at(utc(set_at + week)), None);
        assert_eq!(one.rests_at(utc(set_at + week + 1)), None);
        // A clock that was set back by up to a day leaves it standing.
        assert_eq!(one.rests_at(utc(set_at - day)), Some(utc(set_at + week)));
        // One that lies further ahead than a week and a day is none: a
        // wrong clock left it, or reads it.
        assert_eq!(one.rests_at(utc(set_at - day - 1)), None);
        assert_eq!(rests(4_000_000_000).rests_at(utc(set_at)), None);
        // And without one, nothing rests.
        assert_eq!(cut(2).rests_at(utc(set_at)), None);
    }

    #[test]
    fn after_two_scans_without_an_end_within_a_day_none_starts_for_a_day() {
        let day = 24 * 3600;
        let at = |first: i64, second: i64| {
            Served::default()
                .with_no_end_at(utc(first), "0.1.0")
                .with_no_end_at(utc(second), "0.1.0")
        };
        // None and one hold nothing back.
        assert_eq!(Served::default().none_until(utc(5_000)), None);
        assert_eq!(
            Served::default()
                .with_no_end_at(utc(4_000), "0.1.0")
                .none_until(utc(5_000)),
            None
        );
        // Two within a day: from the second, for a day.
        let two = at(1_000_000, 1_000_000 + day);
        assert_eq!(
            two.none_until(utc(1_000_000 + day)),
            Some(utc(1_000_000 + 2 * day))
        );
        assert_eq!(
            two.none_until(utc(1_000_000 + 2 * day - 1)),
            Some(utc(1_000_000 + 2 * day))
        );
        assert_eq!(two.none_until(utc(1_000_000 + 2 * day)), None);
        // Two at one look count as two.
        assert_eq!(
            at(1_000_000, 1_000_000).none_until(utc(1_000_060)),
            Some(utc(1_000_000 + day))
        );
        // A second further apart than a day.
        assert_eq!(
            at(1_000_000, 1_000_001 + day).none_until(utc(1_000_002 + day)),
            None
        );
        // A clock that was set back by up to a day leaves it standing,
        // and the wait is then that much longer.
        assert_eq!(
            two.none_until(utc(1_000_000)),
            Some(utc(1_000_000 + 2 * day))
        );
        // Times that lie more than a day ahead were left by a wrong
        // clock, and hold nothing back.
        assert_eq!(two.none_until(utc(999_999)), None);
        assert_eq!(
            at(4_000_000_000, 4_000_000_060).none_until(utc(1_000_000)),
            None
        );
        // The last two count: a third that comes more than a day after
        // the second ends the day without scans that the first two
        // began.
        let three = two.with_no_end_at(utc(1_000_002 + 2 * day), "0.1.0");
        assert_eq!(three.none_until(utc(1_000_003 + 2 * day)), None);

        // One time that a wrong clock wrote, years ahead, and then
        // scans without an end by a clock that is right, an hour apart.
        // The far time is forgotten when the next one is written: kept
        // as the later of the two, it would keep the two more than a
        // day apart for all those years, and nothing would be held
        // back.
        let hour = 3_600;
        let far = Served::default().with_no_end_at(utc(4_000_000_000), "0.1.0");
        let one = far.with_no_end_at(utc(1_000_000), "0.1.0");
        assert_eq!(one.no_end(), [utc(1_000_000)]);
        assert_eq!(one.none_until(utc(1_000_000)), None);
        let two_after_it = one.with_no_end_at(utc(1_000_000 + hour), "0.1.0");
        assert_eq!(
            two_after_it.no_end(),
            [utc(1_000_000), utc(1_000_000 + hour)]
        );
        assert_eq!(
            two_after_it.none_until(utc(1_000_000 + hour)),
            Some(utc(1_000_000 + hour + day))
        );
        // A time that lies a day ahead, and no more, is kept: a clock
        // that was set back by so much leaves it standing.
        let ahead = Served::default().with_no_end_at(utc(1_000_000 + day), "0.1.0");
        assert_eq!(
            ahead.with_no_end_at(utc(1_000_000), "0.1.0").no_end(),
            [utc(1_000_000), utc(1_000_000 + day)]
        );
        assert_eq!(
            ahead.with_no_end_at(utc(999_999), "0.1.0").no_end(),
            [utc(999_999)]
        );
        // And the far time is forgotten whichever of the two it is.
        let both = at(1_000_000, 4_000_000_000);
        assert_eq!(
            both.with_no_end_at(utc(1_000_000 + hour), "0.1.0").no_end(),
            [utc(1_000_000), utc(1_000_000 + hour)]
        );
    }

    /// What a clock shows whose local time is its time in UTC, at
    /// `seconds` of the latter.
    fn shown_at(seconds: i64) -> Moment {
        let time = utc(seconds);
        Moment::new(
            time.year(),
            u8::from(time.month()),
            time.day(),
            TimeOfDay::new(time.hour(), time.minute()).unwrap(),
        )
        .unwrap()
    }

    /// 2026-12-24 03:00 in UTC, in seconds.
    const THAT_NIGHT: i64 = 1_798_081_200;

    /// What `turn` gives for a daily schedule at 03:00 about which
    /// `remembered` is remembered, at `seconds` in UTC, on a clock
    /// whose local time is that.
    fn turn_at(remembered: &Remembered, seconds: i64) -> Turn {
        turn(
            Days::Daily,
            at("03:00"),
            remembered,
            shown_at(seconds),
            utc(seconds),
        )
    }

    #[test]
    fn what_a_look_does_about_a_schedule_row_by_row() {
        let m = moment("2026-12-24 03:00");
        let ended = |how: How, scans: u32, without_end: u32| Remembered {
            scans,
            without_end,
            last: Some(Scan {
                started: utc(100),
                ended: Some(End {
                    at: utc(160),
                    how,
                    not_scanned: 0,
                    nothing_scanned: false,
                }),
                cut_off: None,
            }),
            ..cut(0)
        };
        // Found five minutes after the moment.
        let found = |scans: u32, without_end: u32| Remembered {
            scans,
            ..cut(without_end)
                .found_cut_off(utc(THAT_NIGHT + 300))
                .unwrap()
        };
        let five_past = THAT_NIGHT + 300;
        let a_day = 24 * 3600;
        let next_night = moment("2026-12-25 03:00");
        assert_eq!(shown_at(five_past), moment("2026-12-24 03:05"));

        // A scan that ended, in whichever way but with the service:
        // nothing until the next moment, and then that moment.
        for how in [How::Finished, How::Failed, How::Stopped, How::GivenUp] {
            let one = ended(how, 1, 0);
            assert_eq!(turn_at(&one, five_past), Turn::Nothing, "{how:?}");
            assert_eq!(
                turn_at(&one, THAT_NIGHT + a_day - 60),
                Turn::Nothing,
                "{how:?}"
            );
            assert_eq!(
                turn_at(&one, THAT_NIGHT + a_day),
                Turn::Scan(next_night),
                "{how:?}"
            );
        }

        // Stopped with the service, and the first scan for its moment:
        // once more for the same moment.
        let stopped = ended(How::WithTheService, 1, 0);
        assert_eq!(
            turn_at(&stopped, five_past),
            Turn::OnceMore(m, Again::StoppedWithTheService)
        );
        // If the next moment has come by then, that one is due, and is
        // the first scan for it.
        assert_eq!(
            turn_at(&stopped, THAT_NIGHT + a_day),
            Turn::Scan(next_night)
        );
        // A second one that was stopped as well is left.
        assert_eq!(
            turn_at(&ended(How::WithTheService, 2, 0), five_past),
            Turn::Nothing
        );

        // The service ended under it, for the first time in a row:
        // once more for the same moment.
        assert_eq!(
            turn_at(&found(1, 1), five_past),
            Turn::OnceMore(m, Again::CutOff)
        );
        // Nobody has found yet that it has no end: nothing. It may be
        // the scan that runs.
        assert_eq!(turn_at(&cut(1), five_past), Turn::Nothing);

        // No moment gets a third scan, whichever way the first two
        // went: stopped with the service and then cut off, cut off and
        // then stopped with the service.
        assert_eq!(turn_at(&found(2, 1), five_past), Turn::Nothing);
        assert_eq!(
            turn_at(&ended(How::WithTheService, 2, 1), five_past),
            Turn::Nothing
        );

        // For the second time in a row: the schedule rests for a week
        // from when that was found, whatever moment comes meanwhile.
        let rests = found(2, 2);
        let a_week = 7 * a_day;
        let until = utc(five_past + a_week);
        assert_eq!(rests.rests_until, Some(until));
        assert_eq!(turn_at(&rests, five_past), Turn::Rests(until));
        assert_eq!(turn_at(&rests, THAT_NIGHT + a_day), Turn::Rests(until));
        assert_eq!(turn_at(&rests, five_past + a_week - 60), Turn::Rests(until));
        // Then it has one try, for the last moment that came while it
        // rested: a scan, and not one "once more".
        assert_eq!(
            turn_at(&rests, five_past + a_week),
            Turn::Scan(moment("2026-12-31 03:00"))
        );
        // That one has no end either: the count was three before it
        // started, so the schedule rests again, and the scan is not
        // run once more.
        let third = rests
            .with_a_scan_started(moment("2026-12-31 03:00"), utc(five_past + a_week))
            .found_cut_off(utc(five_past + a_week + 600))
            .unwrap();
        assert_eq!((third.scans, third.without_end), (1, 3));
        assert_eq!(third.rests_until, Some(utc(five_past + 2 * a_week + 600)));
        assert_eq!(third.again(), None);
        assert_eq!(
            turn_at(&third, five_past + a_week + 600),
            Turn::Rests(utc(five_past + 2 * a_week + 600))
        );

        // Where a rest was lifted, for one that another version left,
        // the count still keeps the scan from being run once more.
        let lifted = Remembered {
            rests_until: None,
            ..found(2, 2)
        };
        assert_eq!(turn_at(&lifted, five_past), Turn::Nothing);
        assert_eq!(turn_at(&lifted, THAT_NIGHT + a_day), Turn::Scan(next_night));
        // And a rest that a wrong clock left far ahead is none: it is
        // thrown away, and after that the next moment is due as if
        // nothing had rested.
        let far = Remembered {
            rests_until: Some(utc(4_000_000_000)),
            ..found(2, 2)
        };
        assert_eq!(
            turn_at(&far, five_past),
            Turn::RestOfAWrongClock(utc(4_000_000_000))
        );
        // By a second: a week and a day ahead holds, and more does not.
        let edge = |ahead: i64| Remembered {
            rests_until: Some(utc(five_past + a_week + a_day + ahead)),
            ..found(2, 2)
        };
        assert_eq!(
            turn_at(&edge(0), five_past),
            Turn::Rests(utc(five_past + a_week + a_day))
        );
        assert_eq!(
            turn_at(&edge(1), five_past),
            Turn::RestOfAWrongClock(utc(five_past + a_week + a_day + 1))
        );
        let thrown = far.without_its_rest();
        assert_eq!(
            thrown,
            Remembered {
                rests_until: None,
                ..far.clone()
            }
        );
        assert_eq!(turn_at(&thrown, five_past), Turn::Nothing);
        assert_eq!(turn_at(&thrown, THAT_NIGHT + a_day), Turn::Scan(next_night));
        // A rest that is over is not thrown away by a look: it is left
        // until a scan starts.
        let over = Remembered {
            rests_until: Some(utc(five_past - 1)),
            ..found(2, 2)
        };
        assert_eq!(turn_at(&over, five_past), Turn::Nothing);

        // A served moment that a wrong clock left far ahead comes
        // first, as in the rule for moments.
        let ahead = Remembered {
            moment: moment("2027-12-24 03:00"),
            ..ended(How::WithTheService, 1, 0)
        };
        assert_eq!(turn_at(&ahead, five_past), Turn::ServedByAWrongClock(m));
        // And a schedule that was only set has nothing to run again.
        assert_eq!(
            turn_at(&Remembered::served_up_to(3, m), five_past),
            Turn::Nothing
        );
    }

    #[test]
    fn what_is_remembered_about_a_number_that_no_schedule_has_is_dropped() {
        let (one, _) = everything(&Schedules::default(), Days::Daily, "03:00");
        let (two, _) = everything(&one, Days::Daily, "04:00");
        let (three, _) = everything(&two, Days::Daily, "05:00");
        let (schedules, _) = three.without(2).unwrap();
        let about = |id| Remembered { id, ..remembered() };
        let served = Served::default()
            .with(about(3), "0.1.0")
            .with(about(1), "0.1.0")
            .with(about(9), "0.1.0")
            .with(about(2), "0.1.0")
            .with_no_end_at(utc(1_797_736_200), "0.1.0");
        // They are kept in the order of their numbers, whatever order
        // they came in.
        assert_eq!(
            served.of_all().iter().map(|one| one.id).collect::<Vec<_>>(),
            [1, 2, 3, 9]
        );
        let (after, dropped) = served.agreeing_with(&schedules);
        assert_eq!(dropped, [2, 9]);
        assert_eq!(
            after.of_all().iter().map(|one| one.id).collect::<Vec<_>>(),
            [1, 3]
        );
        // What is about no one schedule stays, and so does who wrote
        // it.
        assert_eq!(after.no_end(), served.no_end());
        assert_eq!(after.written_by(), "0.1.0");
        // Where the two agree, nothing changes.
        let (same, dropped) = after.agreeing_with(&schedules);
        assert_eq!(same, after);
        assert!(dropped.is_empty());
        // And with no schedule, nothing is remembered about one.
        let (none, dropped) = served.agreeing_with(&Schedules::default());
        assert!(none.of_all().is_empty());
        assert_eq!(dropped, [1, 2, 3, 9]);
    }

    #[test]
    fn a_schedule_that_is_set_does_not_come_into_what_an_old_one_left() {
        let mut old = remembered();
        old.without_end = 2;
        old.rests_until = Some(utc(1_798_686_000));
        let served = Served::default().with(old, "0.0.9");
        let after = served.anew(2, moment("2026-12-25 03:00"), "0.1.0");
        assert_eq!(
            after.of(2),
            Some(&Remembered {
                id: 2,
                moment: moment("2026-12-25 03:00"),
                scans: 0,
                last: None,
                without_end: 0,
                rests_until: None,
                all_scanned: None,
            })
        );
        assert_eq!(after.of_all().len(), 1);
        assert_eq!(after.written_by(), "0.1.0");
        // One that nothing was remembered about gets what is remembered
        // about a new one, beside the others.
        let more = after.anew(4, moment("2026-12-20 03:00"), "0.1.0");
        assert_eq!(
            more.of_all().iter().map(|one| one.id).collect::<Vec<_>>(),
            [2, 4]
        );
        assert_eq!(more.of(4).unwrap().moment, moment("2026-12-20 03:00"));
        assert_eq!(more.of(2), after.of(2));
        // What was there is not changed by it.
        assert_eq!(served.of(2).unwrap().without_end, 2);
    }

    #[test]
    fn the_rests_are_lifted_and_nothing_else_is_changed() {
        let rests = Remembered {
            rests_until: Some(utc(900)),
            without_end: 2,
            ..remembered()
        };
        let other = Remembered {
            id: 7,
            ..remembered()
        };
        let served = Served::default()
            .with(rests.clone(), "0.0.1")
            .with(other.clone(), "0.0.1")
            .with_no_end_at(utc(10), "0.0.1");
        let lifted = served.without_rests("9.9.9").unwrap();
        assert_eq!(lifted.written_by(), "9.9.9");
        assert_eq!(
            lifted.of(rests.id),
            Some(&Remembered {
                rests_until: None,
                ..rests
            })
        );
        assert_eq!(lifted.of(7), Some(&other));
        assert_eq!(lifted.no_end(), served.no_end());
        // Where none rests, there is nothing to write.
        assert_eq!(lifted.without_rests("9.9.9"), None);
        assert_eq!(Served::default().without_rests("9.9.9"), None);
    }

    #[test]
    fn of_the_times_at_which_a_scan_had_no_end_the_last_two_are_kept() {
        let none = Served::default();
        assert!(none.no_end().is_empty());
        let one = none.with_no_end_at(utc(300), "0.1.0");
        assert_eq!(one.no_end(), [utc(300)]);
        let two = one.with_no_end_at(utc(500), "0.1.0");
        assert_eq!(two.no_end(), [utc(300), utc(500)]);
        let three = two.with_no_end_at(utc(700), "0.1.0");
        assert_eq!(three.no_end(), [utc(500), utc(700)]);
        // A time that a clock which was set back gives is put where it
        // belongs, and the oldest of the three goes.
        let back = two.with_no_end_at(utc(400), "0.1.0");
        assert_eq!(back.no_end(), [utc(400), utc(500)]);
        let far_back = two.with_no_end_at(utc(100), "0.1.0");
        assert_eq!(far_back.no_end(), [utc(300), utc(500)]);
        assert_eq!(three.written_by(), "0.1.0");
        // What comes out is a file that is read back.
        let read: Served = serde_json::from_value(serde_json::to_value(&back).unwrap()).unwrap();
        assert_eq!(read, back);
    }
}
