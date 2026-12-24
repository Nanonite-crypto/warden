//! The clock that the schedules go by.
//!
//! A schedule names a time of day by the computer's own clock, so the
//! service has to know what that clock shows: a date and a time of day
//! where the computer is. A [`Reading`] is one look at it, and has two
//! things beside that which the rule for schedules needs to tell what
//! happened to the clock between two looks: the same instant in UTC,
//! and a count of time that no setting of a clock moves.
//!
//! The service is given its clock, as it is given the system that it
//! asks about folders: [`Clock`] is the seam, [`of_this_computer`] is
//! the computer's own, and a test turns one of its own.
//!
//! # The local time is checked
//!
//! Everything that the rule for schedules promises about a user who
//! sets the zone of the clock rests on a zone being at most 14 hours
//! ahead of UTC and at most 12 behind it, which are the two ends of
//! the zones that the world has. The call that sets a zone takes a
//! number, and it is not known here that every system refuses 40
//! hours, or 30 days. So a local time that is further from UTC than
//! that is not believed: UTC is taken for the local time, and the
//! reading says so, for the log. The same is done where the system
//! tells no local time.

use std::sync::Arc;
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use warden_ipc::TimeOfDay;

use crate::schedules::Moment;

/// The furthest that a zone of the world is ahead of UTC, in minutes.
const AHEAD_AT_MOST: i64 = 14 * 60;

/// The furthest that a zone of the world is behind UTC, in minutes.
const BEHIND_AT_MOST: i64 = 12 * 60;

/// Why the local time of a reading is the time in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotLocal {
    /// The system told no local time, or one that the calendar does not
    /// have.
    NotTold,
    /// The system told a local time that no zone of the world has: more
    /// than 14 hours ahead of UTC, or more than 12 behind it.
    NotBelieved,
}

/// What a clock shows at one look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// The date and the time of day where the computer is, as its clock
    /// shows them, to the minute. This is what a schedule goes by.
    pub local: Moment,
    /// The same instant in UTC, to the second.
    pub utc: OffsetDateTime,
    /// A count of time that no setting of a clock moves: how long it is
    /// since a moment that stays the same for as long as the clock is
    /// in use. Two readings of one clock tell by it how much time has
    /// passed between them.
    pub steady: Duration,
    /// Why `local` is the time in UTC and not the computer's own, if
    /// that is so.
    pub not_local: Option<NotLocal>,
}

/// A date and a time of day as a system tells them, field by field,
/// before anybody has looked at whether the calendar has that day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    /// The year.
    pub year: i32,
    /// The month, from 1.
    pub month: u32,
    /// The day of the month, from 1.
    pub day: u32,
    /// The hour, from 0.
    pub hour: u32,
    /// The minute, from 0.
    pub minute: u32,
}

impl Shown {
    /// The moment that this is, if it is one.
    fn moment(self) -> Option<Moment> {
        let at = TimeOfDay::new(
            u8::try_from(self.hour).ok()?,
            u8::try_from(self.minute).ok()?,
        )?;
        Moment::new(
            self.year,
            u8::try_from(self.month).ok()?,
            u8::try_from(self.day).ok()?,
            at,
        )
    }
}

/// How many minutes lie between the beginning of a calendar that has
/// no zones and `moment`. The difference of two of these is how far
/// one moment is called from the other, which for two clocks that were
/// read at one instant is how far their zones are apart.
fn minutes_of(moment: Moment) -> i64 {
    moment.minutes()
}

/// For how long nothing is done about a schedule after the service has
/// started, and after its clock has jumped.
pub const WAIT: Duration = Duration::from_secs(3 * 60);

/// By how much the time in UTC may have moved other than the time that
/// passed between two looks, before that is a jump. A clock that the
/// network keeps right is moved by less, a little at a time.
pub const SLACK: Duration = Duration::from_secs(60);

/// Why a wait began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Began {
    /// With the first look: the service has just started.
    Started,
    /// A look came this long after the one before it, which is more
    /// than [`WAIT`]: what a computer that slept looks like.
    LookedLate(Duration),
    /// Between two looks the time in UTC moved by other than the time
    /// that passed: somebody set the clock, or the network did. By so
    /// many seconds, forward if that is above nought.
    ClockMoved(i64),
}

/// The wait after a start and after a jump of the clock.
///
/// A computer that has just started or woken has other things to do
/// than a scan. And a computer whose clock starts in another year,
/// until the network has set it, would take what it served for the
/// work of a wrong clock at every start, forget it, and scan once more
/// each time. So for [`WAIT`] after its first look, and after a jump,
/// whoever looks at the clock does nothing about a schedule: it starts
/// no scan, and it does not take a moment that lies far ahead for one
/// that a wrong clock left.
///
/// A jump is a look that comes more than [`WAIT`] after the one before
/// it, or a time in UTC that moved by other than the time that passed,
/// give or take [`SLACK`]. Both are measured against the count of time
/// that no setting of a clock moves. So a change of zone is no jump:
/// the time in UTC does not move with it, and a program of a user's
/// that sets the zone every two minutes keeps nothing waiting. And a
/// wait that runs is not begun again.
#[derive(Debug, Default)]
pub struct Wait {
    /// The count of time at which the wait that runs is over.
    until: Option<Duration>,
    /// The look before this one: its count of time, and its time in
    /// UTC.
    before: Option<(Duration, OffsetDateTime)>,
}

impl Wait {
    /// For a service that has not looked at its clock yet: its first
    /// look begins a wait.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            until: None,
            before: None,
        }
    }

    /// One look at the clock, which showed `reading`. Says whether the
    /// wait runs after this look, and why it began if it began with
    /// this look.
    pub fn look(&mut self, reading: &Reading) -> (bool, Option<Began>) {
        let (steady, utc) = (reading.steady, reading.utc);
        let jumped = match self.before {
            None => Some(Began::Started),
            Some((before, in_utc)) => {
                let passed = steady.saturating_sub(before);
                let moved = (utc - in_utc).whole_seconds();
                let passed_seconds = i64::try_from(passed.as_secs()).unwrap_or(i64::MAX);
                let other = moved.saturating_sub(passed_seconds);
                let slack = i64::try_from(SLACK.as_secs()).unwrap_or(i64::MAX);
                if passed > WAIT {
                    Some(Began::LookedLate(passed))
                } else if other.abs() > slack {
                    Some(Began::ClockMoved(other))
                } else {
                    None
                }
            }
        };
        self.before = Some((steady, utc));
        let runs = self.until.is_some_and(|until| steady < until);
        let began = match jumped {
            // A wait that runs is not begun again.
            Some(why) if !runs => {
                self.until = Some(steady + WAIT);
                Some(why)
            }
            _ => None,
        };
        (runs || began.is_some(), began)
    }

    /// Whether the wait runs at the moment of `reading`, for whoever
    /// asks between two looks: nothing is noted, and no wait begins by
    /// this. Before the first look it runs, since that look begins it.
    #[must_use]
    pub fn runs(&self, reading: &Reading) -> bool {
        match (self.before, self.until) {
            (None, _) => true,
            (Some(_), until) => until.is_some_and(|until| reading.steady < until),
        }
    }
}

/// A reading, from what was read at one instant: the time in UTC, the
/// local time as the system told it, if it told one, and the count of
/// time.
///
/// `None` if the time in UTC is in a year that no moment can name, from
/// the year 10000 on or before the year 1: a clock that shows that is
/// not gone by.
#[must_use]
pub fn reading(utc: OffsetDateTime, local: Option<Shown>, steady: Duration) -> Option<Reading> {
    let in_utc = Shown {
        year: utc.year(),
        month: u32::from(u8::from(utc.month())),
        day: u32::from(utc.day()),
        hour: u32::from(utc.hour()),
        minute: u32::from(utc.minute()),
    }
    .moment()?;
    let (local, not_local) = match local.map(Shown::moment) {
        None | Some(None) => (in_utc, Some(NotLocal::NotTold)),
        Some(Some(local)) => {
            let ahead = minutes_of(local) - minutes_of(in_utc);
            if (-BEHIND_AT_MOST..=AHEAD_AT_MOST).contains(&ahead) {
                (local, None)
            } else {
                (in_utc, Some(NotLocal::NotBelieved))
            }
        }
    };
    Some(Reading {
        local,
        utc: utc.replace_nanosecond(0).unwrap_or(utc),
        steady,
        not_local,
    })
}

/// A clock, as the service looks at one.
pub trait Clock: Send + Sync {
    /// What the clock shows at this moment. `None` if it shows a time
    /// that no schedule could go by: see [`reading`].
    fn look(&self) -> Option<Reading>;
}

/// The clock of the computer that the program runs on.
#[derive(Debug)]
struct OfThisComputer {
    /// When this clock was first asked for: what its count of time
    /// counts from.
    since: Instant,
}

impl Clock for OfThisComputer {
    fn look(&self) -> Option<Reading> {
        let steady = self.since.elapsed();
        let (utc, local) = system::now()?;
        reading(utc, local, steady)
    }
}

/// The computer's own clock: the time in UTC, and the local time as
/// the system tells it in the zone that the computer is set to at that
/// moment. A zone that somebody sets while the program runs is the
/// zone of the next look.
#[must_use]
pub fn of_this_computer() -> Arc<dyn Clock> {
    Arc::new(OfThisComputer {
        since: Instant::now(),
    })
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod system {
    use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetSystemTime;
    use windows_sys::Win32::System::Time::SystemTimeToTzSpecificLocalTime;

    use super::Shown;

    const NOTHING: SYSTEMTIME = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };

    /// The time in UTC, and the same instant as the zone that Windows
    /// is set to at this moment shows it, if Windows says.
    pub(super) fn now() -> Option<(OffsetDateTime, Option<Shown>)> {
        let mut in_utc = NOTHING;
        // SAFETY: the function writes one SYSTEMTIME to where it is
        // pointed, which is a SYSTEMTIME of this function.
        unsafe { GetSystemTime(&raw mut in_utc) };
        let mut local = NOTHING;
        // SAFETY: the function reads the SYSTEMTIME that the second
        // pointer leads to and writes one to the third, both of this
        // function. No zone is given, which Windows documents as the
        // zone that is active at this moment.
        let told = unsafe {
            SystemTimeToTzSpecificLocalTime(std::ptr::null(), &raw const in_utc, &raw mut local)
        } != 0;
        let date = Date::from_calendar_date(
            i32::from(in_utc.wYear),
            Month::try_from(u8::try_from(in_utc.wMonth).ok()?).ok()?,
            u8::try_from(in_utc.wDay).ok()?,
        )
        .ok()?;
        let time = Time::from_hms(
            u8::try_from(in_utc.wHour).ok()?,
            u8::try_from(in_utc.wMinute).ok()?,
            u8::try_from(in_utc.wSecond).ok()?,
        )
        .ok()?;
        let utc = PrimitiveDateTime::new(date, time).assume_utc();
        let local = told.then(|| Shown {
            year: i32::from(local.wYear),
            month: u32::from(local.wMonth),
            day: u32::from(local.wDay),
            hour: u32::from(local.wHour),
            minute: u32::from(local.wMinute),
        });
        Some((utc, local))
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod system {
    use std::time::{SystemTime, UNIX_EPOCH};

    use time::OffsetDateTime;

    use super::Shown;

    unsafe extern "C" {
        /// The function that has the C library read the zone anew, for
        /// the conversions after it. The bindings that this crate uses
        /// for the rest leave it out. With the C library that the
        /// tests run with, which is GNU's, it reads the zone that the
        /// system is set to at this moment, and without it a program
        /// goes on with the zone that it found when it first asked.
        /// Another C library may keep the zone that it has for as long
        /// as the variable that names one has not changed: none was
        /// tried.
        fn tzset();
    }

    /// The time in UTC, and the same instant as the zone that the
    /// system is set to shows it, if the system says.
    pub(super) fn now() -> Option<(OffsetDateTime, Option<Shown>)> {
        let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let seconds = i64::try_from(seconds).ok()?;
        let utc = OffsetDateTime::from_unix_timestamp(seconds).ok()?;
        // The system's own type for a time is narrower than this on
        // some computers.
        #[allow(clippy::useless_conversion)]
        let local = libc::time_t::try_from(seconds).ok().and_then(|at| {
            // SAFETY: a `tm` is numbers and a pointer that is read by
            // nobody here, so all noughts is one.
            let mut shown: libc::tm = unsafe { std::mem::zeroed() };
            // SAFETY: `tzset` takes nothing, and what it reads besides
            // the system's files is the environment, which this program
            // does not change while it runs. `localtime_r` reads the
            // time that the first pointer leads to and writes to the
            // `tm` that the second leads to, both of this function, and
            // returns null if it could not.
            let told = unsafe {
                tzset();
                !libc::localtime_r(&raw const at, &raw mut shown).is_null()
            };
            let field = |value: libc::c_int| u32::try_from(value).ok();
            if !told {
                return None;
            }
            Some(Shown {
                year: shown.tm_year.checked_add(1900)?,
                month: field(shown.tm_mon)?.checked_add(1)?,
                day: field(shown.tm_mday)?,
                hour: field(shown.tm_hour)?,
                minute: field(shown.tm_min)?,
            })
        });
        Some((utc, local))
    }
}

#[cfg(not(any(windows, unix)))]
mod system {
    use time::OffsetDateTime;

    use super::Shown;

    /// The time in UTC. No local time is known on this system.
    pub(super) fn now() -> Option<(OffsetDateTime, Option<Shown>)> {
        let seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        let utc = OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).ok()?).ok()?;
        Some((utc, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moment(written: &str) -> Moment {
        written.parse().unwrap()
    }

    /// 2026-12-24T03:00:00Z, and so many seconds after it.
    fn utc(after: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_798_081_200 + after).unwrap()
    }

    fn shown(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> Option<Shown> {
        Some(Shown {
            year,
            month,
            day,
            hour,
            minute,
        })
    }

    #[test]
    fn a_reading_has_the_local_time_as_the_system_told_it() {
        // An hour ahead of UTC, as in Oslo in winter.
        let read = reading(utc(59), shown(2026, 12, 24, 4, 0), Duration::from_secs(7)).unwrap();
        assert_eq!(read.local, moment("2026-12-24 04:00"));
        assert_eq!(read.utc, utc(59));
        assert_eq!(read.steady, Duration::from_secs(7));
        assert_eq!(read.not_local, None);
        // Behind UTC, on the day before.
        let read = reading(utc(0), shown(2026, 12, 23, 19, 0), Duration::ZERO).unwrap();
        assert_eq!(read.local, moment("2026-12-23 19:00"));
        assert_eq!(read.not_local, None);
        // The time in UTC is kept to the second.
        let with_a_fraction = utc(5) + time::Duration::milliseconds(250);
        let read = reading(with_a_fraction, shown(2026, 12, 24, 3, 0), Duration::ZERO).unwrap();
        assert_eq!(read.utc, utc(5));
    }

    #[test]
    fn the_two_ends_of_the_worlds_zones_are_believed_and_a_minute_beyond_them_is_not() {
        // 03:00 in UTC. Fourteen hours ahead is 17:00 of the same day,
        // and twelve behind is 15:00 of the day before.
        let believed = |local: Option<Shown>| reading(utc(0), local, Duration::ZERO).unwrap();
        let ahead = believed(shown(2026, 12, 24, 17, 0));
        assert_eq!(
            (ahead.local, ahead.not_local),
            (moment("2026-12-24 17:00"), None)
        );
        let behind = believed(shown(2026, 12, 23, 15, 0));
        assert_eq!(
            (behind.local, behind.not_local),
            (moment("2026-12-23 15:00"), None)
        );
        for beyond in [
            shown(2026, 12, 24, 17, 1),
            shown(2026, 12, 23, 14, 59),
            // Forty hours, and thirty days, either way.
            shown(2026, 12, 25, 19, 0),
            shown(2026, 12, 22, 11, 0),
            shown(2027, 1, 23, 3, 0),
            shown(2026, 11, 24, 3, 0),
        ] {
            let read = believed(beyond);
            assert_eq!(read.local, moment("2026-12-24 03:00"), "{beyond:?}");
            assert_eq!(read.not_local, Some(NotLocal::NotBelieved), "{beyond:?}");
        }
    }

    #[test]
    fn where_no_local_time_is_told_the_time_in_utc_is_gone_by() {
        let read = reading(utc(0), None, Duration::ZERO).unwrap();
        assert_eq!(read.local, moment("2026-12-24 03:00"));
        assert_eq!(read.not_local, Some(NotLocal::NotTold));
        // And where what is told is no time: a month that there is not,
        // a day that the month does not have, an hour or a minute that
        // a clock does not show, a year that a moment does not name.
        for told in [
            shown(2026, 13, 1, 3, 0),
            shown(2026, 0, 1, 3, 0),
            shown(2026, 2, 30, 3, 0),
            shown(2026, 12, 0, 3, 0),
            shown(2026, 12, 24, 24, 0),
            shown(2026, 12, 24, 3, 60),
            shown(2026, 12, 24, 300, 0),
            shown(2026, 12, 24, 3, 256),
            shown(2026, 300, 24, 3, 0),
            shown(2026, 12, 257, 3, 0),
            shown(0, 12, 24, 3, 0),
            shown(10_000, 12, 24, 3, 0),
        ] {
            let read = reading(utc(0), told, Duration::ZERO).unwrap();
            assert_eq!(read.local, moment("2026-12-24 03:00"), "{told:?}");
            assert_eq!(read.not_local, Some(NotLocal::NotTold), "{told:?}");
        }
    }

    /// A look at a clock whose count of time shows `steady` seconds
    /// and whose time in UTC is `in_utc` seconds after the test's
    /// beginning.
    fn look(steady: u64, in_utc: i64) -> Reading {
        reading(utc(in_utc), None, Duration::from_secs(steady)).unwrap()
    }

    #[test]
    fn nothing_is_done_about_a_schedule_for_three_minutes_after_the_first_look() {
        let mut wait = Wait::new();
        assert_eq!(wait.look(&look(0, 0)), (true, Some(Began::Started)));
        // Once a minute, with a clock that moves as time passes.
        assert_eq!(wait.look(&look(60, 60)), (true, None));
        assert_eq!(wait.look(&look(120, 120)), (true, None));
        // One second before the three minutes are over, and when they
        // are.
        assert_eq!(wait.look(&look(179, 179)), (true, None));
        assert_eq!(wait.look(&look(180, 180)), (false, None));
        assert_eq!(wait.look(&look(240, 240)), (false, None));

        // A service that looks for the first time late in the count of
        // time waits from that look, and not from the count's start.
        let mut wait = Wait::new();
        assert_eq!(wait.look(&look(1000, 0)), (true, Some(Began::Started)));
        assert_eq!(wait.look(&look(1179, 179)), (true, None));
        assert_eq!(wait.look(&look(1180, 180)), (false, None));
    }

    /// A wait that is over, at a look with the count of time at 200
    /// seconds and the clock at as many.
    fn after_the_wait() -> Wait {
        let mut wait = Wait::new();
        wait.look(&look(0, 0));
        assert_eq!(
            wait.look(&look(200, 200)),
            (true, Some(Began::LookedLate(Duration::from_secs(200))))
        );
        assert_eq!(wait.look(&look(380, 380)), (false, None));
        wait
    }

    #[test]
    fn a_look_that_comes_late_and_a_clock_that_was_set_begin_a_wait() {
        // More than three minutes after the look before it: what a
        // computer that slept looks like, when the count of time went
        // on while it did.
        let mut wait = after_the_wait();
        assert_eq!(wait.look(&look(560, 560)), (false, None));
        assert_eq!(
            wait.look(&look(741, 741)),
            (true, Some(Began::LookedLate(Duration::from_secs(181))))
        );
        // It lasts three minutes from that look.
        assert_eq!(wait.look(&look(920, 920)), (true, None));
        assert_eq!(wait.look(&look(921, 921)), (false, None));

        // The time in UTC moved by other than the time that passed:
        // what a computer that slept looks like when the count of time
        // stood still, and what a clock looks like that was set. By
        // more than a minute, forward and back.
        for (moved, began) in [
            (60, None),
            (-60, None),
            (61, Some(Began::ClockMoved(61))),
            (-61, Some(Began::ClockMoved(-61))),
            (365 * 86_400, Some(Began::ClockMoved(365 * 86_400))),
        ] {
            let mut wait = after_the_wait();
            assert_eq!(
                wait.look(&look(440, 440 + moved)),
                (began.is_some(), began),
                "the clock moved by {moved} seconds other than the time that passed"
            );
            // From there on the clock moves as time passes, and the
            // next look is no jump.
            let after = wait.look(&look(500, 500 + moved));
            assert_eq!(after, (began.is_some(), None));
        }
    }

    #[test]
    fn whether_the_wait_runs_can_be_asked_between_two_looks() {
        let mut wait = Wait::new();
        // Before the first look, which begins it.
        assert!(wait.runs(&look(0, 0)));
        assert_eq!(wait.look(&look(0, 0)), (true, Some(Began::Started)));
        assert!(wait.runs(&look(179, 179)));
        assert!(!wait.runs(&look(180, 180)));
        // Asking is no look: a question that comes late begins nothing,
        // and the next look is measured against the look before it.
        assert!(!wait.runs(&look(100_000, 100_000)));
        assert_eq!(wait.look(&look(60, 60)), (true, None));
        assert_eq!(wait.look(&look(120, 120)), (true, None));
        assert_eq!(wait.look(&look(180, 180)), (false, None));
    }

    #[test]
    fn a_wait_that_runs_is_not_begun_again() {
        let mut wait = Wait::new();
        assert_eq!(wait.look(&look(0, 0)), (true, Some(Began::Started)));
        // The network sets the clock by a year, a minute after the
        // start: a jump, in a wait that runs. The wait is over when it
        // was going to be.
        assert_eq!(wait.look(&look(60, 60 + 365 * 86_400)), (true, None));
        assert_eq!(wait.look(&look(120, 120 + 365 * 86_400)), (true, None));
        assert_eq!(wait.look(&look(180, 180 + 365 * 86_400)), (false, None));
    }

    #[test]
    fn another_zone_is_no_jump() {
        let mut wait = after_the_wait();
        // The same instant in UTC, shown as another local time at every
        // look: far in the west, far in the east, and back.
        let in_a_zone = |steady: u64, hours: i64| {
            let at = utc(i64::try_from(steady).unwrap() + hours * 3600);
            reading(
                utc(i64::try_from(steady).unwrap()),
                shown(
                    at.year(),
                    u32::from(u8::from(at.month())),
                    u32::from(at.day()),
                    u32::from(at.hour()),
                    u32::from(at.minute()),
                ),
                Duration::from_secs(steady),
            )
            .unwrap()
        };
        let mut locals = Vec::new();
        for (steady, hours) in [(440, -12), (500, 14), (560, -12), (620, 0)] {
            let read = in_a_zone(steady, hours);
            assert_eq!(read.not_local, None);
            locals.push(read.local);
            assert_eq!(wait.look(&read), (false, None), "{hours} hours from UTC");
        }
        // The local time did move, by a day and more.
        assert!(locals[1].minutes() - locals[0].minutes() > 24 * 60);
    }

    #[test]
    fn a_clock_in_a_year_that_no_moment_names_gives_no_reading() {
        // The last second of the year 9999 is a reading, and no time in
        // UTC that this program can hold lies after it.
        let last = OffsetDateTime::from_unix_timestamp(253_402_300_799).unwrap();
        assert_eq!(last.year(), 9999);
        let read = reading(last, None, Duration::ZERO).unwrap();
        assert_eq!(read.local, moment("9999-12-31 23:59"));
        assert!(OffsetDateTime::from_unix_timestamp(253_402_300_800).is_err());
        // The year 0 and the years before it are none.
        let year_nought = OffsetDateTime::from_unix_timestamp(-62_167_219_200).unwrap();
        assert_eq!(year_nought.year(), 0);
        assert_eq!(reading(year_nought, None, Duration::ZERO), None);
        let year_one = OffsetDateTime::from_unix_timestamp(-62_135_596_800).unwrap();
        assert_eq!(year_one.year(), 1);
        assert_eq!(
            reading(year_one, None, Duration::ZERO).unwrap().local,
            moment("0001-01-01 00:00")
        );
    }

    #[test]
    fn the_computers_own_clock_is_read_and_its_count_of_time_does_not_go_back() {
        let clock = of_this_computer();
        let first = clock.look().unwrap();
        let second = clock.look().unwrap();
        assert!(second.steady >= first.steady);
        // The time in UTC is the system's, to within a few seconds of
        // what the standard library says at the same moment.
        let by_the_library = OffsetDateTime::now_utc();
        assert!((by_the_library - second.utc).whole_seconds().abs() <= 5);
        // And whatever zone the computer that runs this is set to, the
        // local time that was read is one that a zone of the world has,
        // or the reading says that it is the time in UTC.
        let in_utc = Shown {
            year: second.utc.year(),
            month: u32::from(u8::from(second.utc.month())),
            day: u32::from(second.utc.day()),
            hour: u32::from(second.utc.hour()),
            minute: u32::from(second.utc.minute()),
        }
        .moment()
        .unwrap();
        let ahead = minutes_of(second.local) - minutes_of(in_utc);
        assert!((-BEHIND_AT_MOST..=AHEAD_AT_MOST).contains(&ahead));
        if second.not_local.is_some() {
            assert_eq!(second.local, in_utc);
        }
    }
}
