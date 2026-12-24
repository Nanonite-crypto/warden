//! When a schedule runs: on which days, and at which time of day.
//!
//! A schedule is a time of day by the computer's own clock, every day
//! or on one day of the week. The two travel in the request that sets
//! a schedule and in the answer that shows one, and the service keeps
//! them in its file as they travel, so they are here.
//!
//! Both are written as a person writes them: `daily` or `sunday`, and
//! `03:00`. A time of day has no seconds and no zone. It is what the
//! computer's clock shows, in whatever zone that clock is set to: a
//! schedule for 03:00 means the 03:00 of the place where the computer
//! is, and goes with the computer when that changes.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// On which days a schedule runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Days {
    /// Every day.
    Daily,
    /// Every Monday.
    Monday,
    /// Every Tuesday.
    Tuesday,
    /// Every Wednesday.
    Wednesday,
    /// Every Thursday.
    Thursday,
    /// Every Friday.
    Friday,
    /// Every Saturday.
    Saturday,
    /// Every Sunday.
    Sunday,
}

impl Days {
    /// Every one of them: every day first, then the days of the week
    /// from Monday.
    pub const ALL: [Self; 8] = [
        Self::Daily,
        Self::Monday,
        Self::Tuesday,
        Self::Wednesday,
        Self::Thursday,
        Self::Friday,
        Self::Saturday,
        Self::Sunday,
    ];

    /// The word for it, as a message, a file and the command line have
    /// it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Monday => "monday",
            Self::Tuesday => "tuesday",
            Self::Wednesday => "wednesday",
            Self::Thursday => "thursday",
            Self::Friday => "friday",
            Self::Saturday => "saturday",
            Self::Sunday => "sunday",
        }
    }
}

impl fmt::Display for Days {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// What was written where the days of a schedule belong is none of the
/// words for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the days of a schedule are written as daily, or as one day of the week, such as sunday")]
pub struct NotDays;

impl FromStr for Days {
    type Err = NotDays;

    /// Reads a word that a person wrote, in upper or lower case. A
    /// message and a file have the word in lower case and nothing else.
    fn from_str(word: &str) -> Result<Self, NotDays> {
        Self::ALL
            .into_iter()
            .find(|days| days.word().eq_ignore_ascii_case(word))
            .ok_or(NotDays)
    }
}

/// A time of day as a clock shows it, to the minute: from 00:00 to
/// 23:59.
///
/// It is written as `03:00`, with two digits each, in a message and in
/// a file, and in no other way: a time that can be read in two ways is
/// a scan at an hour that nobody meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TimeOfDay {
    // The order of the two is the order of a day, which the derived
    // comparison goes by.
    hour: u8,
    minute: u8,
}

impl TimeOfDay {
    /// The time of day with this hour and this minute, if a clock has
    /// one.
    #[must_use]
    pub const fn new(hour: u8, minute: u8) -> Option<Self> {
        if hour < 24 && minute < 60 {
            Some(Self { hour, minute })
        } else {
            None
        }
    }

    /// The hour, from 0 to 23.
    #[must_use]
    pub const fn hour(self) -> u8 {
        self.hour
    }

    /// The minute, from 0 to 59.
    #[must_use]
    pub const fn minute(self) -> u8 {
        self.minute
    }
}

impl fmt::Display for TimeOfDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

/// What was written where a time of day belongs is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a time of day is written with two digits each for the hour and the minute, from 00:00 to 23:59"
)]
pub struct NotATimeOfDay;

impl FromStr for TimeOfDay {
    type Err = NotATimeOfDay;

    fn from_str(written: &str) -> Result<Self, NotATimeOfDay> {
        // Five bytes: two digits, a colon, two digits. Digits are the
        // ten of ASCII; other scripts have digits too, and a sign or a
        // blank is no part of a time.
        let &[h1, h2, b':', m1, m2] = written.as_bytes() else {
            return Err(NotATimeOfDay);
        };
        if ![h1, h2, m1, m2].iter().all(u8::is_ascii_digit) {
            return Err(NotATimeOfDay);
        }
        Self::new(
            (h1 - b'0') * 10 + (h2 - b'0'),
            (m1 - b'0') * 10 + (m2 - b'0'),
        )
        .ok_or(NotATimeOfDay)
    }
}

impl TryFrom<String> for TimeOfDay {
    type Error = NotATimeOfDay;

    fn try_from(written: String) -> Result<Self, NotATimeOfDay> {
        written.parse()
    }
}

impl From<TimeOfDay> for String {
    fn from(time: TimeOfDay) -> Self {
        time.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_of_day_is_written_as_a_clock_shows_it() {
        for (written, hour, minute) in [("00:00", 0, 0), ("03:00", 3, 0), ("23:59", 23, 59)] {
            let time: TimeOfDay = written.parse().unwrap();
            assert_eq!((time.hour(), time.minute()), (hour, minute));
            assert_eq!(time.to_string(), written);
            assert_eq!(TimeOfDay::new(hour, minute), Some(time));
            // In a message it is that text, and nothing else.
            assert_eq!(
                serde_json::to_string(&time).unwrap(),
                format!("\"{written}\"")
            );
            assert_eq!(
                serde_json::from_str::<TimeOfDay>(&format!("\"{written}\"")).unwrap(),
                time
            );
        }
    }

    #[test]
    fn what_is_no_time_of_day_is_refused() {
        for written in [
            "",
            "3:00",
            "03:0",
            "0300",
            "03:00 ",
            " 03:00",
            "03:00:00",
            "24:00",
            "12:60",
            "99:99",
            "aa:bb",
            "+3:00",
            "-3:00",
            "03.00",
            "03-00",
            "03:0a",
            // Digits of another script, which are five characters and
            // more than five bytes, and five bytes that are no five
            // characters.
            "٠٣:٠٠",
            "é:00",
            "03:é",
        ] {
            assert_eq!(
                written.parse::<TimeOfDay>(),
                Err(NotATimeOfDay),
                "{written:?}"
            );
            assert!(
                serde_json::from_value::<TimeOfDay>(serde_json::json!(written)).is_err(),
                "{written:?}"
            );
        }
        assert_eq!(TimeOfDay::new(24, 0), None);
        assert_eq!(TimeOfDay::new(0, 60), None);
        // A number or an object is no time either.
        assert!(serde_json::from_str::<TimeOfDay>("300").is_err());
        assert!(serde_json::from_str::<TimeOfDay>(r#"{"hour":3,"minute":0}"#).is_err());
    }

    #[test]
    fn times_of_day_are_ordered_as_a_day_runs() {
        let at = |written: &str| written.parse::<TimeOfDay>().unwrap();
        assert!(at("00:00") < at("00:01"));
        assert!(at("00:59") < at("01:00"));
        assert!(at("02:30") < at("03:00"));
        // The hour counts before the minute.
        assert!(at("09:59") < at("10:00"));
        assert!(at("23:59") > at("12:00"));
        assert_eq!(at("03:00"), at("03:00"));
    }

    #[test]
    fn the_days_are_written_as_words() {
        let words = [
            "daily",
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        ];
        assert_eq!(Days::ALL.len(), words.len());
        for (days, word) in Days::ALL.into_iter().zip(words) {
            assert_eq!(days.word(), word);
            assert_eq!(days.to_string(), word);
            assert_eq!(serde_json::to_string(&days).unwrap(), format!("\"{word}\""));
            assert_eq!(
                serde_json::from_str::<Days>(&format!("\"{word}\"")).unwrap(),
                days
            );
            // A person may write it in capitals, a message may not.
            assert_eq!(word.to_uppercase().parse::<Days>(), Ok(days));
            assert!(
                serde_json::from_value::<Days>(serde_json::json!(word.to_uppercase())).is_err()
            );
        }
        for written in ["", "day", "every day", "sun", "sundays", "daily ", "7"] {
            assert_eq!(written.parse::<Days>(), Err(NotDays), "{written:?}");
        }
    }
}
