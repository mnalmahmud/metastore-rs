//! When the contents of an object last changed.
#![forbid(unsafe_code)]
use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::fmt;

/// Seconds since 1970 in UTC, rounded down, and the nanoseconds after that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    pub seconds: i64,
    pub nanoseconds: u32,
}
impl Time {
    pub fn new((seconds, nanoseconds): (i64, i64)) -> Self {
        Self {
            seconds,
            nanoseconds: nanoseconds as u32,
        }
    }
    /// The date, if the year has four digits. Broken files can have any other.
    fn date(self) -> Option<Timestamp> {
        Timestamp::new(self.seconds, self.nanoseconds.cast_signed()).ok()
    }
    pub fn has_date(self) -> bool {
        self.date().is_some()
    }
    fn decode(text: &str) -> Option<Self> {
        let date: Timestamp = text.parse().ok()?;
        // Other spellings of the same time are refused.
        let nanoseconds = date.as_nanosecond();
        const SECOND: i128 = 1_000_000_000;
        (date.to_string() == text).then_some(Self {
            seconds: nanoseconds.div_euclid(SECOND).try_into().ok()?,
            nanoseconds: nanoseconds.rem_euclid(SECOND).try_into().ok()?,
        })
    }
    /// Whether a file has this time, as exactly as its filesystem can store it.
    /// That can be a whole second, or a tenth, a hundredth and so on.
    // shortcut: FAT stores only every other second and keeps differing. Compare
    // with the step of the filesystem if somebody needs that.
    pub fn matches(self, live: Self) -> bool {
        let rounded = |step| self.nanoseconds / step * step == live.nanoseconds;
        self.seconds == live.seconds && (0..=9).any(|n| rounded(10_u32.pow(n)))
    }
}
impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.date() {
            Some(date) => date.fmt(f),
            None => write!(f, "{} seconds after 1970", self.seconds),
        }
    }
}
impl Serialize for Time {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for Time {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::decode(&text).ok_or_else(|| {
            D::Error::custom(format_args!(
                "write the time {text:?} like 2026-12-29T19:39:29Z"
            ))
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn times_have_one_spelling() {
        for (seconds, nanoseconds, text) in [
            (0, 0, "1970-01-01T00:00:00Z"),
            (-1, 500_000_000, "1969-12-31T23:59:59.5Z"),
            (951_782_400, 1, "2000-02-29T00:00:00.000000001Z"),
            (1_798_675_199, 0, "2026-12-30T23:59:59Z"),
            (4_107_542_400, 0, "2100-03-01T00:00:00Z"),
        ] {
            let time = Time {
                seconds,
                nanoseconds,
            };
            assert_eq!(time.to_string(), text);
            assert_eq!(Time::decode(text), Some(time));
        }
        for seconds in [i64::MIN, i64::MAX] {
            let time = Time {
                seconds,
                nanoseconds: 0,
            };
            assert!(!time.has_date() && Time::decode(&time.to_string()).is_none());
        }
        for text in [
            "",
            "1970-01-01",
            "1970-01-01T00:00:00",
            "1970-01-01 00:00:00Z",
            "1970-1-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00:00Z",
            "2026-01-01T00:00:00.50Z",
            "2026-01-01T00:00:00.0000000001Z",
            "2026-01-01T00:00:00+01:00",
            "999999999999999999-01-01T00:00:00Z",
        ] {
            assert_eq!(Time::decode(text), None, "{text}");
        }
    }
    #[test]
    fn a_time_matches_what_a_coarser_filesystem_keeps() {
        let time = |nanoseconds| Time {
            seconds: 7,
            nanoseconds,
        };
        for live in [123_456_789, 123_456_700, 123_456_000, 100_000_000, 0] {
            assert!(time(123_456_789).matches(time(live)), "{live}");
        }
        for live in [123_456_788, 123_456_800, 200_000_000] {
            assert!(!time(123_456_789).matches(time(live)), "{live}");
        }
        assert!(!time(0).matches(time(5)));
    }
}
