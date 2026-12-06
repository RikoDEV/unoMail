//! Civil time and time zones for the calendar code, on top of jiff.

use jiff::{
    SignedDuration, Timestamp,
    civil::{Date, DateTime},
    tz::TimeZone,
};

/// A time zone from the IANA database (or UTC).
pub type Tz = TimeZone;

/// The zone with this IANA name.
pub fn zone(name: &str) -> Option<Tz> {
    TimeZone::get(name).ok()
}

pub fn is_utc(zone: &Tz) -> bool {
    zone.iana_name() == Some("UTC")
}

pub fn name(zone: &Tz) -> &str {
    zone.iana_name().unwrap_or("UTC")
}

fn digits(text: &str) -> Option<i16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn at(day: Date, hour: i16, minute: i16, second: i16) -> Option<DateTime> {
    DateTime::new(day.year(), day.month(), day.day(), i8::try_from(hour).ok()?, i8::try_from(minute).ok()?, i8::try_from(second).ok()?, 0).ok()
}

/// `YYYYMMDD`.
pub fn compact_date(text: &str) -> Option<Date> {
    if text.len() != 8 {
        return None;
    }
    Date::new(digits(text.get(..4)?)?, digits(text.get(4..6)?)? as i8, digits(text.get(6..8)?)? as i8).ok()
}

/// `YYYYMMDDTHHMMSS`.
pub fn compact_datetime(text: &str) -> Option<DateTime> {
    if text.len() != 15 || text.as_bytes()[8] != b'T' {
        return None;
    }
    let (hour, minute, second) = (digits(text.get(9..11)?)?, digits(text.get(11..13)?)?, digits(text.get(13..15)?)?);
    at(compact_date(&text[..8])?, hour, minute, second)
}

/// `YYYY-MM-DD`.
pub fn iso_date(text: &str) -> Option<Date> {
    if text.len() != 10 || text.as_bytes()[4] != b'-' || text.as_bytes()[7] != b'-' {
        return None;
    }
    Date::new(digits(&text[..4])?, digits(&text[5..7])? as i8, digits(&text[8..10])? as i8).ok()
}

/// `YYYY-MM-DDTHH:MM` or `YYYY-MM-DDTHH:MM:SS`.
pub fn iso_datetime(text: &str) -> Option<DateTime> {
    let (day, time) = text.split_once('T')?;
    let mut parts = time.split(':');
    let (hour, minute) = (parts.next()?, parts.next()?);
    let second = parts.next();
    if parts.next().is_some() || hour.len() != 2 || minute.len() != 2 || second.is_some_and(|s| s.len() != 2) {
        return None;
    }
    at(iso_date(day)?, digits(hour)?, digits(minute)?, second.map_or(Some(0), digits)?)
}

pub fn timestamp(at: i64) -> Option<Timestamp> {
    Timestamp::from_second(at).ok()
}

/// Seconds since the epoch of a civil time read as UTC.
pub fn utc_seconds(time: DateTime) -> Option<i64> {
    TimeZone::UTC.to_timestamp(time).ok().map(|t| t.as_second())
}

/// The clock of `zone` at the instant `at`.
pub fn local(at: i64, zone: &Tz) -> Option<DateTime> {
    Some(zone.to_datetime(timestamp(at)?))
}

/// The instant a wall-clock time names in `zone`. Times the clocks skipped are read with the
/// offset before the gap (RFC 5545), and repeated ones as the first of the two.
pub fn instant(time: DateTime, zone: &Tz) -> Option<i64> {
    zone.to_ambiguous_timestamp(time).compatible().ok().map(|t| t.as_second())
}

pub fn add_seconds(time: DateTime, seconds: i64) -> Option<DateTime> {
    time.checked_add(SignedDuration::from_secs(seconds)).ok()
}

pub fn add_days(day: Date, days: i64) -> Option<Date> {
    day.checked_add(SignedDuration::from_hours(days.checked_mul(24)?)).ok()
}

/// Whole days from `first` to `last`.
pub fn days_between(first: Date, last: Date) -> i64 {
    last.since(first).map_or(0, |span| i64::from(span.get_days()))
}

pub fn now_stamp() -> String {
    Timestamp::now().strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// The clock of `zone` at `at`, written with strftime-style `format`.
pub fn format_at(at: i64, zone: &Tz, format: &str) -> Option<String> {
    Some(local(at, zone)?.strftime(format).to_string())
}
