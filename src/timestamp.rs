//! Timestamp presentation shared by the API, CLI and desktop UI.

use jiff::{SignedDuration, civil};

/// The Gregorian calendar repeats every 400 years.
const CYCLE_SECONDS: i64 = 146_097 * 86_400;

fn utc_parts(seconds: i64, nanos: i32) -> Option<(i64, civil::DateTime)> {
    let cycle = seconds.div_euclid(CYCLE_SECONDS);
    // Anchor at 1970, so the reduced instant is always inside jiff's civil range.
    let base = civil::date(1970, 1, 1).at(0, 0, 0, 0);
    let date = base
        .checked_add(SignedDuration::new(
            seconds.rem_euclid(CYCLE_SECONDS),
            nanos,
        ))
        .ok()?;
    let year = i64::from(date.year()) + cycle * 400;
    // Keep the year limits of the previously exposed chrono conversion.
    (-262_143..=262_142).contains(&year).then_some((year, date))
}

fn wall_time(year: i64, date: civil::DateTime, separator: char) -> String {
    let year = if (0..=9999).contains(&year) {
        format!("{year:04}")
    } else {
        format!("{year:+05}")
    };
    let rest = date.strftime("%m-%d");
    let time = date.strftime("%H:%M:%S");
    format!("{year}-{rest}{separator}{time}")
}

fn rfc3339(year: i64, date: civil::DateTime) -> String {
    let mut result = wall_time(year, date, 'T');
    let nanos = date.subsec_nanosecond();
    if nanos != 0 {
        let (value, width) = if nanos % 1_000_000 == 0 {
            (nanos / 1_000_000, 3)
        } else if nanos % 1_000 == 0 {
            (nanos / 1_000, 6)
        } else {
            (nanos, 9)
        };
        result.push_str(&format!(".{value:0width$}"));
    }
    result.push_str("+00:00");
    result
}

/// Format Unix epoch milliseconds with the established UTC offset and precision.
pub fn rfc3339_millis(ms: i64) -> Option<String> {
    let (year, date) = utc_parts(
        ms.div_euclid(1_000),
        (ms.rem_euclid(1_000) as i32) * 1_000_000,
    )?;
    Some(rfc3339(year, date))
}

/// Format Unix epoch seconds with the established UTC offset.
pub fn rfc3339_seconds(seconds: i64) -> Option<String> {
    let (year, date) = utc_parts(seconds, 0)?;
    Some(rfc3339(year, date))
}

/// Format Unix epoch nanoseconds with the established UTC offset and precision.
#[cfg(feature = "serve")]
pub(crate) fn rfc3339_nanos(nanos: i64) -> Result<String, jiff::Error> {
    jiff::Timestamp::from_nanosecond(i128::from(nanos)).map(rfc3339_instant)
}

#[cfg(feature = "serve")]
pub(crate) fn rfc3339_instant(instant: jiff::Timestamp) -> String {
    let date = jiff::tz::Offset::UTC.to_datetime(instant);
    rfc3339(i64::from(date.year()), date)
}

/// Format Unix epoch milliseconds for human-readable CLI output in UTC.
pub fn cli_millis(ms: i64) -> Option<String> {
    let (year, date) = utc_parts(ms.div_euclid(1_000), 0)?;
    Some(wall_time(year, date, ' '))
}
