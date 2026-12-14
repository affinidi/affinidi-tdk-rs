//! HTTP-date (RFC 9110 §5.6.7), the form of the `Date`, `Retry-After`,
//! `Last-Modified` and `Expires` header fields.
//!
//! Three forms exist:
//!
//! ```text
//! Sun, 06 Nov 1994 08:49:37 GMT    IMF-fixdate (the only one a sender may write)
//! Sunday, 06-Nov-94 08:49:37 GMT   obsolete RFC 850 format
//! Sun Nov  6 08:49:37 1994         obsolete ANSI C asctime() format
//! ```
//!
//! [`format_http_date`] always writes IMF-fixdate. [`parse_http_date`] reads
//! only IMF-fixdate: the form every sender is required to generate, and the
//! one to use for anything new or security-relevant. [`parse_http_date_lenient`]
//! also reads the two obsolete forms, which RFC 9110 says a recipient of an
//! HTTP-date header MUST accept. The lenient reader is a separate, explicitly
//! named function so the default never silently widens what is accepted: the
//! RFC 850 form carries a two-digit year that has to be guessed from the
//! clock, and the asctime form carries no zone at all.
//!
//! Both readers follow the RFC 9110 grammar exactly:
//!
//! - Day and month names are case-sensitive (`%s"Sun"`, `%s"Nov"`), as is
//!   `GMT`; `sun` or `NOV` is refused.
//! - The zone is `GMT` and nothing else: no `UT`, `UTC`, `Z`, numeric offset
//!   or named US zone.
//! - Separators are exactly the single spaces, commas, hyphens and colons the
//!   grammar has (asctime's space-padded day is the one double space). There
//!   is no surrounding whitespace: pass the field value, which HTTP libraries
//!   already strip of optional whitespace.
//! - The day name must be the weekday the date falls on. It carries nothing
//!   the date does not, so a mismatch means the value was mangled; it is
//!   refused rather than one half of it trusted.
//! - Every field is range-checked and the date must exist (no 30 February).
//! - Second `60` is refused, even at a real leap second: [`SystemTime`]
//!   counts no leap seconds, and an HTTP-date names a whole second, so there
//!   is no faithful instant to return. ([`crate::parse_rfc3339`] instead
//!   reads a real leap second as `23:59:59.999999999`.)
//!
//! ```
//! use affinidi_time::{format_http_date, parse_http_date, parse_http_date_lenient};
//! use std::time::{Duration, UNIX_EPOCH};
//!
//! let t = UNIX_EPOCH + Duration::from_secs(784_111_777);
//! assert_eq!(format_http_date(t).unwrap(), "Sun, 06 Nov 1994 08:49:37 GMT");
//! assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap(), t);
//! assert!(parse_http_date("Sun Nov  6 08:49:37 1994").is_err());
//! assert_eq!(parse_http_date_lenient("Sun Nov  6 08:49:37 1994").unwrap(), t);
//! ```

use std::{fmt::Write, time::SystemTime};

use time::{Date, Month, OffsetDateTime, Time, Weekday};

use crate::{TimeError, now, to_system_time, to_utc};

const DAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const DAY_NAMES_LONG: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Format an instant as an HTTP-date in IMF-fixdate form, such as
/// `Sun, 06 Nov 1994 08:49:37 GMT`.
///
/// Any fraction of a second is dropped (toward the earlier second), as
/// [`crate::format_rfc3339_secs`] does. An instant whose year is outside
/// 0000..=9999, which IMF-fixdate's four-digit year cannot write, is a
/// [`TimeError::OutOfRange`].
pub fn format_http_date(time: SystemTime) -> Result<String, TimeError> {
    let utc = to_utc(time)?;
    let weekday = DAY_NAMES[usize::from(utc.weekday().number_days_from_monday())];
    let month = MONTH_NAMES[usize::from(u8::from(utc.month()) - 1)];
    let mut text = String::with_capacity(29);
    // Writing to a String cannot fail.
    let _ = write!(
        text,
        "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        utc.day(),
        utc.year(),
        utc.hour(),
        utc.minute(),
        utc.second(),
    );
    Ok(text)
}

/// Parse an HTTP-date in IMF-fixdate form (`Sun, 06 Nov 1994 08:49:37 GMT`)
/// into the instant it names.
///
/// This is strict: the obsolete RFC 850 and asctime forms are refused (use
/// [`parse_http_date_lenient`] to accept them), and so is anything outside
/// the RFC 9110 grammar; see the [module rules](self). A date the platform's
/// [`SystemTime`] cannot hold is a [`TimeError::OutOfRange`]; any other
/// failure is a [`TimeError::ParseHttpDate`].
pub fn parse_http_date(text: &str) -> Result<SystemTime, TimeError> {
    let fields = imf_fixdate(text.as_bytes()).ok_or_else(|| refused("IMF-fixdate", text))?;
    fields.instant("IMF-fixdate", text)
}

/// Parse an HTTP-date in any of the three forms RFC 9110 §5.6.7 defines:
/// IMF-fixdate, or the obsolete RFC 850 (`Sunday, 06-Nov-94 08:49:37 GMT`) and
/// asctime (`Sun Nov  6 08:49:37 1994`) forms, which a recipient of an
/// HTTP-date header is required to accept.
///
/// An RFC 850 two-digit year is read by RFC 9110's 50-year rule against the
/// current clock ([`now`]): it is the year with those last two digits that is
/// no more than 50 years in the future and less than 50 years in the past,
/// compared by calendar year. An asctime date has no zone and is read as GMT.
///
/// Prefer [`parse_http_date`] unless the value comes from a peer that may
/// still send the obsolete forms. Everything else is as strict as
/// [`parse_http_date`]: see the [module rules](self).
pub fn parse_http_date_lenient(text: &str) -> Result<SystemTime, TimeError> {
    parse_lenient_in(text, now_year())
}

/// [`parse_http_date_lenient`] with the current year supplied, so the 50-year
/// rule can be tested at any date.
fn parse_lenient_in(text: &str, current_year: i32) -> Result<SystemTime, TimeError> {
    let bytes = text.as_bytes();
    let fields = imf_fixdate(bytes)
        .or_else(|| rfc850_date(bytes, current_year))
        .or_else(|| asctime_date(bytes))
        .ok_or_else(|| refused("HTTP-date", text))?;
    fields.instant("HTTP-date", text)
}

fn now_year() -> i32 {
    // A clock outside 0000..=9999 is unusable; any year then gives the same
    // result for the far-future cases, which are refused anyway.
    to_utc(now()).map(|utc| utc.year()).unwrap_or(1970)
}

fn refused(expected: &'static str, text: &str) -> TimeError {
    TimeError::ParseHttpDate {
        expected,
        input: text.to_owned(),
    }
}

/// The fields of an HTTP-date, not yet checked against the calendar.
struct Fields {
    /// Index into [`DAY_NAMES`], Monday first.
    weekday: usize,
    day: u8,
    /// 1..=12.
    month: u8,
    year: i32,
    hour: u8,
    minute: u8,
    second: u8,
}

impl Fields {
    fn instant(&self, expected: &'static str, text: &str) -> Result<SystemTime, TimeError> {
        let month = Month::try_from(self.month).map_err(|_| refused(expected, text))?;
        let date = Date::from_calendar_date(self.year, month, self.day)
            .map_err(|_| refused(expected, text))?;
        // `Time::from_hms` refuses second 60, which is what we want.
        let time = Time::from_hms(self.hour, self.minute, self.second)
            .map_err(|_| refused(expected, text))?;
        if weekday_index(date.weekday()) != self.weekday {
            return Err(refused(expected, text));
        }
        to_system_time(OffsetDateTime::new_utc(date, time))
    }
}

fn weekday_index(weekday: Weekday) -> usize {
    usize::from(weekday.number_days_from_monday())
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`: exactly 29 bytes.
fn imf_fixdate(b: &[u8]) -> Option<Fields> {
    if b.len() != 29 || &b[3..5] != b", " || b[7] != b' ' || b[11] != b' ' || b[16] != b' ' {
        return None;
    }
    if &b[25..] != b" GMT" {
        return None;
    }
    let (hour, minute, second) = time_of_day(&b[17..25])?;
    Some(Fields {
        weekday: name_index(&DAY_NAMES, &b[..3])?,
        day: two_digits(&b[5..7])?,
        month: month(&b[8..11])?,
        year: four_digits(&b[12..16])?,
        hour,
        minute,
        second,
    })
}

/// `Sunday, 06-Nov-94 08:49:37 GMT`: a long day name, then exactly 24 bytes.
fn rfc850_date(b: &[u8], current_year: i32) -> Option<Fields> {
    let comma = b.iter().position(|&c| c == b',')?;
    let (name, rest) = b.split_at(comma);
    if rest.len() != 24 || rest[1] != b' ' || rest[4] != b'-' || rest[8] != b'-' {
        return None;
    }
    if rest[11] != b' ' || &rest[20..] != b" GMT" {
        return None;
    }
    let (hour, minute, second) = time_of_day(&rest[12..20])?;
    let year = two_digit_year(two_digits(&rest[9..11])?, current_year);
    Some(Fields {
        weekday: name_index(&DAY_NAMES_LONG, name)?,
        day: two_digits(&rest[2..4])?,
        month: month(&rest[5..8])?,
        year,
        hour,
        minute,
        second,
    })
}

/// `Sun Nov  6 08:49:37 1994` (or `Sun Nov 06 ...`): exactly 24 bytes.
fn asctime_date(b: &[u8]) -> Option<Fields> {
    if b.len() != 24 || b[3] != b' ' || b[7] != b' ' || b[10] != b' ' || b[19] != b' ' {
        return None;
    }
    let day = match &b[8..10] {
        [b' ', d] if d.is_ascii_digit() => d - b'0',
        digits => two_digits(digits)?,
    };
    let (hour, minute, second) = time_of_day(&b[11..19])?;
    Some(Fields {
        weekday: name_index(&DAY_NAMES, &b[..3])?,
        day,
        month: month(&b[4..7])?,
        year: four_digits(&b[20..24])?,
        hour,
        minute,
        second,
    })
}

/// RFC 9110 §5.6.7: a two-digit year that appears to be more than 50 years
/// in the future is the most recent past year with the same last two digits.
/// Compared by calendar year, the result is in
/// `current_year - 49 ..= current_year + 50`.
fn two_digit_year(yy: u8, current_year: i32) -> i32 {
    let century = current_year - current_year.rem_euclid(100);
    let year = century + i32::from(yy);
    if year > current_year + 50 {
        year - 100
    } else if year <= current_year - 50 {
        year + 100
    } else {
        year
    }
}

/// `08:49:37`.
fn time_of_day(b: &[u8]) -> Option<(u8, u8, u8)> {
    if b.len() != 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    Some((
        two_digits(&b[..2])?,
        two_digits(&b[3..5])?,
        two_digits(&b[6..])?,
    ))
}

fn two_digits(b: &[u8]) -> Option<u8> {
    match b {
        [t, u] if t.is_ascii_digit() && u.is_ascii_digit() => Some((t - b'0') * 10 + (u - b'0')),
        _ => None,
    }
}

fn four_digits(b: &[u8]) -> Option<i32> {
    match b {
        [a, b2 @ ..] if b2.len() == 3 => {
            let high = i32::from(two_digits(&[*a, b2[0]])?);
            let low = i32::from(two_digits(&b2[1..])?);
            Some(high * 100 + low)
        }
        _ => None,
    }
}

fn month(b: &[u8]) -> Option<u8> {
    name_index(&MONTH_NAMES, b).and_then(|i| u8::try_from(i + 1).ok())
}

/// Case-sensitive, as RFC 9110 writes these names (`%s"..."`).
fn name_index(names: &[&str], b: &[u8]) -> Option<usize> {
    names.iter().position(|name| name.as_bytes() == b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{format_rfc3339, from_unix_seconds, parse_rfc3339};
    use std::time::{Duration, UNIX_EPOCH};

    /// RFC 9110 §5.6.7's example instant.
    const RFC_EXAMPLE: u64 = 784_111_777;

    fn epoch(secs: i64) -> SystemTime {
        from_unix_seconds(secs).unwrap()
    }

    fn rfc3339(text: &str) -> SystemTime {
        parse_rfc3339(text).unwrap()
    }

    fn is_refused(result: Result<SystemTime, TimeError>) -> bool {
        matches!(result, Err(TimeError::ParseHttpDate { .. }))
    }

    #[test]
    fn reads_and_writes_the_rfc_example() {
        let t = UNIX_EPOCH + Duration::from_secs(RFC_EXAMPLE);
        assert_eq!(
            format_http_date(t).unwrap(),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap(), t);
        for text in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun Nov 06 08:49:37 1994",
        ] {
            assert_eq!(parse_lenient_in(text, 2026).unwrap(), t, "{text}");
        }
    }

    #[test]
    fn the_strict_reader_refuses_the_obsolete_forms() {
        for text in [
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun Nov 06 08:49:37 1994",
        ] {
            assert!(is_refused(parse_http_date(text)), "{text}");
        }
    }

    #[test]
    fn the_error_names_the_form_and_the_input() {
        let err = parse_http_date("nope").unwrap_err();
        assert_eq!(
            err,
            TimeError::ParseHttpDate {
                expected: "IMF-fixdate",
                input: "nope".to_owned()
            }
        );
        assert_eq!(err.to_string(), r#"not an RFC 9110 IMF-fixdate: "nope""#);
        assert!(matches!(
            parse_http_date_lenient("nope"),
            Err(TimeError::ParseHttpDate {
                expected: "HTTP-date",
                ..
            })
        ));
    }

    #[test]
    fn formats_boundaries() {
        let cases = [
            (UNIX_EPOCH, "Thu, 01 Jan 1970 00:00:00 GMT"),
            (epoch(-1), "Wed, 31 Dec 1969 23:59:59 GMT"),
            (
                rfc3339("2024-02-29T12:00:00Z"),
                "Thu, 29 Feb 2024 12:00:00 GMT",
            ),
            (
                rfc3339("2000-02-29T00:00:00Z"),
                "Tue, 29 Feb 2000 00:00:00 GMT",
            ),
            (
                rfc3339("9999-12-31T23:59:59Z"),
                "Fri, 31 Dec 9999 23:59:59 GMT",
            ),
            (
                rfc3339("0000-01-01T00:00:00Z"),
                "Sat, 01 Jan 0000 00:00:00 GMT",
            ),
        ];
        for (time, text) in cases {
            assert_eq!(format_http_date(time).unwrap(), text);
            assert_eq!(parse_http_date(text).unwrap(), time, "{text}");
        }
    }

    #[test]
    fn formatting_drops_the_fraction_toward_the_earlier_second() {
        let t = UNIX_EPOCH + Duration::new(RFC_EXAMPLE, 999_999_999);
        assert_eq!(
            format_http_date(t).unwrap(),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
        let before = UNIX_EPOCH - Duration::from_millis(500);
        assert_eq!(
            format_http_date(before).unwrap(),
            "Wed, 31 Dec 1969 23:59:59 GMT"
        );
    }

    #[test]
    fn refuses_to_format_years_a_four_digit_year_cannot_write() {
        let past_9999 = rfc3339("9999-12-31T23:59:59Z") + Duration::from_secs(1);
        assert!(matches!(
            format_http_date(past_9999),
            Err(TimeError::OutOfRange(_))
        ));
        let before_0000 = rfc3339("0000-01-01T00:00:00Z") - Duration::from_secs(1);
        assert!(matches!(
            format_http_date(before_0000),
            Err(TimeError::OutOfRange(_))
        ));
    }

    #[test]
    fn round_trips_whole_seconds() {
        // A deterministic sweep in place of a property test (this crate has
        // no proptest): a linear congruential walk over 0000..=9999.
        let min = -62_167_219_200_i64; // 0000-01-01T00:00:00Z
        let max = 253_402_300_799_i64; // 9999-12-31T23:59:59Z
        let span = u64::try_from(max - min + 1).unwrap();
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..20_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let secs = min + i64::try_from(state % span).unwrap();
            let t = epoch(secs);
            let text = format_http_date(t).unwrap();
            assert_eq!(parse_http_date(&text).unwrap(), t, "{text}");
            assert_eq!(parse_lenient_in(&text, 2026).unwrap(), t, "{text}");
        }
    }

    #[test]
    fn refuses_dates_that_do_not_exist() {
        for text in [
            "Mon, 29 Feb 2100 00:00:00 GMT", // 2100 is not a leap year
            "Fri, 30 Feb 2024 00:00:00 GMT",
            "Thu, 31 Apr 2026 00:00:00 GMT",
            "Mon, 00 Jan 2024 00:00:00 GMT",
            "Mon, 32 Jan 2024 00:00:00 GMT",
            "Mon, 01 Jan 2024 24:00:00 GMT",
            "Mon, 01 Jan 2024 00:60:00 GMT",
            "Sat, 31 Dec 2016 23:59:60 GMT", // a real leap second
            "Mon, 01 Jan 2024 00:00:61 GMT",
        ] {
            assert!(is_refused(parse_http_date(text)), "{text}");
            assert!(is_refused(parse_lenient_in(text, 2026)), "{text}");
        }
        assert!(is_refused(parse_lenient_in(
            "Thu Apr 31 00:00:00 2026",
            2026
        )));
        assert!(is_refused(parse_lenient_in(
            "Friday, 30-Feb-24 00:00:00 GMT",
            2026
        )));
    }

    #[test]
    fn accepts_feb_29_in_leap_years_only() {
        assert_eq!(
            parse_http_date("Thu, 29 Feb 2024 00:00:00 GMT").unwrap(),
            rfc3339("2024-02-29T00:00:00Z")
        );
        assert!(is_refused(parse_http_date("Sun, 29 Feb 2023 00:00:00 GMT")));
    }

    #[test]
    fn refuses_the_wrong_weekday() {
        for text in [
            "Mon, 06 Nov 1994 08:49:37 GMT",
            "Monday, 06-Nov-94 08:49:37 GMT",
            "Mon Nov  6 08:49:37 1994",
            // A long name in the short forms, and the reverse.
            "Sunday, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06-Nov-94 08:49:37 GMT",
        ] {
            assert!(is_refused(parse_lenient_in(text, 2026)), "{text}");
        }
    }

    #[test]
    fn refuses_zones_other_than_gmt() {
        for zone in ["UT", "UTC", "Z", "+0000", "-0500", "EST", "PST", "gmt", ""] {
            let text = format!("Sun, 06 Nov 1994 08:49:37 {zone}");
            assert!(is_refused(parse_http_date(&text)), "{text}");
            assert!(is_refused(parse_lenient_in(&text, 2026)), "{text}");
            let rfc850 = format!("Sunday, 06-Nov-94 08:49:37 {zone}");
            assert!(is_refused(parse_lenient_in(&rfc850, 2026)), "{rfc850}");
        }
        // asctime has no zone; one appended is trailing garbage.
        assert!(is_refused(parse_lenient_in(
            "Sun Nov  6 08:49:37 1994 GMT",
            2026
        )));
    }

    #[test]
    fn names_are_case_sensitive() {
        for text in [
            "sun, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 nov 1994 08:49:37 GMT",
            "SUN, 06 NOV 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 Gmt",
        ] {
            assert!(is_refused(parse_http_date(text)), "{text}");
            assert!(is_refused(parse_lenient_in(text, 2026)), "{text}");
        }
        assert!(is_refused(parse_lenient_in(
            "sunday, 06-Nov-94 08:49:37 GMT",
            2026
        )));
        assert!(is_refused(parse_lenient_in(
            "Sun nov  6 08:49:37 1994",
            2026
        )));
    }

    #[test]
    fn refuses_extra_or_missing_whitespace_and_trailing_garbage() {
        for text in [
            " Sun, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT ",
            "Sun,  06 Nov 1994 08:49:37 GMT",
            "Sun, 06  Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994  08:49:37 GMT",
            "Sun,06 Nov 1994 08:49:37 GMT",
            "Sun, 06\tNov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT\r\n",
            "Sun, 06 Nov 1994 08:49:37 GMTx",
            "Sun, 6 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 94 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49 GMT",
            "Sun, 06 Nov 1994 08:49:37",
            "06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 01994 08:49:37 GMT",
            "Sun, +6 Nov 1994 08:49:37 GMT",
            "Sun Nov 6 08:49:37 1994",
            "Sun Nov  6 08:49:37 1994 ",
            "Sun  Nov 6 08:49:37 1994",
            "Sunday, 06-Nov-94 08:49:37 GMT ",
            "Sunday,  06-Nov-94 08:49:37 GMT",
            "Sunday, 6-Nov-94 08:49:37 GMT",
            "Sunday, 06-Nov-1994 08:49:37 GMT",
        ] {
            assert!(is_refused(parse_http_date(text)), "{text:?}");
            assert!(is_refused(parse_lenient_in(text, 2026)), "{text:?}");
        }
    }

    #[test]
    fn refuses_empty_and_garbage_input_without_panicking() {
        for text in [
            "",
            " ",
            ",",
            "120",
            "2026-12-13T05:00:00Z",
            "Sun, 06 Nov 1994 08:49:37 GMT, Sun, 06 Nov 1994 08:49:37 GMT",
            "Sun, 0é Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:3é GMT",
            "Sünday, 06-Nov-94 08:49:37 GMT",
            "€€€€€€€€€€",
            "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            "Sun, -6 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov -994 08:49:37 GMT",
        ] {
            assert!(is_refused(parse_http_date(text)), "{text:?}");
            assert!(is_refused(parse_lenient_in(text, 2026)), "{text:?}");
        }
        // Every length and every byte at every position of a valid date.
        let valid = "Sun, 06 Nov 1994 08:49:37 GMT".as_bytes();
        for len in 0..=valid.len() {
            let _ = parse_http_date_lenient(&String::from_utf8_lossy(&valid[..len]));
        }
        for i in 0..valid.len() {
            for byte in 0..=u8::MAX {
                let mut b = valid.to_vec();
                b[i] = byte;
                if let Ok(text) = std::str::from_utf8(&b) {
                    let _ = parse_http_date(text);
                    let _ = parse_http_date_lenient(text);
                }
            }
        }
    }

    #[test]
    fn two_digit_years_follow_the_fifty_year_rule() {
        // In 2026: up to 50 years ahead (2076), otherwise the past.
        assert_eq!(two_digit_year(26, 2026), 2026);
        assert_eq!(two_digit_year(76, 2026), 2076);
        assert_eq!(two_digit_year(77, 2026), 1977);
        assert_eq!(two_digit_year(94, 2026), 1994);
        assert_eq!(two_digit_year(0, 2026), 2000);
        assert_eq!(two_digit_year(99, 2026), 1999);
        // Late in a century, a small two-digit year is the next one.
        assert_eq!(two_digit_year(10, 2080), 2110);
        assert_eq!(two_digit_year(30, 2080), 2130);
        assert_eq!(two_digit_year(31, 2080), 2031);
        assert_eq!(two_digit_year(0, 2099), 2100);
        assert_eq!(two_digit_year(49, 1999), 2049);
        assert_eq!(two_digit_year(50, 1999), 1950);

        let text = "Thursday, 01-Jan-70 00:00:00 GMT";
        assert_eq!(parse_lenient_in(text, 2019).unwrap(), UNIX_EPOCH);
        // From 2020, `70` is 2070, a Wednesday, so the weekday no longer fits.
        assert!(is_refused(parse_lenient_in(text, 2020)));
        assert_eq!(
            parse_lenient_in("Wednesday, 01-Jan-70 00:00:00 GMT", 2020).unwrap(),
            rfc3339("2070-01-01T00:00:00Z")
        );
        // The real clock: 1994 stays 1994 for decades yet.
        assert_eq!(
            parse_http_date_lenient("Sunday, 06-Nov-94 08:49:37 GMT").unwrap(),
            UNIX_EPOCH + Duration::from_secs(RFC_EXAMPLE)
        );
    }

    #[test]
    fn agrees_with_the_rfc_3339_reader() {
        let t = rfc3339("2026-12-13T05:00:00Z");
        assert_eq!(
            format_http_date(t).unwrap(),
            "Sun, 13 Dec 2026 05:00:00 GMT"
        );
        assert_eq!(
            format_rfc3339(parse_http_date("Sun, 13 Dec 2026 05:00:00 GMT").unwrap()).unwrap(),
            "2026-12-13T05:00:00Z"
        );
    }
}
