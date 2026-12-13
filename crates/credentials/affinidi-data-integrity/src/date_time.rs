//! Strict `xsd:dateTimeStamp` parsing for proof timestamps such as `expires`.
//!
//! VC Data Integrity 1.0 §2.1 types `expires` as an
//! [XMLSCHEMA11-2] `dateTimeStamp`: a date-time that always carries a time
//! zone, either `Z` or a `+hh:mm` / `-hh:mm` offset. General RFC 3339
//! parsers are often lenient (lowercase `t`/`z`, a space separator,
//! leap seconds, offsets past ±14:00), and a value only some implementations
//! accept is a value two verifiers can disagree about. This parser accepts
//! exactly:
//!
//! ```text
//! YYYY-MM-DDThh:mm:ss[.f+](Z|(+|-)hh:mm)
//! ```
//!
//! with month 01-12, a day that exists in that month (leap years included),
//! hour 00-23, minute and second 00-59, and an offset of at most 14:00.
//!
//! [XMLSCHEMA11-2]: https://www.w3.org/TR/xmlschema11-2/#dateTimeStamp

use std::time::{Duration, SystemTime};

const MAX_OFFSET_HOURS: u32 = 14;

/// Parses `value` as an `xsd:dateTimeStamp`, returning the instant it names,
/// or a short description of what is wrong with it.
pub(crate) fn parse_date_time_stamp(value: &str) -> Result<SystemTime, String> {
    let bytes = value.as_bytes();
    let mut cursor = Cursor { bytes, position: 0 };

    let year = cursor.number(4, "year")?;
    cursor.expect(b'-')?;
    let month = cursor.number(2, "month")?;
    cursor.expect(b'-')?;
    let day = cursor.number(2, "day")?;
    cursor.expect(b'T')?;
    let hour = cursor.number(2, "hour")?;
    cursor.expect(b':')?;
    let minute = cursor.number(2, "minute")?;
    cursor.expect(b':')?;
    let second = cursor.number(2, "second")?;
    let nanosecond = cursor.fraction()?;
    let offset_seconds = cursor.offset()?;
    if cursor.position != bytes.len() {
        return Err("unexpected characters after the time zone".to_string());
    }

    if !(1..=12).contains(&month) {
        return Err(format!("month {month:02} is out of range"));
    }
    if day == 0 || day > days_in_month(year, month) {
        return Err(format!(
            "day {day:02} does not exist in {year:04}-{month:02}"
        ));
    }
    if hour > 23 {
        return Err(format!("hour {hour:02} is out of range"));
    }
    if minute > 59 {
        return Err(format!("minute {minute:02} is out of range"));
    }
    if second > 59 {
        return Err(format!("second {second:02} is out of range"));
    }

    let seconds = days_from_civil(i64::from(year), month, day) * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second)
        - i64::from(offset_seconds);
    affinidi_time::from_unix_seconds(seconds)
        .and_then(|whole| whole.checked_add(Duration::from_nanos(u64::from(nanosecond))))
        .ok_or_else(|| "date-time is out of range".to_string())
}

fn is_leap_year(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if is_leap_year(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the given proleptic Gregorian date (Howard
/// Hinnant's `days_from_civil`). `month` is 1-12, `day` is valid for it.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month = i64::from(month);
    let day_of_year =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn expect(&mut self, wanted: u8) -> Result<(), String> {
        match self.peek() {
            Some(found) if found == wanted => {
                self.position += 1;
                Ok(())
            }
            Some(found) => Err(format!(
                "expected '{}' at position {}, found '{}'",
                wanted as char,
                self.position,
                found.escape_ascii()
            )),
            None => Err(format!(
                "expected '{}' at position {}, found the end of the value",
                wanted as char, self.position
            )),
        }
    }

    fn number(&mut self, width: usize, field: &str) -> Result<u32, String> {
        let end = self.position + width;
        let digits = self
            .bytes
            .get(self.position..end)
            .filter(|digits| digits.iter().all(u8::is_ascii_digit))
            .ok_or_else(|| format!("{field} must be {width} digits"))?;
        self.position = end;
        Ok(digits
            .iter()
            .fold(0, |total, digit| total * 10 + u32::from(digit - b'0')))
    }

    /// Optional `.f+`; digits past nanosecond precision are accepted and
    /// truncated.
    fn fraction(&mut self) -> Result<u32, String> {
        if self.peek() != Some(b'.') {
            return Ok(0);
        }
        self.position += 1;
        let start = self.position;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.position += 1;
        }
        let digits = &self.bytes[start..self.position];
        if digits.is_empty() {
            return Err("fractional seconds must have at least one digit".to_string());
        }
        let mut nanosecond = 0;
        for place in 0..9 {
            let digit = digits.get(place).map_or(0, |digit| u32::from(digit - b'0'));
            nanosecond = nanosecond * 10 + digit;
        }
        Ok(nanosecond)
    }

    /// `Z` or `(+|-)hh:mm`, as seconds east of UTC. The time zone is
    /// required: a `dateTimeStamp` without one is malformed.
    fn offset(&mut self) -> Result<i32, String> {
        let sign = match self.peek() {
            Some(b'Z') => {
                self.position += 1;
                return Ok(0);
            }
            Some(b'+') => 1,
            Some(b'-') => -1,
            _ => return Err("a time zone ('Z' or '+hh:mm' / '-hh:mm') is required".to_string()),
        };
        self.position += 1;
        let hours = self.number(2, "offset hour")?;
        self.expect(b':')?;
        let minutes = self.number(2, "offset minute")?;
        if minutes > 59 {
            return Err(format!("offset minute {minutes:02} is out of range"));
        }
        if hours > MAX_OFFSET_HOURS || (hours == MAX_OFFSET_HOURS && minutes != 0) {
            return Err(format!(
                "offset {hours:02}:{minutes:02} is beyond the maximum of 14:00"
            ));
        }
        Ok(sign * (hours * 3600 + minutes * 60) as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::parse_date_time_stamp;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// 2026-03-01T12:00:00Z.
    fn noon_2026_03_01() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_772_366_400)
    }

    #[test]
    fn accepts_utc_and_offsets() {
        let expected = noon_2026_03_01();
        assert_eq!(
            parse_date_time_stamp("2026-03-01T12:00:00Z").unwrap(),
            expected
        );
        assert_eq!(
            parse_date_time_stamp("2026-03-01T14:00:00+02:00").unwrap(),
            expected
        );
        assert_eq!(
            parse_date_time_stamp("2026-03-01T07:30:00-04:30").unwrap(),
            expected
        );
        assert_eq!(
            parse_date_time_stamp("2026-03-02T02:00:00+14:00").unwrap(),
            expected
        );
        assert_eq!(
            parse_date_time_stamp("2026-02-28T22:00:00-14:00").unwrap(),
            expected
        );
        assert_eq!(
            parse_date_time_stamp("2026-03-01T12:00:00-00:00").unwrap(),
            expected
        );
    }

    #[test]
    fn accepts_fractional_seconds() {
        let parsed = parse_date_time_stamp("2026-03-01T12:00:00.123456789123Z").unwrap();
        assert_eq!(
            parsed,
            noon_2026_03_01() + Duration::from_nanos(123_456_789)
        );
        let parsed = parse_date_time_stamp("2026-03-01T12:00:00.5Z").unwrap();
        assert_eq!(parsed, noon_2026_03_01() + Duration::from_millis(500));
    }

    /// The instant is computed without a date library; pin it against Unix
    /// times worked out independently, across eras and both sides of 1970.
    #[test]
    fn computes_the_instant_across_eras() {
        for (value, unix) in [
            ("1970-01-01T00:00:00Z", 0),
            ("1969-12-31T23:59:59Z", -1),
            ("2000-02-29T13:14:15Z", 951_830_055),
            ("1600-03-01T00:00:00Z", -11_670_912_000),
            ("9999-12-31T23:59:59Z", 253_402_300_799),
            ("0001-01-01T00:00:00Z", -62_135_596_800),
        ] {
            let parsed = parse_date_time_stamp(value).unwrap();
            assert_eq!(affinidi_time::unix_seconds(parsed), unix, "{value}");
        }
    }

    #[test]
    fn accepts_february_29_in_leap_years_only() {
        assert!(parse_date_time_stamp("2024-02-29T00:00:00Z").is_ok());
        assert!(parse_date_time_stamp("2000-02-29T00:00:00Z").is_ok());
        assert!(parse_date_time_stamp("2026-02-29T00:00:00Z").is_err());
        assert!(parse_date_time_stamp("1900-02-29T00:00:00Z").is_err());
    }

    #[test]
    fn rejects_out_of_range_fields() {
        for value in [
            "2026-00-10T00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-06-31T00:00:00Z",
            "2026-01-10T24:00:00Z",
            "2026-01-10T23:60:00Z",
            "2026-01-10T23:59:60Z",
            "2026-01-10T23:59:59+14:01",
            "2026-01-10T23:59:59-15:00",
            "2026-01-10T23:59:59+02:60",
        ] {
            assert!(
                parse_date_time_stamp(value).is_err(),
                "{value} must be refused"
            );
        }
    }

    #[test]
    fn rejects_malformed_shapes() {
        for value in [
            "",
            "2026-01-10",
            "2026-01-10T00:00:00",
            "2026-01-10t00:00:00Z",
            "2026-01-10T00:00:00z",
            "2026-01-10 00:00:00Z",
            "2026-1-10T00:00:00Z",
            "26-01-10T00:00:00Z",
            "+2026-01-10T00:00:00Z",
            "2026-01-10T00:00Z",
            "2026-01-10T00:00:00.Z",
            "2026-01-10T00:00:00+0200",
            "2026-01-10T00:00:00+02",
            "2026-01-10T00:00:00Z ",
            "2026-01-10T00:00:00ZZ",
            "２０２６-01-10T00:00:00Z",
            "not a date",
        ] {
            assert!(
                parse_date_time_stamp(value).is_err(),
                "{value:?} must be refused"
            );
        }
    }
}
