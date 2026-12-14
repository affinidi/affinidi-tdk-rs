//! RFC 3339 timestamps at crate boundaries, using only std types.
//!
//! A public API that takes or returns a third-party time type ties every
//! caller to that crate: when it is replaced, every consumer takes a breaking
//! change. This crate keeps the boundary on [`std::time::SystemTime`] (an
//! instant) and [`std::time::Duration`] (a span), which every Rust time
//! library converts to and from, and keeps the date library it parses and
//! formats with private.
//!
//! - [`now`] is the current time as a [`SystemTime`], also on
//!   `wasm32-unknown-unknown`, where `SystemTime::now()` panics.
//! - [`parse_rfc3339`] and [`format_rfc3339`] convert between RFC 3339 text
//!   and [`SystemTime`].
//! - [`Rfc3339Timestamp`] is a serde type for a timestamp that is carried in a
//!   document, such as a credential's `validFrom` or a proof's `created`. It
//!   keeps the exact text it was given, so re-serializing a document never
//!   changes its bytes (and never breaks a signature made over them), and it
//!   exposes the instant as a [`SystemTime`].
//! - [`Rfc3339Date`] is the same for an RFC 3339 `full-date` (`2026-12-13`).
//! - [`serde_rfc3339`] and [`serde_rfc3339_option`] serialize a [`SystemTime`]
//!   field as RFC 3339 text.
//! - [`format_http_date`], [`parse_http_date`] and [`parse_http_date_lenient`]
//!   convert between an RFC 9110 HTTP-date (`Sun, 06 Nov 1994 08:49:37 GMT`,
//!   the form of `Date` and `Retry-After`) and [`SystemTime`]; see
//!   [`http_date`].
//!
//! ```
//! use affinidi_time::{Rfc3339Timestamp, parse_rfc3339};
//! use std::time::{Duration, UNIX_EPOCH};
//!
//! let ts: Rfc3339Timestamp = "2026-12-13T10:30:00+05:30".parse().unwrap();
//! assert_eq!(ts.as_str(), "2026-12-13T10:30:00+05:30");
//! assert_eq!(ts.system_time(), parse_rfc3339("2026-12-13T05:00:00Z").unwrap());
//! assert_eq!(
//!     ts.system_time().duration_since(UNIX_EPOCH).unwrap(),
//!     Duration::from_secs(1_797_138_000),
//! );
//! ```

use std::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use time::{
    Date, OffsetDateTime, UtcOffset,
    format_description::{
        FormatItem,
        well_known::{
            Rfc3339,
            iso8601::{Config, EncodedConfig, Iso8601, TimePrecision},
        },
    },
    macros::format_description,
};

pub mod http_date;
pub use http_date::{format_http_date, parse_http_date, parse_http_date_lenient};

/// Why a time could not be parsed or formatted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TimeError {
    /// The text is not an RFC 3339 `date-time` (or, for [`Rfc3339Date`], a
    /// `full-date`).
    #[error("not an RFC 3339 {expected}: {input:?}")]
    Parse {
        /// What was expected: `date-time` or `full-date`.
        expected: &'static str,
        /// The text that was refused.
        input: String,
    },
    /// The instant cannot be written as RFC 3339 (or as an HTTP-date): its
    /// year is outside 0000..=9999. Also returned when parsed text names an
    /// instant the platform's `SystemTime` cannot hold.
    #[error("time out of the range RFC 3339 can represent: {0}")]
    OutOfRange(String),
    /// The text is not an RFC 9110 HTTP-date: see [`http_date`].
    #[error("not an RFC 9110 {expected}: {input:?}")]
    ParseHttpDate {
        /// What was expected: `IMF-fixdate` ([`parse_http_date`]) or
        /// `HTTP-date` ([`parse_http_date_lenient`]).
        expected: &'static str,
        /// The text that was refused.
        input: String,
    },
}

/// The current time.
///
/// Use this instead of [`SystemTime::now`]: on `wasm32-unknown-unknown`,
/// where `SystemTime::now` panics, it reads the JavaScript clock
/// (`Date.now()`, millisecond precision). Everywhere else it is
/// `SystemTime::now()`.
pub fn now() -> SystemTime {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    {
        // Date.now() is a non-negative, finite count of milliseconds.
        let millis = js_sys::Date::now();
        UNIX_EPOCH + Duration::from_millis(millis.max(0.0) as u64)
    }
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        SystemTime::now()
    }
}

/// Parse an RFC 3339 `date-time`, such as `2026-12-13T10:30:00Z` or
/// `2026-12-13T10:30:00.5+05:30`, into the instant it names.
///
/// The offset is required, as RFC 3339 requires; a time with no offset is
/// refused, because it does not name an instant.
pub fn parse_rfc3339(text: &str) -> Result<SystemTime, TimeError> {
    let parsed = OffsetDateTime::parse(text, &Rfc3339).map_err(|_| TimeError::Parse {
        expected: "date-time",
        input: text.to_owned(),
    })?;
    to_system_time(parsed)
}

/// `From<OffsetDateTime>` panics where the platform's `SystemTime` cannot hold
/// the instant (Windows starts at 1601); this is an error instead.
fn to_system_time(time: OffsetDateTime) -> Result<SystemTime, TimeError> {
    let nanos = time.unix_timestamp_nanos();
    let magnitude = u64::try_from(nanos.unsigned_abs() / 1_000_000_000)
        .map(Duration::from_secs)
        .ok()
        .zip(u32::try_from(nanos.unsigned_abs() % 1_000_000_000).ok())
        .map(|(secs, sub)| secs + Duration::from_nanos(u64::from(sub)));
    let instant = magnitude.and_then(|magnitude| {
        if nanos >= 0 {
            UNIX_EPOCH.checked_add(magnitude)
        } else {
            UNIX_EPOCH.checked_sub(magnitude)
        }
    });
    instant.ok_or_else(|| TimeError::OutOfRange(format!("{time} on this platform")))
}

/// Format an instant as RFC 3339 in UTC (`Z`), with as many fractional digits
/// as it needs: none, 3, 6 or 9.
///
/// This is the form `chrono` used when serializing a `DateTime<Utc>`, so
/// documents written before and after a migration to this crate match byte
/// for byte.
pub fn format_rfc3339(time: SystemTime) -> Result<String, TimeError> {
    let utc = to_utc(time)?;
    let nanos = utc.nanosecond();
    let precision = if nanos == 0 {
        None
    } else if nanos % 1_000_000 == 0 {
        Some(3)
    } else if nanos % 1_000 == 0 {
        Some(6)
    } else {
        Some(9)
    };
    format_utc(utc, precision)
}

/// Format an instant as RFC 3339 in UTC (`Z`) to whole seconds, such as
/// `2026-12-13T05:00:00Z`. Any fraction of a second is dropped, not rounded.
pub fn format_rfc3339_secs(time: SystemTime) -> Result<String, TimeError> {
    format_utc(to_utc(time)?, None)
}

/// Seconds since the Unix epoch, negative before it. A fraction of a second
/// is dropped toward the earlier second.
pub fn unix_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
        Err(before) => {
            let before = before.duration();
            let secs = i64::try_from(before.as_secs()).unwrap_or(i64::MAX);
            if before.subsec_nanos() == 0 {
                -secs
            } else {
                -secs.saturating_add(1)
            }
        }
    }
}

/// The instant `seconds` after the Unix epoch (before it when negative), or
/// `None` where the platform's `SystemTime` cannot hold it.
pub fn from_unix_seconds(seconds: i64) -> Option<SystemTime> {
    let magnitude = Duration::from_secs(seconds.unsigned_abs());
    if seconds >= 0 {
        UNIX_EPOCH.checked_add(magnitude)
    } else {
        UNIX_EPOCH.checked_sub(magnitude)
    }
}

fn to_utc(time: SystemTime) -> Result<OffsetDateTime, TimeError> {
    // `From<SystemTime>` panics outside time's supported range; convert by
    // hand so an extreme instant is an error instead.
    let (negative, span) = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => (false, after),
        Err(before) => (true, before.duration()),
    };
    let nanos =
        i128::try_from(span.as_nanos()).map_err(|_| TimeError::OutOfRange(format!("{time:?}")))?;
    let nanos = if negative { -nanos } else { nanos };
    let utc = OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|_| TimeError::OutOfRange(format!("{time:?}")))?;
    if !(0..=9999).contains(&utc.year()) {
        return Err(TimeError::OutOfRange(format!("year {}", utc.year())));
    }
    Ok(utc)
}

fn format_utc(utc: OffsetDateTime, fraction_digits: Option<u8>) -> Result<String, TimeError> {
    const fn config(precision: TimePrecision) -> EncodedConfig {
        Config::DEFAULT
            .set_time_precision(precision)
            .set_year_is_six_digits(false)
            .encode()
    }
    const SECS: EncodedConfig = config(TimePrecision::Second {
        decimal_digits: None,
    });
    const MILLIS: EncodedConfig = config(TimePrecision::Second {
        decimal_digits: core::num::NonZeroU8::new(3),
    });
    const MICROS: EncodedConfig = config(TimePrecision::Second {
        decimal_digits: core::num::NonZeroU8::new(6),
    });
    const NANOS: EncodedConfig = config(TimePrecision::Second {
        decimal_digits: core::num::NonZeroU8::new(9),
    });

    let utc = utc.to_offset(UtcOffset::UTC);
    let result = match fraction_digits {
        None => utc.format(&Iso8601::<SECS>),
        Some(3) => utc.format(&Iso8601::<MILLIS>),
        Some(6) => utc.format(&Iso8601::<MICROS>),
        Some(_) => utc.format(&Iso8601::<NANOS>),
    };
    result.map_err(|e| TimeError::OutOfRange(e.to_string()))
}

/// An RFC 3339 `date-time` carried in a document, kept as the exact text it
/// was given.
///
/// Parsing validates the text and records the instant it names, so
/// [`Self::system_time`] costs nothing. Serializing writes the original text
/// back unchanged: `+05:30` stays `+05:30` and `.500` stays `.500`. Use this
/// for any timestamp inside data that is signed or hashed, where rewriting it
/// would change the bytes.
///
/// Equality and hashing compare the text, so two values naming the same
/// instant in different forms (`Z` and `+00:00`) are different documents.
/// Ordering is by instant, then by text.
#[derive(Clone)]
pub struct Rfc3339Timestamp {
    text: String,
    instant: SystemTime,
}

impl Rfc3339Timestamp {
    /// Parse and keep `text`. See [`parse_rfc3339`] for what is accepted.
    pub fn parse(text: impl Into<String>) -> Result<Self, TimeError> {
        let text = text.into();
        let instant = parse_rfc3339(&text)?;
        Ok(Self { text, instant })
    }

    /// A timestamp for `time`, written as [`format_rfc3339`] writes it.
    pub fn from_system_time(time: SystemTime) -> Result<Self, TimeError> {
        let text = format_rfc3339(time)?;
        // Re-read the text so the instant is exactly what it says.
        let instant = parse_rfc3339(&text)?;
        Ok(Self { text, instant })
    }

    /// A timestamp for `time` in whole seconds, written as
    /// [`format_rfc3339_secs`] writes it: the form for stamping a new
    /// document, where a full-precision time would be a fingerprint.
    pub fn from_system_time_secs(time: SystemTime) -> Result<Self, TimeError> {
        let text = format_rfc3339_secs(time)?;
        let instant = parse_rfc3339(&text)?;
        Ok(Self { text, instant })
    }

    /// The current time in whole seconds; see [`Self::from_system_time_secs`].
    pub fn now_secs() -> Result<Self, TimeError> {
        Self::from_system_time_secs(now())
    }

    /// The timestamp as it was given.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The instant the timestamp names.
    pub fn system_time(&self) -> SystemTime {
        self.instant
    }

    /// The text, consuming the timestamp.
    pub fn into_string(self) -> String {
        self.text
    }
}

impl fmt::Debug for Rfc3339Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Rfc3339Timestamp").field(&self.text).finish()
    }
}

impl fmt::Display for Rfc3339Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl FromStr for Rfc3339Timestamp {
    type Err = TimeError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl TryFrom<String> for Rfc3339Timestamp {
    type Error = TimeError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}

impl TryFrom<&str> for Rfc3339Timestamp {
    type Error = TimeError;
    fn try_from(text: &str) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}

impl TryFrom<SystemTime> for Rfc3339Timestamp {
    type Error = TimeError;
    fn try_from(time: SystemTime) -> Result<Self, Self::Error> {
        Self::from_system_time(time)
    }
}

impl From<Rfc3339Timestamp> for SystemTime {
    fn from(ts: Rfc3339Timestamp) -> Self {
        ts.instant
    }
}

impl From<Rfc3339Timestamp> for String {
    fn from(ts: Rfc3339Timestamp) -> Self {
        ts.text
    }
}

impl AsRef<str> for Rfc3339Timestamp {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl PartialEq for Rfc3339Timestamp {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for Rfc3339Timestamp {}

impl Hash for Rfc3339Timestamp {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.text.hash(state);
    }
}

impl PartialOrd for Rfc3339Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Rfc3339Timestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.instant
            .cmp(&other.instant)
            .then_with(|| self.text.cmp(&other.text))
    }
}

impl Serialize for Rfc3339Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for Rfc3339Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(text).map_err(de::Error::custom)
    }
}

/// An RFC 3339 `full-date` (`2026-12-13`) carried in a document, kept as the
/// exact text it was given. It names a calendar day, not an instant.
///
/// Equality, hashing and ordering follow the text, which for a `full-date` is
/// also calendar order.
#[derive(Clone)]
pub struct Rfc3339Date {
    text: String,
    ymd: (i32, u8, u8),
    start_of_day: SystemTime,
}

const FULL_DATE: &[FormatItem<'static>] = format_description!("[year]-[month]-[day]");

impl Rfc3339Date {
    /// Parse and keep `text`, which must be `YYYY-MM-DD`.
    pub fn parse(text: impl Into<String>) -> Result<Self, TimeError> {
        let text = text.into();
        let refused = || TimeError::Parse {
            expected: "full-date",
            input: text.clone(),
        };
        let date = Date::parse(&text, FULL_DATE).map_err(|_| refused())?;
        let start_of_day = to_system_time(date.midnight().assume_utc())?;
        Ok(Self {
            ymd: (date.year(), u8::from(date.month()), date.day()),
            start_of_day,
            text,
        })
    }

    /// The date as it was given.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The year, month (1–12) and day (1–31).
    pub fn ymd(&self) -> (i32, u8, u8) {
        self.ymd
    }

    /// Midnight UTC at the start of this date.
    pub fn start_of_day_utc(&self) -> SystemTime {
        self.start_of_day
    }

    /// The text, consuming the date.
    pub fn into_string(self) -> String {
        self.text
    }
}

impl PartialEq for Rfc3339Date {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for Rfc3339Date {}

impl Hash for Rfc3339Date {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.text.hash(state);
    }
}

impl PartialOrd for Rfc3339Date {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Rfc3339Date {
    fn cmp(&self, other: &Self) -> Ordering {
        self.text.cmp(&other.text)
    }
}

impl fmt::Debug for Rfc3339Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Rfc3339Date").field(&self.text).finish()
    }
}

impl fmt::Display for Rfc3339Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl FromStr for Rfc3339Date {
    type Err = TimeError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl TryFrom<String> for Rfc3339Date {
    type Error = TimeError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}

impl TryFrom<&str> for Rfc3339Date {
    type Error = TimeError;
    fn try_from(text: &str) -> Result<Self, Self::Error> {
        Self::parse(text)
    }
}

impl AsRef<str> for Rfc3339Date {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl Serialize for Rfc3339Date {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for Rfc3339Date {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(text).map_err(de::Error::custom)
    }
}

/// Serialize a [`SystemTime`] field as RFC 3339 ([`format_rfc3339`]) and read
/// it back with [`parse_rfc3339`]: `#[serde(with = "affinidi_time::serde_rfc3339")]`.
///
/// The field holds only the instant, so a non-`Z` offset read in is written
/// back as `Z`. Use [`Rfc3339Timestamp`] where the text must survive.
pub mod serde_rfc3339 {
    use super::*;

    /// Serialize `time` as RFC 3339.
    pub fn serialize<S: Serializer>(time: &SystemTime, serializer: S) -> Result<S::Ok, S::Error> {
        let text = format_rfc3339(*time).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&text)
    }

    /// Deserialize RFC 3339 text into a [`SystemTime`].
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SystemTime, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse_rfc3339(&text).map_err(de::Error::custom)
    }
}

/// [`serde_rfc3339`] for an `Option<SystemTime>` field. Pair it with
/// `#[serde(default, skip_serializing_if = "Option::is_none")]` where absence
/// is allowed.
pub mod serde_rfc3339_option {
    use super::*;

    /// Serialize `time` as RFC 3339, or `None` as null.
    pub fn serialize<S: Serializer>(
        time: &Option<SystemTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match time {
            Some(time) => super::serde_rfc3339::serialize(time, serializer),
            None => serializer.serialize_none(),
        }
    }

    /// Deserialize optional RFC 3339 text into a [`SystemTime`].
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<SystemTime>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| parse_rfc3339(&text).map_err(de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn epoch(secs: i64) -> SystemTime {
        from_unix_seconds(secs).unwrap()
    }

    fn at(secs: i64, nanos: u32) -> SystemTime {
        epoch(secs) + Duration::from_nanos(u64::from(nanos))
    }

    #[test]
    fn parses_offsets_to_the_same_instant() {
        let z = parse_rfc3339("2026-12-13T05:00:00Z").unwrap();
        for text in [
            "2026-12-13T05:00:00+00:00",
            "2026-12-13T10:30:00+05:30",
            "2026-12-12T21:00:00-08:00",
            "2026-12-13t05:00:00z",
            // RFC 3339 5.6 allows a space for `T`; chrono accepted it too.
            "2026-12-13 05:00:00Z",
        ] {
            assert_eq!(parse_rfc3339(text).unwrap(), z, "{text}");
        }
        assert_eq!(z, epoch(1_797_138_000));
    }

    #[test]
    fn parses_fractions_and_dates_before_the_epoch() {
        assert_eq!(
            parse_rfc3339("1970-01-01T00:00:00.5Z").unwrap(),
            at(0, 500_000_000)
        );
        assert_eq!(parse_rfc3339("1969-12-31T23:59:59Z").unwrap(), epoch(-1));
        assert_eq!(
            parse_rfc3339("0001-01-01T00:00:00Z").unwrap(),
            epoch(-62_135_596_800)
        );
    }

    #[test]
    fn refuses_what_is_not_rfc_3339() {
        for text in [
            "",
            "2026-12-13",
            "2026-12-13T05:00:00",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-12-13T05:00:00+5:30",
            "1797051600",
            "2026-12-13T05:00:00Zjunk",
        ] {
            assert!(
                matches!(parse_rfc3339(text), Err(TimeError::Parse { .. })),
                "{text:?}"
            );
        }
    }

    /// The forms chrono wrote for a `DateTime<Utc>`, so output is unchanged
    /// after a migration.
    #[test]
    fn formats_like_chrono_serialized_utc() {
        let cases = [
            (at(1_797_138_000, 0), "2026-12-13T05:00:00Z"),
            (at(1_797_138_000, 500_000_000), "2026-12-13T05:00:00.500Z"),
            (at(1_797_138_000, 123_000), "2026-12-13T05:00:00.000123Z"),
            (at(1_797_138_000, 1), "2026-12-13T05:00:00.000000001Z"),
            (epoch(-1), "1969-12-31T23:59:59Z"),
        ];
        for (time, text) in cases {
            assert_eq!(format_rfc3339(time).unwrap(), text);
            assert_eq!(parse_rfc3339(text).unwrap(), time, "{text}");
        }
        assert_eq!(
            format_rfc3339_secs(at(1_797_138_000, 999_999_999)).unwrap(),
            "2026-12-13T05:00:00Z"
        );
    }

    #[test]
    fn refuses_to_format_years_rfc_3339_cannot_write() {
        let far = UNIX_EPOCH + Duration::from_secs(400 * 365 * 86_400 * 25);
        assert!(matches!(format_rfc3339(far), Err(TimeError::OutOfRange(_))));
        let ancient = UNIX_EPOCH - Duration::from_secs(2100 * 366 * 86_400);
        assert!(matches!(
            format_rfc3339(ancient),
            Err(TimeError::OutOfRange(_))
        ));
    }

    #[test]
    fn unix_seconds_round_trips_and_floors() {
        for secs in [0, 1, -1, 1_797_138_000, -62_135_596_800] {
            assert_eq!(unix_seconds(epoch(secs)), secs);
            assert_eq!(from_unix_seconds(secs).map(unix_seconds), Some(secs));
        }
        assert_eq!(unix_seconds(at(-1, 500_000_000)), -1);
        assert_eq!(unix_seconds(UNIX_EPOCH - Duration::from_millis(500)), -1);
    }

    #[test]
    fn a_timestamp_keeps_its_text_through_serde() {
        for text in [
            "2026-12-13T10:30:00+05:30",
            "2026-12-13T05:00:00.500Z",
            "2026-12-13t05:00:00z",
        ] {
            let json = format!("\"{text}\"");
            let ts: Rfc3339Timestamp = serde_json::from_str(&json).unwrap();
            assert_eq!(ts.as_str(), text);
            assert_eq!(serde_json::to_string(&ts).unwrap(), json);
            assert_eq!(ts.system_time(), parse_rfc3339(text).unwrap());
        }
        assert!(serde_json::from_str::<Rfc3339Timestamp>("\"2026-12-13\"").is_err());
        assert!(serde_json::from_str::<Rfc3339Timestamp>("1797051600").is_err());
    }

    #[test]
    fn timestamps_compare_text_and_order_by_instant() {
        let z: Rfc3339Timestamp = "2026-12-13T05:00:00Z".parse().unwrap();
        let offset: Rfc3339Timestamp = "2026-12-13T10:30:00+05:30".parse().unwrap();
        let later: Rfc3339Timestamp = "2026-12-13T05:00:01+00:00".parse().unwrap();
        assert_ne!(z, offset, "same instant, different documents");
        assert_eq!(z.system_time(), offset.system_time());
        assert!(z < later && offset < later);
        assert_eq!(z.cmp(&offset), z.as_str().cmp(offset.as_str()));
    }

    #[test]
    fn a_timestamp_from_an_instant_uses_the_canonical_form() {
        let ts = Rfc3339Timestamp::from_system_time(at(1_797_138_000, 500_000_000)).unwrap();
        assert_eq!(ts.as_str(), "2026-12-13T05:00:00.500Z");
        assert_eq!(SystemTime::from(ts), at(1_797_138_000, 500_000_000));
    }

    #[test]
    fn a_timestamp_in_whole_seconds_drops_the_fraction() {
        let ts = Rfc3339Timestamp::from_system_time_secs(at(1_797_138_000, 999_999_999)).unwrap();
        assert_eq!(ts.as_str(), "2026-12-13T05:00:00Z");
        assert_eq!(ts.system_time(), epoch(1_797_138_000));
        let now = Rfc3339Timestamp::now_secs().unwrap();
        assert!(now.as_str().ends_with('Z') && !now.as_str().contains('.'));
    }

    #[test]
    fn dates_keep_text_and_validate() {
        let d: Rfc3339Date = serde_json::from_str("\"2024-02-29\"").unwrap();
        assert_eq!(d.ymd(), (2024, 2, 29));
        assert_eq!(serde_json::to_string(&d).unwrap(), "\"2024-02-29\"");
        assert_eq!(d.start_of_day_utc(), epoch(1_709_164_800));
        for bad in ["2023-02-29", "2024-2-29", "2024-02-29T00:00:00Z", ""] {
            assert!(Rfc3339Date::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Rfc3339Date::parse("2024-01-31").unwrap() < d);
    }

    #[test]
    fn system_time_fields_use_the_serde_modules() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Doc {
            #[serde(with = "serde_rfc3339")]
            at: SystemTime,
            #[serde(
                default,
                skip_serializing_if = "Option::is_none",
                with = "serde_rfc3339_option"
            )]
            until: Option<SystemTime>,
        }
        let doc: Doc = serde_json::from_str(r#"{"at":"2026-12-13T10:30:00+05:30"}"#).unwrap();
        assert_eq!(doc.at, epoch(1_797_138_000));
        assert_eq!(doc.until, None);
        assert_eq!(
            serde_json::to_string(&doc).unwrap(),
            r#"{"at":"2026-12-13T05:00:00Z"}"#
        );
        let both = Doc {
            at: epoch(0),
            until: Some(epoch(60)),
        };
        let json = serde_json::to_string(&both).unwrap();
        assert_eq!(
            json,
            r#"{"at":"1970-01-01T00:00:00Z","until":"1970-01-01T00:01:00Z"}"#
        );
        assert_eq!(serde_json::from_str::<Doc>(&json).unwrap(), both);
    }
}
