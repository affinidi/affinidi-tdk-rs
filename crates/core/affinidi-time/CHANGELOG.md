# Affinidi Time Changelog

## [0.1.2] - 2026-12-14

- **Added:** RFC 9110 §5.6.7 HTTP-date support, the form of `Date`,
  `Retry-After`, `Last-Modified` and `Expires`, in the new `http_date` module:
  - `format_http_date` writes IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`)
    from a `SystemTime`, dropping any fraction of a second; a year outside
    0000..=9999 is `TimeError::OutOfRange`.
  - `parse_http_date` reads IMF-fixdate only, the form every sender must
    write.
  - `parse_http_date_lenient` also reads the obsolete RFC 850
    (`Sunday, 06-Nov-94 08:49:37 GMT`) and asctime
    (`Sun Nov  6 08:49:37 1994`) forms that RFC 9110 says recipients must
    accept. A two-digit year follows RFC 9110's 50-year rule against the
    current clock.
  - Both readers follow the grammar exactly: case-sensitive names, `GMT`
    only (no `UT`, `UTC`, `Z` or numeric offsets), no extra or surrounding
    whitespace, the weekday must match the date, the date must exist, and
    second `60` is refused.
- **Added:** `TimeError::ParseHttpDate { expected, input }` for text these
  readers refuse. `TimeError` is `#[non_exhaustive]`, so this is additive.

## [0.1.1] - 2026-12-13

- **Fixed:** the README's license badge returned "404 badge not found" on
  crates.io: a literal `-` in a shields.io badge is written `--`
  (`Apache--2.0`). Documentation only; no code change.

## [0.1.0] - 2026-12-13

First release: RFC 3339 timestamps at crate boundaries using only std types (#1176)

- **Added:** `parse_rfc3339`, `format_rfc3339` (UTC `Z`, the fractional digits
  `chrono` wrote for a `DateTime<Utc>`) and `format_rfc3339_secs`, between RFC
  3339 text and `std::time::SystemTime`.
- **Added:** `Rfc3339Timestamp`, a serde type that keeps the exact text it was
  given and exposes the instant as `SystemTime`, for timestamps inside signed
  or hashed documents (`from_system_time_secs` / `now_secs` stamp a new one in
  whole seconds); and `Rfc3339Date` for an RFC 3339 `full-date`.
- **Added:** `now()`, the current time as a `SystemTime` that also works on
  `wasm32-unknown-unknown` (where `SystemTime::now()` panics), via `Date.now()`.
- **Added:** `serde_rfc3339` and `serde_rfc3339_option` for `SystemTime`
  fields, and `unix_seconds` / `from_unix_seconds`.
- The `time` crate does the parsing and formatting and appears nowhere in the
  public API. No conversion panics: an instant the platform's `SystemTime`
  cannot hold, or a year RFC 3339 cannot write, is a `TimeError::OutOfRange`.
