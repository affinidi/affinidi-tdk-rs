# Affinidi Time Changelog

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
