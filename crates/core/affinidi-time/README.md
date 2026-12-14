# affinidi-time

[![Crates.io](https://img.shields.io/crates/v/affinidi-time.svg)](https://crates.io/crates/affinidi-time)
[![Documentation](https://docs.rs/affinidi-time/badge.svg)](https://docs.rs/affinidi-time)
[![Rust](https://img.shields.io/badge/rust-1.95.0%2B-blue.svg?maxAge=3600)](https://github.com/affinidi/affinidi-tdk-rs/tree/main/crates/core/affinidi-time/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green.svg)](https://github.com/affinidi/affinidi-tdk-rs/blob/main/LICENSE)

RFC 3339 timestamps at crate boundaries, using only std types.

A public API that takes or returns a third-party time type ties every caller to
that crate. When it is replaced (as `chrono` is being, RUSTSEC-2026-0543),
every consumer takes a breaking change. Affinidi crates instead expose
`std::time::SystemTime` (an instant) and `std::time::Duration` (a span), which
every Rust time library converts to and from. This crate does the RFC 3339
parsing and formatting, with its date library kept private.

## Installation

```toml
[dependencies]
affinidi-time = "0.1"
```

## What it provides

- `parse_rfc3339` / `format_rfc3339` / `format_rfc3339_secs`: RFC 3339 text
  to and from `SystemTime`. Formatting writes UTC with `Z` and the same
  fractional digits `chrono` wrote, so output is unchanged after a migration.
- `Rfc3339Timestamp`: a serde type for a timestamp carried in a document. It
  keeps the exact text it was given, so re-serializing never changes the bytes
  (or breaks a signature over them), and exposes the instant as `SystemTime`.
- `Rfc3339Date`: the same for an RFC 3339 `full-date`.
- `serde_rfc3339` / `serde_rfc3339_option`: `#[serde(with = ...)]` modules for
  `SystemTime` fields.
- `unix_seconds` / `from_unix_seconds`.
- `format_http_date` / `parse_http_date` / `parse_http_date_lenient`: RFC 9110
  HTTP-date (`Sun, 06 Nov 1994 08:49:37 GMT`) to and from `SystemTime`. The
  formatter and the default reader use IMF-fixdate only; the lenient reader
  also accepts the obsolete RFC 850 and asctime forms.

```rust
use affinidi_time::Rfc3339Timestamp;

let ts: Rfc3339Timestamp = "2026-12-13T10:30:00+05:30".parse()?;
assert_eq!(ts.to_string(), "2026-12-13T10:30:00+05:30");
let instant: std::time::SystemTime = ts.system_time();
# Ok::<(), affinidi_time::TimeError>(())
```

## License

Apache-2.0
