# Changelog

All notable changes to `affinidi-net-guard` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.4] - 2026-12-05

### Fixed

- `192.88.99.0/24`, the deprecated 6to4 relay anycast prefix (RFC 7526,
  not globally reachable per IANA), now classifies as `IpClass::Reserved`
  instead of `Global`, and so do its IPv4-mapped, IPv4-compatible, NAT64
  (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002:c058:63xx::/40`) and
  Teredo forms. `public_internet()` refuses them.
- The RFC 9780 dummy prefix `100:0:0:1::/64` now classifies as `Reserved`
  (previously `Global`), alongside the discard-only `100::/64`.
- IPv6 addresses outside global unicast `2000::/3` that no other class
  covers (unassigned, "Reserved by IETF" in the IANA IPv6 address space
  registry, such as `1::1`, `4000::/2`, `fe00::/9` or the SIIT
  `::ffff:0:0:0/96`) now classify as `Reserved` instead of `Global`: the
  classifier fails closed for unassigned space.

### Added

- Table-driven tests of every IANA IPv4 and IPv6 special-purpose range,
  with addresses at both ends inside each range and just outside it.
- `conformance/egress-vectors.v1.json` pins the changes above with new `ip`
  vectors.

## [0.1.3] - 2026-12-04

### Changed

- `EgressPolicy::allow_cidrs` no longer re-admits the cloud-metadata
  addresses that sit outside link-local: `100.100.100.200` (Alibaba Cloud, in
  carrier-grade NAT), `192.0.0.192` (Oracle Cloud) and `fd00:ec2::254` (AWS
  IMDS over IPv6, in unique-local space), nor an IPv6 form embedding one of
  the IPv4 ones. A range covering them, such as `100.64.0.0/10` or
  `fd00::/8`, still admits the rest of its addresses. No other address class
  changes, and a policy without `allow_cidrs` behaves as before.
- `conformance/egress-vectors.v1.json` pins this with new `allowCidrs`
  vectors, and its `allowCidrs` field description names the addresses.

## [0.1.2] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064); this crate
  keeps its stricter `#![forbid(unsafe_code)]`.

## [0.1.1] - 2026-10-01

### Fixed

- wasm32 builds no longer warn. `EgressPolicy::check_resolved` (crate-private,
  called only from the native-only DNS resolver) is now compiled only on
  native targets, and so is its `SocketAddr` import. No API or behaviour
  change on any target.

## [0.1.0] - 2026-09-11

Initial release: one egress guard for URLs an attacker can influence, extracted
from the SSRF guard in `affinidi-did-web` 0.1.4 and generalised. See
[ADR 0006](../../../docs/adr/0006-egress-guard-for-attacker-influenceable-urls.md).

### Added

- `classify` / `is_globally_routable` / `IpClass` / `Embedding`: pure address
  classification over the IANA special-purpose registries, including the
  IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4
  and Teredo forms, which are classified by the IPv4 address they carry.
- `EgressPolicy`: `public_internet()` (https/wss, globally routable addresses,
  no special-use names, no userinfo); narrowing `with_allow_list`,
  `with_schemes` and `with_ports`; `allow_cidrs` for explicit internal ranges
  (never loopback, link-local, unspecified, multicast or broadcast); and
  `with_dev_loopback`, whose `DevLoopback` token exists only with the
  `dev-loopback` feature.
- `VettedUrl`, built only by `EgressPolicy::vet` / `vet_url`, with a canonical
  `host()` for operator display and `join_same_origin`.
- `GuardedResolver` / `guarded_dns_resolver`: a `reqwest` resolver that fails a
  name if any answer is blocked and returns only vetted addresses, closing DNS
  rebinding.
- `RedirectMode` / `redirect_policy`: `None` (default), `SameOrigin`, and
  `ReVet` (hop cap, every hop re-vetted, no https-to-http downgrade).
- `GuardedClientBuilder` / `GuardedClient`: both halves on one client, with no
  proxy, 10 s / 5 s timeouts, no `Referer` on redirects, `https_only` unless dev
  loopback, `execute` for externally built requests, and `read_body_capped`
  (1 MiB default).
- `EgressError` and `blocked_in_chain`, which recovers a refusal from a
  `reqwest::Error`.
- `conformance/egress-vectors.v1.json`, the vector file shared with the
  TypeScript and Swift guards, and a runner in the test suite that executes the
  `ip`, `url`, `names`, `scheme`, `dns`, `rebinding` and `redirect` sections
  (the last two against local TLS listeners) and skips `webvh` and
  `mediatorDoc` with a declared reason.

### Changed relative to the `affinidi-did-web` 0.1.4 guard

- Also refuses documentation, multicast, reserved, benchmarking and
  protocol-assignment space, and 6to4, Teredo and local-use NAT64 addresses
  that embed a non-routable IPv4 address.
- Also refuses the special-use names `*.internal`, `*.home.arpa` and
  single-label names.
