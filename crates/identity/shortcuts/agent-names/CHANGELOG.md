# Changelog

All notable changes to `agent-names` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-02

the deprecated `reqwest::Client` constructor is gone (#1202)

**Breaking (R3.6).** Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- **Removed: `HttpRedirectResolver::with_client`** (deprecated in 0.1.4) and the `ClientOrigin::CallerClient`
  variant only it used. Use the `with_client_builder*` constructors.

- Moves to the new generation of its affinidi dependencies (affinidi-did-common's `Document` are in this crate's public API).

## [0.2.0] - 2026-11-17

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-did-common's `Document` appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

## [0.1.5] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-did-common`
  0.4 -> 0.4.8, `url` 2 -> 2.5.

## [0.1.4] - 2026-11-11

### Changed

- `HttpRedirectResolver` builds its client through `affinidi-net-guard`, as
  `affinidi-did-web` and `affinidi-did-webs` do. What a name's host resolves
  to is now checked by the client's DNS resolver on the connection that is
  actually made, instead of by a separate lookup before the request, so the
  address that was checked is the address used. Proxies (including
  `HTTPS_PROXY` / `ALL_PROXY` from the environment) are turned off, because a
  proxy resolves the name itself.
- URLs are vetted with `EgressPolicy::public_internet()`, which refuses more
  than the previous classifier did: `0.0.0.0/8`, deprecated site-local
  `fec0::/10`, IPv6 documentation ranges, and the IPv4-compatible, NAT64 and
  6to4 spellings of non-public IPv4 addresses. Special-use names
  (`localhost`, `*.local`, `*.internal`, `*.home.arpa`, single-label names)
  are refused with the new `AgentNameError::BlockedHost`.
- `HttpRedirectResolver::new()` sets a 5s connect timeout alongside the 20s
  request timeout, and panics if the HTTP client cannot be built (as
  `reqwest::Client::new` does) instead of falling back to a default client
  that follows redirects and has no timeout.

### Added

- `HttpRedirectResolver::with_client_builder(builder)`: a caller-configured
  `reqwest::ClientBuilder`, with the redirect, proxy and DNS settings applied
  after the caller's own, and the default timeouts (any timeout set on the
  builder is replaced).
- `HttpRedirectResolver::with_client_builder_and_timeouts(builder, timeout,
  connect_timeout)`: the same, with the caller's timeouts.
- `DEFAULT_CONNECT_TIMEOUT`.
- `AgentNameError::BlockedHost` (the enum is `#[non_exhaustive]`).

### Deprecated

- `HttpRedirectResolver::with_client`: a built client cannot be given the
  connect-time address check. Use `with_client_builder`.

### Behaviour change (R3.6)

Under the default settings a name now fails to resolve when its host is only
reachable through a proxy, or is a special-use name. `allow_private_addresses(true)`
on a resolver from `new()` still turns all address checks off (it now rebuilds
the client without the DNS check); on one from `with_client_builder` the DNS
check stays and only private IP literals are admitted.

## [0.1.3] - 2026-07-23

### Added

- Support for the **community name** — an agent name with an empty local part,
  `example.com/@`, which the agent name FAQ defines as the name of the
  verifiable trust community (VTC) owning the domain and which resolves to that
  community's VTA. It was previously rejected as an "empty local name", so no
  conforming implementation built on this crate could parse, resolve or verify
  one.

- `AgentName::is_community()` — true for `example.com/@`. Preferred over
  testing `local_name()` for emptiness: consumers that key per-agent storage by
  local name generally need to route the community case to the domain's own
  identity instead of writing an empty key.

### Changed

- `example.com/@/path` is still rejected, now with the reason "the community
  name '/@' must not be followed by a path" rather than "empty local name after
  '@'". The FAQ admits the community form "without adding any path except the @
  sign", so a trailing path is malformed rather than a context-qualified
  community name.

The community name is an ordinary agent name otherwise: it canonicalises by the
same rules, and Layer-1 `alsoKnownAs` verification applies unchanged. It is
**not** a prefix of the names beneath it — a document claiming `example.com/@`
does not answer for `example.com/@alice`, nor the reverse.

## [0.1.2] - 2026-07-19

### Added

- `CacheServerResolver` — an `AgentNameResolver` backend that asks an
  `affinidi-did-resolver-cache-server` to map a name to a DID, instead of
  following the redirect locally. Centralising the fetch means it happens once
  for many clients, and the SSRF exposure of fetching caller-supplied URLs sits
  on one hardened host rather than on every client.

  It returns **only a DID**. The mandatory Layer-1 `alsoKnownAs` check is still
  performed by the client against a document the client resolved itself — the
  server is a cache, never a trust anchor. This mirrors how the SDK re-verifies
  `did:webvh` logs locally rather than believing the server's document.

- `AgentNameError::CacheServer { name, status, message }`.

### Fixed

- The cache-server backend now reads the response body as text and parses it
  deliberately, rather than deserializing before checking the status. A server
  without the endpoint (an older build, or `enable_agent_names = false`) answers
  404, and an intermediary may answer with HTML; parsing first turned all of
  those into an opaque deserialization error instead of surfacing the status.

## [0.1.1] - 2026-07-19

### Security

- `HttpRedirectResolver` now refuses names that resolve to **non-public
  addresses** — loopback, RFC1918 private, link-local (including the cloud
  metadata address `169.254.169.254`), carrier-grade NAT, benchmarking,
  documentation and reserved ranges, plus their IPv6 equivalents and
  IPv4-mapped forms such as `::ffff:127.0.0.1`. Controlled by
  `allow_private_addresses(bool)`, **off by default**; the check runs on
  **every** redirect hop, since a public host can redirect inward.

  This matters most when the resolver runs **server-side**: an agent name is
  attacker-supplied, so without this a caller could make the DID cache server
  issue requests from inside your network. It is a prerequisite for exposing
  agent name resolution on the cache server.

  **Limitation, stated plainly:** the check resolves the host and inspects the
  addresses it gets *now*; the subsequent request resolves again. A hostile DNS
  server can answer differently for the two lookups (**DNS rebinding**) and
  reach an internal address anyway. Closing that requires pinning the checked IP
  into the connection, which `reqwest` does not expose. This raises the cost of
  SSRF; it does not eliminate it. Do not rely on it as the only control at an
  untrusted network boundary.

- New `AgentNameError::BlockedAddress { name, address }`.

### Known gaps

- The *mid-chain* address check (a public host redirecting inward) is not
  integration-tested, for the same reason as the mid-chain HTTPS check:
  `wiremock` binds `127.0.0.1`, so the entry point is itself private and the
  test would pass for the wrong reason. The per-hop logic is covered by
  `is_public` unit tests.

## [0.1.0] - 2026-07-19

Initial release. Agent names — human-memorable shortcuts of the form
`example.com/@alice` that resolve to DIDs.

### Added

- `AgentName`: parsing, validation and canonicalisation. Canonicalises a missing
  scheme to `https`, the host to lowercase, a default port away, and a trailing
  slash away; deliberately preserves the case of the local name so `@Alice` and
  `@alice` stay distinct identities.
- `AgentName::looks_like_agent_name`: cheap `/@` marker test with no network
  access, for deciding whether an identifier is a DID or a shortcut. Does not
  match a bare `@handle` (agent names are always rooted in a domain) or an email
  address (which has `@` but not `/@`).
- `verify_also_known_as` / `also_known_as_contains`: the **mandatory** Layer-1
  anti-spoofing check. Both sides are canonicalised before comparison; matching
  is exact afterwards, with no prefix or wildcard matching.
- `extract_agent_names`: the authoritative DID → name direction, reading a
  resolved document's `alsoKnownAs`.
- `AgentNameResolver` trait: the pluggable backend seam. Returns
  `Option<Result<..>>` mirroring `affinidi-did-resolver-traits`' `Resolution`, so
  a chain of name backends reads like a chain of DID method resolvers.
- `HttpRedirectResolver`: the default backend, following the web redirect a name
  serves. Redirects are not auto-followed — each hop is inspected explicitly, so
  the hop cap and per-hop HTTPS check are enforceable (mirroring
  `affinidi-did-web`'s SSRF hardening). Plain HTTP is refused unless
  `allow_insecure_http(true)`.
- `AgentNameError`, `#[non_exhaustive]`.

### Notes on what is deliberately absent

- **Layer 2 (the agent name credential)** is not implemented. Layer 1 stops an
  unrelated party pointing a name they control at a DID they do not; it does not
  survive DNS poisoning or a breach of the name's own web server. The
  `AgentNameResolver` trait is where Layer 2 would attach.
- **No DID → candidate-name construction.** The name→DID link is a web redirect
  and is not derivable from DID structure, even for domain-based methods like
  `did:web`, so such a helper would manufacture unverified guesses behind an
  authoritative-looking API.

### Known gaps

- **The redirect contract is unverified against a live implementation.** The
  agent name FAQ does not specify the status code, the form the DID arrives in,
  or any content negotiation, and there is no reference implementation to test
  against (`firstperson.network` is live, but its example names return 404).
  `HttpRedirectResolver` is therefore permissive, and all of that guesswork is
  confined to it.
- **The specification defines no canonical form**, so the canonicalisation rules
  here are this implementation's choice. Two implementations that normalise
  differently will disagree about whether a name verifies.
- The mid-chain HTTPS-downgrade check is not integration-tested: doing so needs
  a TLS-capable mock server, and `wiremock` serves plain HTTP only.
