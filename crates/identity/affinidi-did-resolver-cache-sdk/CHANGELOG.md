# Affinidi DID Resolver Cache SDK

## [0.11.9] - 2026-12-31

A DID found to be deactivated is reported as such, and its document is not kept

- **Added:** `DIDCacheError::Deactivated`, for a did:webvh, did:webs or did:scid whose verified
  history ends in a deactivation. It was `DIDCacheError::DIDError`; the text is the same. A `match`
  that treats `DIDError` as final should treat this one alike.
- **Changed:** `DIDCacheClient::refresh` removes the cached document when it finds the DID
  deactivated. After any other failure the document stays, as before.
- **Added:** `DIDCacheClient::cache_ttl()`, how long the document of a DID that can change is kept.
- **Changed:** concurrent resolutions share one look-up only when they ask for the same DID URL. Those
  of one did:scid through different sources run side by side; the cached document stays shared.
- **Changed:** a DID document that lists more than 64 keys in one verification relationship, or more
  than 8 of over 200 characters, is refused (`affinidi_did_common::key_limits`). The error names the
  limit. Only the document a DID resolves to counts, not the earlier ones in
  its history. `add_did_document` does not add such a document.

## [0.11.8] - 2026-12-27

A caller with evidence that a cached document is out of date can have it resolved again

- **Added:** `DIDCacheClient::refresh(did)` resolves a DID past the cache and replaces the cached
  document with the result. When the resolution fails the cached document stays, so a peer that
  can provoke a refresh cannot take a document away. Concurrent calls share one resolution, and a
  DID whose document derives from the DID itself is resolved as usual. Every call is a resolution:
  the caller limits how often a peer can cause one. A did:webvh or did:webs document of a lower
  version than the cached one is refused with the new `DIDCacheError::OlderVersion`: a replica that
  lags behind does not bring back a key the DID has withdrawn.
- **Added:** `DIDCacheClient::answered_by_cache_server(did)` says whether this client asks a cache
  server for a DID. Such an answer may be older than the DID's latest document, also after
  `refresh`.

## [0.11.7] - 2026-12-23

did:scid: warn when no known source answers the cross-check

- **Changed: a warning when no known source answers.** When a DID URL presents a source the
  book does not know and none of the known sources answers, the presented log is still
  checked only against the persisted floor (refusing would lock an identity out for good once
  its former hosts retire), and this is now logged at `warn` so operators can see it.

## [0.11.6] - 2026-12-22

A presented did:scid source is checked against every known source, and a did:scid document is cached for at most a day (VTI-KEY-162)

- **Fixed (behaviour): a `did:scid` DID URL whose `src` is new is checked against
  every source the `ScidSourceBook` holds for the SCID**, not only the first that
  answers. A former host still serving the pre-move log could vouch for a
  presented copy that the identity's current host had already moved past.
  VTI-KEY-162 says a node "MUST also check what they serve". A source that does
  not answer is skipped, as before. A resolution is refused (`behind`, or
  `forks`) when any source that answers serves a later version, or one the
  presented log does not contain. Resolving with a new `src` now fetches from
  every known source (at most `ScidSourceBook::MAX_SOURCES`, 4), where it
  stopped at the first that answered.
- **Changed (behaviour): a resolved `did:scid` document is cached for at most 24
  hours**, however long `cache_ttl` is set (VTI-KEY-162 bounds a first-contact
  resolution by VTI-KEY-134). The default `cache_ttl` (300 s) is unaffected.
  Not yet done: expiring a did:scid entry at the log's own `ttl` parameter when
  that is shorter. The cache keeps a bare `Document`, so it does not have the
  log's `ttl`.

## [0.11.5] - 2026-12-22

A post-quantum client's did:peer:2 with a key for DIDComm and one for TSP passes the default size guard

- **Changed (behaviour): the DID size guard leaves one key-encapsulation key of each
  kind per `did:peer:2` uncounted**: the first ML-KEM-512, -768 or -1024 key under `E`
  (DIDComm) and the first `MLKEM768-X25519` key under `E` (TSP). It left only one of
  the two uncounted, so a client reachable over both protocols was refused at the
  default `max_did_size_in_bytes` of 1000. A second key of the same kind, or one under
  any other purpose, still counts in full. The guard now admits a did:peer:2 of up to
  `max_did_size_in_bytes` + 3544 + 2145 + 1667 bytes (with `ml-dsa`; + 2145 + 1667
  without), the new overall bound. Only DIDs that were refused before are affected.
- The largest document the default guard admits is about 350 KB (was about 280 KB),
  still inside `config::MIN_CACHE_MAX_BYTES` (384 KiB), which is unchanged.

## [0.11.4] - 2026-12-20

A post-quantum client's did:peer:2 with an ML-KEM key-agreement key passes the default size guard

- **Changed (behaviour): the DID size guard leaves one key-encapsulation key per
  `did:peer:2` uncounted**, beside the one ML-DSA key it already allowed: the first
  key under purpose `E` whose base58btc multikey has an ML-KEM-512, -768, -1024 or
  `MLKEM768-X25519` length (1097, 1621, 2145 or 1667 characters). affinidi-did-common
  0.6.7 lets a did:peer:2 carry these keys, but an ML-KEM-1024 multikey alone exceeds
  the default `max_did_size_in_bytes` of 1000, so every consumer on the defaults
  (the messaging mediator has no setting for it) refused a post-quantum client's
  did:peer:2. A second KEM-shaped key, or one under any other purpose, counts in full,
  so one DID still cannot carry unbounded uncounted bytes. The allowance is not behind
  a feature: a KEM key needs no crypto to resolve. The guard now admits a did:peer:2
  of up to `max_did_size_in_bytes` + 3544 + 2145 bytes (with `ml-dsa`; + 2145
  without); the overall bound, `max_did_size_in_bytes` + 7088 for an ML-DSA did:key,
  is unchanged with `ml-dsa`, and is + 2145 (was + 0) without it. Only DIDs that were
  refused before are affected.
- **Changed: `config::MIN_CACHE_MAX_BYTES` is 384 KiB (was 256 KiB).** The largest
  document the guard now admits (one ML-DSA-87 key, one ML-KEM-1024 key and nine
  classical keys) is about 280 KB; a byte budget below the floor is raised to it at
  `build()`. Budgets at or above 384 KiB, including the 32 MiB default, are unchanged.
- Requires affinidi-did-common 0.6.7, whose `expand_peer_keys` now keeps a KEM key
  as it is; without that such a did:peer:2 failed to resolve with `Key expansion error`.

## [0.11.3] - 2026-12-15

Moves to didwebvh-rs 0.11 and did-scid 0.9, neither of which crosses this crate's public API. did:webvh resolution now refuses a log whose `parameters.method` is unknown (it was read as `did:webvh:1.0`) and verifies every proof of a proof set (didwebvh-rs 0.11). No source change.

## [0.11.2] - 2026-12-14

ML-DSA did:keys in base64url resolve under the size guard (w3c-ccg/did-key-spec#78)

- **Fixed, behind the `ml-dsa` feature: the DID size guard leaves a base64url
  (`u`) ML-DSA key uncounted**, as it did a base58btc one. did:key now requires
  the `u` header for ML-DSA (did-common 0.6.5), so without this every spec
  ML-DSA did:key was refused as oversized. The `u` multikeys are shorter than
  the `z` ones (1753, 2607 and 3460 characters), so the bound on what the guard
  admits is unchanged. An ML-DSA did:key's verification method is now
  `did:key:u…#vm`.
- Requires affinidi-did-common 0.6.5 and affinidi-encoding 0.2.4.

## [0.11.1] - 2026-12-13

Moves to did-scid 0.8 and affinidi-did-webs 0.17 (affinidi-keri 0.11), which drop `chrono` from the did:webs path (#1176). Neither crate's types appear in this crate's public API (its own `ScidResolver` and `WebsResolver` wrap them privately), so this is not a breaking change. No behaviour change.

## [0.11.0] - 2026-12-13

**Breaking (R3.6): moves to didwebvh-rs 0.10, affinidi-task-utils 0.2 and did-scid 0.7** (#1176, removing `chrono` from the Affinidi public APIs). This crate re-exports affinidi-task-utils' `ComponentHealth`, whose `since` is now `std::time::SystemTime`, so it moves a minor.

- did:webvh resolution runs on didwebvh-rs 0.10: `versionTime` is kept as received, so an entry hash is checked over the bytes the log holds, and a log whose entries share a `versionTime` second stops at the first non-increasing entry as the specification requires.
- `chrono` is no longer a dev-dependency.
- Part of the coordinated release: affinidi-data-integrity 0.11, affinidi-vc 0.4, affinidi-trust-lists 0.3, affinidi-task-utils 0.2, affinidi-did-resolver-cache-sdk 0.11, affinidi-did-authentication 0.6, affinidi-tsp 0.7, did-scid 0.7, affinidi-tdk-common 0.10, affinidi-messaging-sdk 0.55, affinidi-messaging-didcomm-service 0.43, affinidi-meeting-place 0.8, affinidi-did-resolver-cache-server 0.15 and affinidi-tdk 0.55 move together.

## [0.10.4] - 2026-12-12

security: the size guard leaves one ML-DSA key per DID uncounted, not twelve, and the cache is bounded in bytes

- **Fixed (security, denial of service): one ML-DSA key per DID.** With the
  `ml-dsa` feature, 0.10.3 left every ML-DSA-shaped signing key of a
  `did:peer:2` uncounted, up to `max_did_parts`. Any 2592 bytes are a valid
  ML-DSA-87 public key, so anyone could mint unlimited distinct DIDs of eleven
  keys (about 39 KB, 32 bytes of it counted), each costing about 50 ms of
  base58 decoding and caching as a document of about 1.8 MB, before any
  signature was checked. The guard now leaves at most one key uncounted: the
  multikey of a `did:key` / `did:peer:0` (and the same multikey as its
  fragment), or the first ML-DSA key under purpose `V` of a `did:peer:2`.
  Every other ML-DSA key counts in full, so a `did:peer:2` with two is refused
  as oversized.
- **Changed: an ML-DSA key under `A`, `I` or `D` of a `did:peer:2` counts
  against the size limit** (0.10.3 exempted it), so at the default limit such
  a DID is refused. Put the ML-DSA key under `V`.
- **Changed: the part-count limit is checked before the DID is parsed**, with
  the size limit, so neither costs a base58 decode. The uncounted key is
  decoded once, by the parse, which accepts a key only at its codec's fixed
  length (only ML-DSA keys have ML-DSA multikey lengths, which a test over
  every codec holds); 0.10.3 decoded it a second time to check its codec.
- **Added: the document cache is bounded in bytes** as well as entries:
  `DIDCacheConfigBuilder::with_cache_max_bytes` (default 32 MiB,
  `config::DEFAULT_CACHE_MAX_BYTES`). Each document weighs one unit per
  `cache_max_bytes / cache_capacity` bytes of its JSON serialisation, at least
  one; whichever bound is reached first evicts. A document larger than the
  whole budget is returned but not cached. A budget below
  `config::MIN_CACHE_MAX_BYTES` (256 KiB, room for the largest admitted
  document) is raised to it, and a `cache_capacity` of 0 is raised to 1, at
  `build()`; there is no maximum (the budget is the operator's). At the default guard settings the
  largest locally resolved document is about 190 KB. The cache returned by
  `get_cache()` is now weighed: `weighted_size()` reports weight, not entries
  (`entry_count()` is unchanged).

## [0.10.3] - 2026-12-11

new `ml-dsa` feature: ML-DSA did:key and did:peer resolve under the default size limit

- **Added: the `ml-dsa` feature** (off by default) enables
  affinidi-did-common 0.6.3's ML-DSA `did:key` / `did:peer` resolution.
- With it, the `max_did_size_in_bytes` guard (default 1000) does not count an
  ML-DSA public key the DID carries — the multikey of a `did:key` or
  `did:peer:0` (and the same multikey as the DID URL's fragment) and each
  signing-purpose key of a `did:peer:2`, at most `max_did_parts` of them — so
  an ML-DSA `did:key` (1804 to 3552 characters) resolves without raising the
  cap for every method. Every other byte still counts, and an uncounted key
  must parse as an ML-DSA key or the DID is refused as oversized. Without the
  feature nothing changes.
- Requires affinidi-did-common 0.6.3.

## [0.10.2] - 2026-12-06

requires affinidi-did-webs 0.16 and did-scid 0.6.2

Patch: no source change. The `did-webs` and `did-scid` features resolve on
affinidi-keri 0.9 (SEC-4254 hardening).

## [0.10.1] - 2026-12-04

requires didwebvh-rs 0.8.6

Patch: no source change. 0.8.5's affinidi ranges started at the previous TDK
generation, so a lock that already held it kept that generation for
didwebvh-rs after upgrading, and the graph carried two copies of each TDK
crate. 0.8.6 (decentralized-identity/didwebvh-rs#61) raises those floors to the
0.53 generation.

## [0.10.0] - 2026-12-02

the inert `did-cheqd` feature is gone (#1203)

**Breaking (R3.6).** Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- **Removed: the `did-cheqd` feature** (inert since 0.8.36) and the `CheqdResolver` it gated, which always
  returned `ResolutionFailed`. Enabling `did-cheqd` is now a cargo error. `did:cheqd` now always returns
  `UnsupportedMethod` with the retirement message; a caller-appended resolver still runs first.
- `wasm-bindgen-futures` is kept and listed under `[package.metadata.cargo-machete] ignored` (the
  `#[wasm_bindgen]` expansion of `wasm_resolve` uses it).

- Moves to the new generation of its affinidi dependencies (affinidi-did-common's `Document`, affinidi-did-resolver-traits' types, affinidi-did-web, affinidi-did-webs and agent-names are in this crate's public API).

- Requires `didwebvh-rs` 0.8.5, the release that accepts affinidi-did-common
  0.6, affinidi-data-integrity 0.10 and affinidi-secrets-resolver 0.7.

## [0.9.0] - 2026-11-17

did:webs registers under `MethodName::Webs` (#1166); new generation of DID crates

**Breaking (R3.6).** Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

- **Changed: did:webs is registered under `MethodName::Webs`** (it was
  `MethodName::Other("webs")`), matching affinidi-did-common 0.5's
  `DIDMethod::Webs`. Every resolver-chain method (`set_resolver`,
  `prepend_resolver`, `append_resolver`, `clear_resolvers`,
  `remove_resolver`, `find_resolver`) normalises its key with
  `MethodName::canonical`, so a caller that still passes
  `MethodName::Other("webs")` reaches the did:webs chain as before.
- A client built without the `did-webs` feature reports did:webs as
  `UnsupportedMethod("did:webs is not enabled")`, like did:webvh / did:scid.
- **Re-exported types change:** `MethodName`, `AsyncResolver`, `Resolver`,
  `Resolution` and `ResolverError` come from affinidi-did-resolver-traits 0.2
  (`MethodName` is now `#[non_exhaustive]`), and `HostPolicy` from
  affinidi-did-web 0.2, whose `PublicOnly` now also refuses `*.internal`,
  `*.home.arpa` and single-label did:web hosts (behaviour change).
- Moves to affinidi-did-common 0.5, affinidi-did-web 0.2, affinidi-did-webs
  0.14, did-scid 0.5, did-ebsi 0.2, the did:ethr / did:jwk / did:pkh 0.2
  resolvers, did-example 0.6 and agent-names 0.2.
- Requires a `didwebvh-rs` release that accepts affinidi-did-common 0.5,
  affinidi-data-integrity 0.9 and affinidi-secrets-resolver 0.6.

## [0.8.57] - 2026-11-15

method crates' own resolvers

### Changed

- The did:web, did:webs, did:ebsi, did:ethr, did:jwk and did:pkh resolvers
  delegate to the method crates' own `affinidi-did-resolver-traits` impls
  (their new `resolver-traits` feature, #1153), so each method's error
  mapping lives in one place. `EthrResolver`, `JwkResolver` and `PkhResolver`
  are now re-exports of those crates' types (same names, still unit structs);
  `WebResolver`, `WebsResolver` and `EbsiResolver` keep their constructors.
  The errors callers see are unchanged: an unsuccessful status or transport
  failure is `DIDCacheError::NetworkFetch`, anything else
  `DIDCacheError::DIDError`. did:ethr, did:jwk and did:pkh now read the
  `DIDMethod`'s parsed fields rather than re-splitting the identifier.
- Requires `affinidi-did-web` 0.1.11, `affinidi-did-webs` 0.13.8,
  `did-ebsi` 0.1.10, `affinidi-did-ethr` 0.1.5, `affinidi-did-jwk` 0.1.3 and
  `affinidi-did-pkh` 0.1.5.

## [0.8.56] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-crypto` 0.3
  -> 0.3.2, `affinidi-secrets-resolver` 0.5.18 -> 0.5.19, `agent-names` 0.1 ->
  0.1.4, `url` 2 -> 2.5.

## [0.8.55] - 2026-11-15

typed fetch failures for did:webs, did:ebsi and did:scid:ke

- **Changed (#1043):** a failed fetch of a did:webs, did:ebsi or `did:scid:ke`
  DID is `ResolverError::NetworkFetch`, with its URL, HTTP status and
  `Retry-After`, as did:web and did:webvh failures already were. Before, the
  status was flattened into `ResolutionFailed` text.
- `EbsiResolver` resolves with one shared HTTP client for the process, instead
  of building one per lookup.
- Through `did-scid` 0.4.9, `did:scid:ke` follows the configured host policy
  and resolves to the did:scid DID's own document (`id` is
  `did:scid:ke:1:<AID>`); through `affinidi-did-common` 0.4.8, a did:peer:0
  document is built under the peer DID. Both are behaviour changes for a
  caller (R3.6); see those crates' changelogs.
- Requires `affinidi-did-common` 0.4.8, `affinidi-did-resolver-traits` 0.1.5,
  and, with their features, `did-scid` 0.4.9, `did-ebsi` 0.1.8 and
  `affinidi-did-webs` 0.13.6.

## [0.8.54] - 2026-11-15

network mode: connection state observable, requests bounded, no wedge after reconnects

### Fixed

- **The network task no longer wedges after ~32 reconnects** (#1046). Every
  (re)connect queued a `Connected` message on a 32-slot channel that was read
  once, at construction; the 33rd reconnect blocked the task for good, after
  which `resolve()` hung and `network_health()` still said `Running`. The
  readiness latch is now a `tokio::sync::watch` value, overwritten on every
  change.
- **A full request list no longer stops the task reading commands** (#1047).
  The task always reads the SDK channel, so the `TimeOut`s that free the list
  are always seen. A request that would take the list over
  `network_cache_limit_count` is answered at once with a transport error
  ("too many requests in flight"), after dropping requests whose callers have
  already given up.
- **Fragmented WebSocket messages are reassembled** instead of dropped (up to
  16 MiB). The socket is read by its own task per connection, so a frame is
  never half-read and lost when another event wins the task's `select!`.
- A failed or stalled write (bounded by `network_timeout`) is treated as a lost
  connection (before, it was ignored and the caller waited out its timeout).
- A message from the server that cannot be parsed (e.g. a newer server's
  answer) is not a connection fault: the request it names by `hash` fails at
  once with a `TransportError`; one naming no request is ignored. Logged at
  `warn` for the first three and every hundredth, `debug` otherwise. Before,
  the waiter was left to time out.

### Added

- `DIDCacheClient::connection_state() -> Option<watch::Receiver<ConnectionState>>`
  and `ConnectionState { Connecting, Connected { epoch }, Disconnected { reason }, Stopped }`
  (re-exported at the crate root). Every drop, reconnect and stop is
  published; `epoch` counts connections, so a watcher can tell a connection
  was replaced even when it missed the drop (R6.2).

### Changed — BEHAVIOUR (R3.6)

Network mode only. No signature changes; patch bump per
[ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3.

- **While the client is not connected, a request that needs the server fails
  at once** with `DIDCacheError::TransportError("not connected …")`. Before,
  the reconnect loop ran inside the task and nothing was answered until the
  connection came back (or, past 32 queued commands, callers blocked for the
  whole outage).
- **Requests in flight when the connection drops fail at once** with a
  `TransportError` ("connection … lost"), rather than waiting out
  `network_timeout`. They are not re-sent; the caller decides.
- **`network_timeout` bounds the whole request** — handing it to the network
  task included. A busy task gives `NetworkTimeout`, never a hang.
- `DIDCacheClient::new` waits for the first connection attempt to *finish*
  (still at most `network_timeout`): an unreachable server now returns in
  degraded mode as soon as the attempt fails, instead of after the timeout.
- Reconnect backoff: 100 ms after a drop; after failed attempts 1, 2, 4, …
  seconds, at most 60 (was 6, 11, 16, … seconds).
- did:key and did:peer (and the other methods resolved locally in network
  mode since 0.8.52) never reach the server, so they are unaffected by any of
  this.

### Docs

- README: network-mode example uses `wss://` and the real builder name
  (`DIDCacheConfigBuilder`); the cache table lists did:ebsi, did:webs and
  custom-resolver methods as mutable, as the code treats them (#1053).

## [0.8.53] - 2026-11-13

affinidi-crypto 0.3

- **Changed:** requires `affinidi-crypto` 0.3. No code change and no
  `affinidi-crypto` type in this crate's API.

## [0.8.52] - 2026-11-12

network mode checks the cache server's answer as local resolution would

### Changed

- **BEHAVIOUR (R3.6):** in network mode, the cache server's answer is checked
  against the DID that was asked for, the way local resolution checks it:
  - **did:key, did:peer, did:jwk, did:ethr, did:pkh, did:scid and did:webs are
    never sent to the server.** They are resolved locally when the client is
    built with the method's feature, and are otherwise an
    `UnsupportedMethod` error, exactly as in local mode. key/peer/jwk/ethr/pkh
    are derived from the DID itself; did:scid and did:webs are verified
    against a log (and, for did:scid, against the latest version already
    verified) that the server does not send. Previously only did:key and
    did:peer fell back to local resolution, and only when the server failed.
    A service with a cache server and no outbound access now fetches did:scid
    and did:webs itself; a client without `did-jwk`, `did-ethr`, `did-pkh` or
    `did-webs` can no longer resolve those methods through the server; a bare
    did:scid with no source known to this client fails with "no source is
    known" rather than taking the server's answer.
  - **did:webvh:** the server's log is verified as before, and must not be
    behind, or fork from, the latest version this client has already verified
    for that SCID. A valid prefix of a log verifies on its own, so an older
    copy could otherwise leave out a key rotation or the deactivation. The
    version is recorded even when the log ends in a deactivation. **An answer
    without the log is resolved locally** (under the client's host policy)
    instead of being accepted with a warning; a client built without
    `did-webvh` reports the method as unsupported.
  - **Every other method (did:web, did:ebsi, custom methods):** the document's
    `id` must equal the requested DID (without its path, query or fragment),
    as did:web resolution already requires locally. A mismatch is a
    `DIDCacheError::DIDError` and nothing is cached.
- **BEHAVIOUR (R3.6), agent names over the WebSocket**
  (`with_agent_names_over_websocket`): the DID the server maps a name to is
  only a hint. The name is confirmed through the registered
  `AgentNameResolver`s, as without the WebSocket, and that confirmed DID is
  the one cached and returned. The server's answer is checked, and its
  document kept, only when its DID is the confirmed one; an unconfirmed answer
  is dropped without being examined, so it changes no client state. A name no backend confirms is an error, as it is
  without the WebSocket; before, the server's mapping was cached and returned
  with the name as its shortcut. The name lookup and the server request run
  together.
- Caching: a document whose `id` names an immutable method (did:key, …) is
  cached with no expiry only when this client derived it itself for an
  immutable DID. One from the cache server, or one answering a mutable DID,
  is returned but not cached.
- A `warn!` at construction when the cache server address is `ws://` to a host
  other than this machine.
- Rustdoc and the README describe what network mode verifies. They said the
  client never trusts the server; for did:web and other methods with nothing
  to verify, it trusts the server's document once its `id` matches, so the
  README recommends `wss://` for anything but a local server.

No public API change. Patch bump per
[ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3; the
behaviour change is called out here (R3.6).

## [0.8.51] - 2026-11-11

affinidi-did-webs 0.13

- **Changed:** the `did-webs` feature moves to `affinidi-did-webs` 0.13, on
  affinidi-keri 0.8: native CESR bodies resolve, keripy's delegated rotations
  verify, and the `EO` and `DND` configuration traits are enforced.

## [0.8.50] - 2026-11-11

affinidi-did-webs 0.12

- **Changed:** the `did-webs` feature moves to `affinidi-did-webs` 0.12, on
  affinidi-keri 0.7: rotations verify as keripy verifies them, and a recovery
  rotation supersedes interaction events and what they anchored.

## [0.8.49] - 2026-11-10

affinidi-did-webs 0.11

- **Changed:** the `did-webs` feature moves to `affinidi-did-webs` 0.11: did:webs
  on KERI 2.0 (alpha). Designations are read for both ACDC versions, a stream
  that leaves out an anchored registry event fails resolution, and a critical
  designation the resolver does not implement fails with
  `unsupportedDesignation`.

## [0.8.48] - 2026-11-10

affinidi-did-webs 0.10

- **Changed:** the `did-webs` feature moves to `affinidi-did-webs` 0.10, on
  affinidi-keri 0.6: rotations now verify in keripy, and thresholds of 10 or
  more are read as hex.

## [0.8.47] - 2026-11-09

affinidi-did-webs 0.9

- **Changed:** the `did-webs` feature moves to `affinidi-did-webs` 0.9, which
  no longer turns on `serde_json`'s `preserve_order` for the whole build. A
  consumer enabling `did-webs` keeps its own JSON key order and `Value` size.

## [0.8.46] - 2026-11-09

did:webs obeys the host policy

- **Behaviour (security):** `did:webs` resolution follows
  `DIDCacheConfigBuilder::with_host_policy`, as did:web, did:webvh and did:scid
  do. It was registered without the policy, so a `did:webs` DID naming
  loopback, a private address or the cloud metadata address was fetched under
  the default `PublicOnly`. Requires affinidi-did-webs 0.8.2.
- **Added:** `network_resolvers::WebsResolver::with_policy`.

## [0.8.45] - 2026-11-08

affinidi-did-webs 0.8

- **Changed:** the `did-webs` feature moves to `affinidi-did-webs` 0.8, which
  resolves as the did:webs specification requires: a DID resolves only when its
  AID designates it, signatures are held to the signing threshold, replies are
  ordered by BADA, and the published `did.json` is compared as a whole.

## [0.8.44] - 2026-10-31

did:scid forks are refused

- **Behaviour (security):** the did:scid source book refuses a log that does
  not contain the version it has verified for that SCID, at that version's
  number. Before, it refused an older log, or a different entry at the same
  number, but accepted a fork numbered past the floor. The `src` of a did:scid
  is the presenter's choice, so whoever holds a leaked update key could sign a
  fork from an earlier version, move it to a host of their own, number it past
  the controller's latest, and have it accepted as the same identity, even
  while the known sources served the real log. The check against known
  sources applies the same rule. Requires did-scid 0.4.1.
- **Added:** `DIDCacheConfigBuilder::with_scid_witnesses_required` (and
  `ScidResolverWithPolicy::witnesses_required`), off by default: refuse a
  did:scid whose latest log version carries no did:webvh witness threshold. A
  verifier meeting an identity for the first time has no floor to compare a
  fork against; a fork carries no approvals from the witnesses the genuine log
  names. VTI requires did:scid identities to be witnessed (VTI-KEY-165); turn
  it on where every did:scid accepted is. It checks that a threshold is set and
  met, not who the witnesses are.
- **Behaviour:** a refused did:scid resolution no longer names the source or
  the version ids in its error text, which a caller may pass on; they are
  logged at `warn` for the operator.

## [0.8.43] - 2026-10-22

did:scid version floors that survive a restart

- **Behaviour (security):** a did:scid DID URL whose `src` the source book
  does not know for that identity is also checked against the sources it does
  know, and refused when they serve a newer log. The `src` is the presenter's
  choice, and a portable log that has moved still names its former host in its
  early entries, so that host can serve the pre-move log under the same
  did:scid. Before, the book caught this only once it had verified a newer
  version in this process.
- **Behaviour:** the book keeps up to four sources per identity
  (`ScidSourceBook::MAX_SOURCES`), most recent first; a bare did:scid tries
  each in turn. `localhost:8000` and `localhost%3A8000` are one source.
- **Added:** `ScidSourceRecord` / `ScidVersion` (serde, camelCase),
  `ScidSourceBook::{sources, record, records, seed, set_listener}`. A service
  that authorises did:scid identities persists the records (from `records()`
  or the listener) and seeds them back at boot; `seed` raises a floor but
  never lowers it (VTI-KEY-162).

## [0.8.42] - 2026-10-21

native did:scid resolution

- **Behaviour (breaking for did:scid callers):** a `did:scid:vh:1` DID resolves
  to its own document, with the bare `did:scid:vh:1:<scid>` DID as `id` and its
  keys under it (see did-scid). Before, the did:webvh document came back
  unchanged.
- **Behaviour:** a bare `did:scid:vh:1:<scid>` resolves through the source
  last seen for its SCID. Each DID URL of one did:scid identity
  (`?src=a.example`, `?src=b.example`, none) shares one cache entry. A bare DID
  with no known source fails, uncached.
- **Behaviour (security):** a did:scid log older than one already verified for
  the same SCID is refused, whatever source serves it. The SCID stops a source
  from forging the log, but not from replaying an older copy of it.
- **Added:** `DIDCacheClient::scid_sources` and `ScidSourceBook`, to read and
  seed did:scid sources (for example, ones a service keeps across restarts).
  The book is in memory and bounded.
- **Behaviour:** the built-in did:scid resolver now applies
  `DIDCacheConfigBuilder::with_host_policy` as did:webvh does. Before, it always
  refused non-public hosts, so a local stack that allowed
  `did:webvh:<scid>:localhost%3A8000` could not resolve
  `did:scid:vh:1:<scid>?src=localhost:8000`. The default (`PublicOnly`) is
  unchanged.
- **Added:** `ScidResolverWithPolicy`, which `DIDCacheClient` now registers.
  `ScidResolver` still refuses non-public hosts and keeps no sources.

## [0.8.41] - 2026-10-01

didwebvh-rs 0.8, did-scid 0.3

Moves to `didwebvh-rs` 0.8 and `did-scid` 0.3, both on `affinidi-data-integrity`
0.8. Neither appears in this crate's public API, so this is a patch: a fresh
resolve of `affinidi-did-resolver-cache-sdk = "0.8"` (trust-tasks-proof's
requirement, for example) now brings no `affinidi-data-integrity` 0.7 copy with
it. No behaviour change.

## [0.8.40] - 2026-10-01

clippy `collapsible_if`

No behaviour change. The shortcut check in `resolve` is written as a let-chain
so `cargo clippy -D warnings` passes on Rust 1.95.

## [0.8.39] - 2026-09-29

a deactivated did:webvh no longer resolves

### Changed

- **BEHAVIOUR (security):** resolving a `did:webvh` whose log ends in a
  deactivation now fails, with a `DIDCacheError::DIDError` whose message names
  the DID and says it `has been deactivated`. `didwebvh-rs` resolves such a log
  `Ok`, returning the last document unchanged — keys and all — and flagging the
  deactivation only in its metadata, which this client discarded. A retired DID
  therefore kept authenticating and verifying signatures with its last keys,
  indefinitely. This now matches `did:web`, where deactivation is a 404 and
  already failed. (SEC-4045 / VGI-04.)
- Covers all three paths: the local `WebvhResolver`; `did:scid:vh` through
  `did-scid` 0.2.8 (now the minimum); and network mode. A cache server built
  on this release refuses the DID itself; a client talking to an older server
  refuses it when the server sends the did:webvh log alongside the document
  (it fetches it best-effort). Upgrade the server to close the gap entirely.
- Code that deliberately resolves deactivated DIDs (to show history, say) must
  use `didwebvh-rs` directly and read `MetaData::deactivated`.

## [0.8.38] - 2026-09-16

a rate-limited DID host is typed, and does not multiply

### Added

- `DIDCacheError::NetworkFetch(NetworkFetchError)` (re-exported as
  `errors::NetworkFetchError`). A did:web, did:webvh or did:scid (vh)
  resolution whose fetch fails now carries the URL and the HTTP status:

  ```rust
  match client.resolve(did).await {
      Err(DIDCacheError::NetworkFetch(fetch)) if fetch.is_rate_limited() => {
          // HTTP 429 from the DID host: back off, the DID is not at fault.
      }
      Err(DIDCacheError::NetworkFetch(fetch)) => { /* fetch.status, fetch.url */ }
      Err(other) => { /* invalid DID, bad document, ... */ }
      Ok(response) => { /* ... */ }
  }
  ```

  Its `Display` names the host: `DID host https://…/did.jsonl rate-limited
  resolution (HTTP 429)`.

- `DIDCacheError` is now `Clone`.

### Changed

- **BEHAVIOUR:** those fetch failures used to arrive as
  `DIDCacheError::DIDError(String)`, indistinguishable from an invalid DID.
  Code matching `DIDError` to detect them must match `NetworkFetch` instead,
  and code parsing the old message text (`NetworkError: HTTP 429 (url: …)`)
  will not find it. Every other resolver failure is still `DIDError`, with an
  unchanged message. `status` is recorded only for an unsuccessful response: a
  body that failed to read after `200 OK` has `status: None`.
- **Concurrent resolutions of a failing DID now make one fetch.** The
  single-flight coalesced successes only: when the leader failed, each waiter
  became the next leader and fetched again, so N callers resolving a DID whose
  host answered 429 sent it N sequential requests. Waiters now receive the
  leader's error. It is not cached — the next resolution after the in-flight
  one fetches again. The same applies to agent-name lookups.
- **Fixed: a cancelled resolution no longer wedges its DID.** Leadership was
  released only when the leader returned. A caller that timed out
  (`tokio::time::timeout(…, client.resolve(did))`) left the in-flight entry
  behind with a closed channel, and every later resolution of that DID spun on
  it without yielding. Leadership is now released on drop.
- The `did-scid` feature also enables the optional `didwebvh-rs` dependency,
  which `did-scid` already pulled in, to read the typed error it wraps.
- Requires `affinidi-did-resolver-traits` 0.1.4.

### Not yet typed

- `Retry-After`: neither `didwebvh-rs` 0.7 nor `affinidi-did-web` keeps
  response headers, so the host's value is not available. `NetworkFetchError`
  is `#[non_exhaustive]` so it can gain the field without a breaking release.
- Network mode: the cache server relays a resolution error to the client as
  text, which arrives as `DIDCacheError::TransportError(String)`. Carrying
  `NetworkFetch` across it needs a websocket protocol change.
- did:webs and did:ebsi flatten the HTTP status into their own error strings
  and still arrive as `DIDError`.

Patch bump per ADR 0003: both enums are `#[non_exhaustive]`, so the new
variants break no `match`.

## [0.8.37] - 2026-09-12

did:webvh host policy, one setting for did:web and did:webvh

### Changed

- **SECURITY / BEHAVIOUR (SSRF):** `did:webvh` resolution now refuses
  non-public hosts by default, as `did:web` resolution has since 0.8.35. This
  moves to `didwebvh-rs` 0.7, which:
  - rejects `localhost`, `*.localhost`, `*.local`, `*.internal`, `home.arpa`
    and single-label names before making any request;
  - refuses, at connect time, a name that resolves to a loopback,
    private-network, carrier-grade NAT, link-local or other non-public address;
  - ignores system proxy settings in its default client.

  Before, `did:webvh:{SCID}:localhost%3A<port>` was fetched over `http://`, and
  any other name was fetched from whatever address it resolved to. A refused
  DID now fails with `DIDCacheError::DIDError` naming `BlockedHost`.

  This is breaking in effect for local stacks and for deployments whose
  did:webvh hosts are on a private network. One setting opts both did:web and
  did:webvh back in:

  ```rust
  use affinidi_did_resolver_cache_sdk::{
      config::DIDCacheConfigBuilder, network_resolvers::HostPolicy,
  };

  let config = DIDCacheConfigBuilder::default()
      .with_host_policy(HostPolicy::AllowPrivate)
      .build();
  ```

- `DIDCacheClient::new` builds both its did:web and did:webvh resolvers from
  the configured policy. The default is still `PublicOnly`, so did:web
  behaviour does not change unless the setting is used.
- `WebvhResolver` passes no HTTP client to `didwebvh-rs`, so the client that
  crate builds is used. It refuses redirects, ignores proxies and vets resolved
  addresses.
- `WebvhResolver` is now a struct with a private field instead of a unit
  struct. Code that used the value directly (`Box::new(WebvhResolver)`) must
  call `WebvhResolver::new()` instead. No caller in this workspace did.
- The `did-scid` feature now requires `did-scid` 0.2.7, which is built on
  `didwebvh-rs` 0.7. `did:scid:vh` resolution therefore also contacts public
  hosts only, and `with_host_policy` does not change that.

### Added

- `DIDCacheConfigBuilder::with_host_policy`.
- `WebvhResolver::new`, `WebvhResolver::with_policy` and `Default`, mirroring
  `WebResolver`.

This is a patch bump per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md)
point 3: `vta-sdk` pins `^0.8` through `[patch.crates-io]`.

## [0.8.36] - 2026-09-05

retire did:cheqd resolution, clearing eight advisories

Closes [#760]. `did:cheqd` still **parses**; this SDK no longer **resolves** it.

`did-resolver-cheqd` was an optional dependency behind the opt-in `did-cheqd`
feature — off by default, enabled by nothing in this workspace, and compiled by
no build. It still put eight advisories into `Cargo.lock`, because `cargo audit`
reads the lockfile rather than the build graph:

| Advisory | Crate | Reached via |
|----------|-------|-------------|
| RUSTSEC-2026-0258 (**vulnerability**, h2 DoS) | `h2 0.3.27` | `ssi-dids-core 0.1.3` → `reqwest 0.11` → `hyper 0.14` |
| RUSTSEC-2025-0134 | `rustls-pemfile 1.0.4` / `2.2.0` | `reqwest 0.11`, and `tonic 0.12.3` |
| RUSTSEC-2026-0248, RUSTSEC-2023-0126 | `im 15.1.0` | `linked-data 0.1.2` → `json-ld 0.21` |
| RUSTSEC-2026-0251, RUSTSEC-2026-0255 | `sized-chunks 0.6.5` | `im` |
| RUSTSEC-2026-0247 | `bitmaps 2.1.0` | `im` |
| RUSTSEC-2026-0215 | `smallstr 0.3.1` | `json-syntax` |
| RUSTSEC-2024-0370 | `proc-macro-error 1.0.4` | `linked-data-derive` |

The upstream crate publishes **no source repository**, has a single release from
2025, and pins `ssi-dids-core ^0.1` — so there was no version to move to and no
repository to fork. It used ssi only as a type vocabulary; both call sites here
serialised its document straight back out to JSON.

**Result:** every one of the eight is gone. `h2` now resolves at 0.4.19, above
the `>=0.4.16` fix, so the DoS is *fixed* rather than suppressed — its
`auditIgnore` entry has been removed from CI along with three others that went
with it. `cargo audit` drops from 1 vulnerability + 12 warnings to 0 + 1, and the
resolved graph from 1064 crates to 942. The `tonic 0.12` / rustls `ring` conflict
that made `did-cheqd` awkward to enable is gone with it.

**Nothing was removed from the public API.** The `did-cheqd` feature remains
(now empty), `CheqdResolver` remains and declines with an explanatory
`ResolutionFailed`, and `DIDMethod::Cheqd` in `affinidi-did-common` is untouched.
Code that named any of them still compiles, which is why this ships as a patch:
under ADR 0003 a true minor would break the external `[patch.crates-io]`
redirects (`vta-sdk 0.32.3` pins `^0.8`) and require sequencing releases in
another repository first. Verified with `check-workspace-duplicates.sh`.

To resolve `did:cheqd`, append your own resolver — the chain is a public
extension point for exactly this:

```rust,ignore
client.append_resolver(MethodName::Cheqd, Box::new(MyCheqdResolver));
```

[#760]: https://github.com/affinidi/affinidi-tdk-rs/issues/760

## [0.8.35] - 2026-09-05

### Changed

- **SECURITY / BEHAVIOUR (SSRF):** `did:web` resolution now refuses a
  non-routable target — loopback, RFC 1918 / unique-local, carrier-grade NAT,
  link-local (`169.254.169.254`), `localhost`, `*.local` — both when the DID
  names one literally and when the DID's hostname *resolves* to one. See
  `affinidi-did-web` 0.1.4.

  This is breaking in effect for deployments whose did:web hosts genuinely live
  on an internal network. They opt back in explicitly:

  ```rust
  use affinidi_did_resolver_cache_sdk::resolver::network_resolvers::{HostPolicy, WebResolver};

  client.set_resolver(MethodName::Web, Box::new(WebResolver::with_policy(HostPolicy::AllowPrivate)));
  ```

### Added

- `WebResolver::with_policy` and the re-exported `HostPolicy`.

## [0.8.34] - 2026-08-23

### Changed

- `did-webs` feature now requires `affinidi-did-webs` 0.7, which can designate
  `alsoKnownAs` identifiers.

## [0.8.33] - 2026-08-23

### Changed

- `did-webs` feature now requires `affinidi-did-webs` 0.6, which fixes key
  rotation silently withdrawing service endpoints and designated aliases.

## [0.8.32] - 2026-08-23

### Changed

- `did-scid` feature now requires `did-scid` 0.2.3, which fixes `did:scid:ke`
  being unreachable through `resolve`.

## [0.8.31] - 2026-08-23

### Changed

- `did-webs` feature now requires `affinidi-did-webs` 0.5, which fetches over
  plain HTTP for loopback hosts and adds `WebsResolver::allow_http`.

## [0.8.30] - 2026-08-23

### Changed

- `did-webs` feature now requires `affinidi-did-webs` 0.4, which derives service
  endpoints from signed KERI endpoint authorisations.
- `did-scid` feature now requires `did-scid` 0.2, which adds `did:scid:ke:1`
  (KERI AIDs via `did:webs`) and reports an unresolvable format by name.

## [0.8.28] - 2026-08-23

### Changed

- `did-webs` feature now requires `affinidi-did-webs` 0.3, which enforces
  witness receipts when a key event log declares witnesses.

## [0.8.27] - 2026-08-23

### Changed

- `did-webs` feature now requires `affinidi-did-webs` 0.2, which derives
  `alsoKnownAs` from a verified designated-aliases attestation.

## [0.8.26] - 2026-08-23

### Added

- `did-webs` feature: resolves `did:webs` through
  [`affinidi-did-webs`](../did-methods/did-webs/). `did:webs` is not modelled by
  `MethodName`, so the resolver registers under `MethodName::Other("webs")` —
  adding a typed variant would be a source-breaking change to an enum that is
  not `#[non_exhaustive]`, and dispatch is by name either way.

### Fixed

- A DID method that `DIDMethod` does not model was cached **forever**. The
  cache decides expiry with `DIDMethod::try_from(method)`, which returns `Err`
  for an unmodelled method rather than `OTHER`, so the `OTHER`-is-mutable branch
  was unreachable from that path and such documents were given no TTL at all.
  They now take the mutable TTL, which is the conservative direction: a document
  fetched from infrastructure that can change must be re-fetched, or a key
  rotation is never picked up. This affected every custom-registered resolver,
  not only `did:webs`.

## [0.8.25] - 2026-08-23

dependency refresh

- Bumps `base64` 0.22 → 0.23.
- No source or API change; the bumps are declaration-only and the crate
  compiles unmodified against them. Bumped workspace-wide in the same
  change so no two versions of these crates are compiled side by side.

## [0.8.24] - 2026-08-23

drop the unmaintained `number_prefix`

- The `benchmark` example formats binary sizes with a small inlined helper
  instead of `number_prefix`, which is unmaintained (RUSTSEC-2025-0119). One
  helper in one example did not justify a dependency, so no replacement crate
  was added.
- Bumps `sha1` 0.10 → 0.11 (the WebSocket handshake accept-key, `network`
  feature only). This crate is its sole declarer in the workspace, so the bump
  does not split the dependency.
- No library change.

## [0.8.23] - 2026-08-22

did:ethr, did:pkh and did:jwk resolve in-tree

- **`did:ethr`, `did:pkh` and `did:jwk` are now resolved by in-tree crates**
  (`affinidi-did-ethr`, `affinidi-did-pkh`, `affinidi-did-jwk`) instead of the
  spruceid `did-ethr` / `did-pkh` / `did-jwk` crates. Those reached the whole
  `ssi-*` stack, which pulls `im`, `sized-chunks`, `bitmaps`, `smallstr`,
  `proc-macro-error` and `derivative` — all unmaintained and archived upstream
  with no fixed release — plus `reqwest 0.11` and the vulnerable `h2 0.3.x`.

  With this change **none of those crates are compiled by anything in the
  workspace**. `did-cheqd` still resolves them into `Cargo.lock` as an optional
  dependency, but it is not enabled by any crate here.

- **`did:ethr` and `did:pkh` documents are unchanged.** Every resolution vector
  from the replaced crates' own test suites — 2 for `did:ethr`, all 19
  `did-*.jsonld` fixtures for `did:pkh` — is asserted byte-for-byte.

- **`did:jwk` documents changed shape.** The replaced crate emitted `Multikey` /
  `publicKeyMultibase` and ignored the key's `use`; both diverge from the
  specification, which mandates `JsonWebKey2020` / `publicKeyJwk` and honours
  `use`. The in-tree crate follows the specification. No production caller is
  affected — the `did-jwk` feature was not enabled by any crate in the
  workspace — but this crate's own `local_resolve_jwk` test asserted the old
  shape and has been updated.

- **Malformed identifiers are now rejected rather than resolved.** Previously a
  `did:ethr` or `did:pkh` `eip155` identifier only had to *look* right (correct
  length, or a `0x` prefix) to produce a document naming an account that cannot
  exist; Tezos addresses were checked only by their three-character prefix.
  These are now validated — hex, base58check, and the CAIP-2/CAIP-10 grammar —
  and a bad identifier resolves to an error.

- `did:pkh` refuses an unknown chain namespace instead of resolving it
  generically.

## [0.8.22] - 2026-08-02

**BREAKING (behaviour): `did:ethr` and `did:pkh` are now behind features and
OFF by default.**

These were the only two DID methods in this crate with no feature gate —
`did-jwk`, `did-webvh`, `did-cheqd`, `did-scid`, `did-ebsi` and `did_example`
are all already optional. Because they were unconditional, every build of this
crate pulled the entire `ssi-*` stack, and with it `p256`/`k256` **0.13** —
which is what kept two generations of the RustCrypto stack in the graph.

Enable `did-ethr` / `did-pkh` explicitly to restore the previous behaviour.
Resolution of those methods returns "method not supported" when the feature is
off, exactly as the other gated methods do.

`ssi-dids-core` is likewise optional now, pulled in only by those features.
With all three off, a default build of this crate resolves the elliptic-curve
family entirely at **0.14** and links no `ssi-*` crate at all.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md)
point 3: this crate is redirected through `[patch.crates-io]` by external
consumers, so a minor bump would break the redirect. The behavioural break is
called out here rather than encoded in the version — see R3.6 in CLAUDE.md.

## Changelog history

## [0.8.21] - 2026-07-23

`resolve_any` accepts a community name

`resolve_any("example.com/@")` now classifies as an agent name and resolves,
where it previously failed as malformed. The agent name FAQ gives a name with
an empty local part to the verifiable trust community that owns the domain,
and `agent-names` 0.1.3 parses it. Requires that version or later — the
manifest requirement stays `0.1` because both crates release together, so a
`0.1.3` floor would not resolve at publish time.

`example.com/@/path` is still rejected: the community name takes no path.

No API change. `AgentName::is_community()` distinguishes the form for callers
that key storage by local name and need to route it elsewhere.

## [0.8.20] - 2026-07-23

a display name for a resolved DID

`ResolveResponse::display_name()` returns the verified human name for a DID
when one is known, and the DID itself otherwise. It is the call display code
should make:

```rust
let resolved = client.resolve(did).await?;
println!("{}", resolved.display_name()); // "example.com/@alice", or the DID
```

Every consumer that shows a DID to a person previously had to re-derive this:
resolve the DID, read `alsoKnownAs`, resolve each claimed name, check it points
back. The resolver already holds every piece.

### It cannot show an unverified name

`ResolveResponse::shortcut` is only ever populated after verification, so a UI
that routes every DID through `display_name()` degrades to the full DID rather
than to a spoofable one. Displaying a name straight from `alsoKnownAs` is a
phishing surface — anyone may claim `bigbank.com/@support` in their own
document.

### Extensible by design

The value is a `DidShortcut`, a `#[non_exhaustive]` enum rather than a bare
`Option<String>`, so further shortcut schemes can be added without a breaking
release. Agent names are the only kind today. A caller that only wants
something printable uses `display_name()` and never matches at all.

`ResolveResponse` gains a field rather than changing `new` — additive on a
sealed struct, per ADR 0003.

### Two directions, one of them opt-in

From a name (`resolve_any` / `resolve_agent_name`) the shortcut is free:
verification has just run, and the name was previously discarded from the
response.

From a DID, `resolve` establishes one only when `with_resolve_shortcuts(true)`
is set. **Off by default**: it costs a network round-trip to the naming host,
which a caller that only wants a document should not pay unasked. Behaviour and
latency for existing consumers are unchanged.

### Verification is the same three stages

Entered from the DID end, `derive_shortcut` requires that the candidate come
from this document's `alsoKnownAs`, that the document be the one just resolved,
and that the candidate's forward resolution land back on this DID.

Candidates resolve through the name backends directly rather than through
`resolve_any` — that is what keeps it non-recursive, since `resolve_any` would
resolve the DID again and re-enter derivation without bound. Candidates are
capped, as a hostile document may claim hundreds. A name a document claims but
which resolves elsewhere is logged and skipped, never displayed.

## [0.8.19] - 2026-07-20

resolve agent names over the WebSocket connection

Opt in with `with_agent_names_over_websocket(true)`. **Off by default**, and
requires `affinidi-did-resolver-cache-server` 0.9.9 or newer.

A name lookup in network mode previously cost **two round trips over two
transports**: HTTP to the cache server for name → DID, then WebSocket for
DID → document. The server now does both in one exchange on the connection the
client already holds.

### How it stays compatible

The name travels in `WSRequest::did` *and* in a new optional `agent_name`. A
server that predates this ignores the unknown field, tries to parse the name as a
DID, fails, and answers with a `WSResponseError` carrying the hash of what the
client sent — which is what the client registered its waiter under. The caller
sees a **clean error rather than a hang**, which is the failure mode that
mattered: `ws_recv` drops frames it cannot correlate, so a mismatched hash costs
a full `network_timeout` with nothing to report.

`WSResponse` gains an optional `agent_name` echo. No new `WSResponseType`
variant — see the note on that type for why.

### Not auto-detected, deliberately

An older server's response to a name request is a generic "failed to parse DID",
indistinguishable from a real failure without matching on error strings. Enabling
this against an old server is therefore safe but useless — you get an error, not
a hang. Capability discovery is the proper answer and is not attempted here.

### Verification is unchanged

`alsoKnownAs` is still checked client-side, against the document this client
received. The server resolves and caches; it is not trusted to have verified
anything. `WSCommands::ResponseReceived` now carries the whole `WSResponse`
rather than picked-apart fields, so the resolved DID and echoed name are
available without further protocol changes.
## [0.8.18] - 2026-07-20

seal the WebSocket wire types

`WSRequest`, `WSResponse`, `WSResponseError` and `WSResponseType` are now
`#[non_exhaustive]`, with `WSRequest::new`, `WSResponse::new` / `with_logs` and
`WSResponseError::new` as the construction paths.

Groundwork for carrying agent names over the WebSocket transport: today a name
lookup in network mode costs **two round trips over two transports** — HTTP to
the cache server for name→DID, then WebSocket for DID→document. Collapsing that
onto the connection the client already holds means growing these types, and
growing them should not require a breaking release each time.

### The wire rule these types now document

Sealing records a Rust-level constraint. The wire-level one is stricter and
matters more, so it is written on `WSResponseType`:

> **Do not add variants.** The enum is externally tagged, so a new variant
> serializes as an unrecognised key. An older client fails to deserialize it and
> `ws_recv` *drops the frame* — leaving the caller to wait out its full
> `network_timeout` with no error to report.

A silent hang is a far worse failure than a clean error. Protocol growth
therefore belongs in additive optional fields (as `did_log` already does), never
in a new variant.

Eight tests pin the wire format itself: the request shape, that a minimal
payload from an older peer still deserializes, that unknown fields are ignored
rather than rejected, that absent logs are omitted, and that the enum really is
externally tagged.

No behaviour change — this is types and construction paths only.
## [0.8.17] - 2026-07-20

single-flight for concurrent agent name lookups

Concurrent first-time lookups of the *same* agent name now collapse into one
backend call, mirroring the single-flight the document cache has always had.

Previously N concurrent callers made N outbound HTTP requests. That matters more
here than for DIDs: a name lookup is an uncached fetch against somebody else's
web server, so fanning out duplicate requests is precisely what a shared resolver
exists to avoid. A verified regression test asserts one call where there were
eight.

The map is deliberately **separate** from the DID `inflight` map rather than
shared. The two key spaces are different — a hashed agent name versus a hashed
DID — and keeping them apart means a hash collision between the two can never
make one wait on the other.

The leader releases leadership and wakes its followers **regardless of outcome**.
A leader that returned early on error would strand every waiter until its
timeout; there is a test for that path specifically, since it is the failure mode
that would only appear under concurrent load in production.

Deferred from 0.8.15, where it was called out as an inefficiency rather than a
correctness problem. It remains an optimisation — no behaviour changes for a
single caller.
## [0.8.16] - 2026-07-20

seal `ResolveResponse`

`ResolveResponse` is now `#[non_exhaustive]`, with `ResolveResponse::new(..)` as
the construction path. Fields remain `pub` for reads (ADR 0003 Option B).

This is a *returned* type — callers read it, they do not normally build one — so
sealing costs nothing in practice and removes the barrier to reporting more about
a resolution later. That barrier was real: `resolve_any()` in 0.8.15 wanted to
report which agent name a response was resolved under, and the field was dropped
precisely because adding it to an unsealed struct would have been breaking for
marginal value. Sealed, such a field becomes additive whenever there is a genuine
need for it.

Released as a patch bump per ADR 0003 §3: adding `#[non_exhaustive]` is
technically breaking, but shipping it as a minor would invalidate the
`[patch.crates-io]` redirects held by externally-pinned consumers. Nothing in
this workspace constructs a `ResolveResponse` outside this crate — the cache
server only reads its fields, which sealing still permits — so nothing needed
changing.

Not done here: the WebSocket wire types (`WSRequest`, `WSResponse`,
`WSResponseType`, `WSResponseError`) are also unsealed, and sealing them would be
a prerequisite for evolving the protocol additively. They are *constructed* by
the cache server, so sealing needs constructors designed alongside whatever
protocol change actually needs them, rather than speculatively.
## [0.8.15] - 2026-07-19

agent names (`resolve_any`)

New optional `agent-names` feature. Off by default; nothing changes for existing
callers when it is not enabled.

- `DIDCacheClient::resolve_any(&str)` accepts **either** a DID or an agent name
  (`example.com/@alice`) and returns the same `ResolveResponse`. A DID is passed
  straight through to `resolve()` with identical behaviour, so switching costs
  existing callers nothing. `resolve()` keeps its strict DID-only contract.
- `Identifier` enum + `FromStr`, classifying an input on the `/@` marker with no
  network access.
- A **second** cache, `agent name -> DID`, in front of the document cache.
  Keeping the mapping separate is deliberate:
  - a name and its DID **share one document entry**, so neither form pays twice
    and the two can never hold divergent copies;
  - the mapping always carries a TTL. `DIDExpiry` derives expiry from the
    *resolved document's* `id`, not the cache key, so a name pointing at an
    immutable method (`did:key`) would otherwise inherit "never expires" and pin
    a web redirect that can change at any moment. There is a regression test for
    exactly this.
- Layer-1 verification is enforced on every resolution: the resolved document
  must claim the name via `alsoKnownAs`, or the call fails **and the mapping is
  evicted** so a poisoned entry is not re-failed from cache until its TTL lapses.
- `set_agent_name_resolvers` / `prepend_` / `append_` / `agent_name_resolver_names`
  for the backend chain, and `remove_agent_name` to drop a cached mapping.
  `agent_names::HttpRedirectResolver` is registered by default. As with the DID
  resolver chain, registration must happen **before the client is cloned**.
- Config: `with_agent_name_ttl` (default 300s) and
  `with_agent_name_cache_capacity` (default 1000).
- `DIDCacheError::AgentNameError`.

`ResolveResponse` is deliberately **unchanged**. The plan had it gain a field
naming the originating agent name, but the struct is not `#[non_exhaustive]`, so
adding one is a breaking change — for marginal value, since a caller passing a
name already knows it, and `did` reports the resolved DID either way.

Not implemented: single-flight de-duplication of concurrent lookups of the *same
name*. The expensive half (document resolution) is already de-duplicated by the
existing `inflight` map; concurrent duplicate name lookups cost an extra backend
call, which is an inefficiency rather than a correctness problem.

## [0.8.14] - 2026-07-19

didwebvh-rs 0.6

- Bumped the `didwebvh-rs` requirement from `"0.5"` to `"0.6"`.

  0.6.0 requires `affinidi-did-common "0.4"`. Until now `didwebvh-rs 0.5.7`
  still required `"0.3"`, so the workspace carried **two** copies of
  `affinidi-did-common` (0.3.9 and 0.4.0); it compiled only because no types
  cross the `didwebvh-rs` boundary — `WebvhResolver` builds its own `Document`
  via `serde_json::from_value`. This collapses the graph back to a single
  `affinidi-did-common 0.4.0`.

  0.6.0 is a breaking release (`DIDWebVHError`, `URLType` and
  `LogEntryValidationStatus` became `#[non_exhaustive]`), but no code change was
  needed here: the only use is a `#[from] DIDWebVHError` conversion in
  `did-scid`'s error type, not an exhaustive `match`.

## [0.8.13] - 2026-07-19

affinidi-did-common 0.4

- Bumped the `affinidi-did-common` requirement from `"0.3"` to `"0.4"`.
  No functional change to this crate: `Document` gained a typed
  `also_known_as` field, which is additive.

## [0.8.11] - 2026-06-17

`did-cheqd` is now opt-in (no forced rustls `ring` backend)

- **`did-cheqd` removed from the default `did-methods` set.** It pulled
  `did-resolver-cheqd`, whose `tonic 0.12` dependency hardcodes the rustls
  `ring` backend on `tokio-rustls`/`rustls 0.23`. Combined with `network`
  (which uses `aws_lc_rs`) — or any downstream binary that selects `aws_lc_rs`
  via `kube`/`reqwest`/`jsonwebtoken` — both rustls backends were compiled and
  `rustls` could no longer auto-select one, panicking with "no process-level
  CryptoProvider available" at the first TLS call (e.g. `ClientConfig::builder()`).
  `did-methods` is now `["did-webvh", "did-scid"]`; a default + `network` build
  compiles `aws_lc_rs` only.
- **The `did-scid` dependency now uses `default-features = false` + `did-webvh`**
  so it no longer drags `did-resolver-cheqd` (and the `ring` stack) in
  transitively.
- **The fix is purely about not forcing a backend.** No runtime
  `install_default()` was added here — installing a process-global rustls
  `CryptoProvider` remains the application's decision and belongs in the
  downstream binary's `main`.
- **Opt back in** with `features = ["did-cheqd"]` (or `did-cheqd` +
  `network`) when you need `did:cheqd` resolution; that re-enables the `ring`
  backend, so install a `CryptoProvider` in your binary's `main`. See the
  README's "did-cheqd and the rustls ring backend" section.
- Root cause is the external `did-resolver-cheqd 1.0.1` + `tonic 0.12.3`, which
  cannot be fixed from this workspace (1.0.1 is the latest published version and
  `tonic 0.12` hardcodes `ring`); making cheqd opt-in is the durable in-workspace
  mitigation. Patch bump keeps the `0.8` pin valid.
- **`rustls-platform-verifier` bumped `0.6` → `0.7`** to match the rest of the
  workspace (`affinidi-tdk-common` is already on `0.7`), consolidating the lock
  to a single version. The SDK only calls `ClientConfig::with_platform_verifier()`
  (available on all backends, incl. Android) and does not use
  `Verifier::new_with_extra_roots`, so the Android cross-compile gap from #483/#484
  does not apply here. No source change required.

## [0.8.10] - 2026-06-14

non_exhaustive DIDCacheError (W7 sweep)

- `DIDCacheError` is now `#[non_exhaustive]` (ADR-0003) so new variants land
  additively. Patch bump keeps the `0.8` pin valid; consumers that `match` it
  must add a `_` arm. No behaviour change.

## [0.8.9] - 2026-06-13

supervise the network task (W15)

- **Network task supervised.** In network mode the background task is now
  spawned through the shared `affinidi-task-utils` `TaskSupervisor` (the same
  "restart-and-degrade, never fail-fast" policy as the mediator). A panic or
  fatal error in the task — which would previously leave the SDK silently
  unable to resolve over the network — is caught and restarted with capped
  exponential backoff, and its lifecycle is recorded in a health registry.
  This completes the restart-supervision deferred from W3.
- **Observable health.** New `DIDCacheClient::network_health()` returns the
  supervised task's current state (running / restarting / stopped, restart
  count, last error), or `None` in local mode.
- **`stop()` is now async-safe.** It cancels the supervisor's shutdown token
  (the supervisor aborts the task) instead of `blocking_send`, which could
  panic when called from within a tokio runtime. The internal `WSCommands::Exit`
  message — now redundant — was removed.
- No public API removed; the network feature additionally pulls in
  `affinidi-task-utils`. Local (default) builds are unaffected.

## [0.8.8] - 2026-06-13

client resilience: no-panic init, local fallback, stampede dedup (W3)

- **Construction never panics or hangs.** The startup wait for the network task
  to connect replaces `rx.recv().await.unwrap()` with a bounded wait
  (`network_timeout`): on `Connected` it's ready; on timeout (server
  unreachable) it continues in **degraded mode** while the task keeps
  reconnecting with backoff; if the task dies before signalling, `new()` returns
  an `Err` instead of panicking the caller.
- **Local fallback in network mode.** When the cache server is unreachable, a
  network resolution failure for the deterministic methods **did:key / did:peer**
  falls back to local resolution instead of failing — the client can compute
  those documents itself. Other (mutable) methods still surface the error.
- **Single-flight resolution.** Concurrent cache misses for the same DID now
  share one underlying resolution (in-flight `watch`-based dedup map); N
  simultaneous callers produce exactly one upstream request, then all read the
  cached result. Prevents cache-stampede load on the resolver/server.
- Note: full restart-supervision of the background network task is deferred to
  W15 (shared supervision utility); this is the interim hardening.

## [0.8.7] - 2026-06-06

affinidi-crypto 0.2

- Bump `affinidi-crypto` to `0.2` (P-384/P-521 key agreement +
  `#[non_exhaustive]` key-agreement enums, #357). No API change in this
  crate.

## [0.8.6] - 2026-04-18

- **CHANGED:** Bumped `didwebvh-rs` dependency from `0.4` to `0.5`. Public
  resolver API unchanged; enables the `data-integrity 0.5.4` migration
  downstream.

## [0.8.5] - 2026-04-17

- **SECURITY:** Swapped the upstream `did-web` crate for the new
  [`affinidi-did-web`](../did-methods/did-web/) crate, which sits on
  `reqwest 0.13` + `rustls 0.23` + patched `rustls-webpki 0.103.x`.
  The previous `did-web 0.3.4` chain pulled `rustls-webpki 0.101.7`, which
  is flagged by
  [GHSA-xgp8-3hg3-c2mh](https://github.com/advisories/GHSA-xgp8-3hg3-c2mh)
  and [GHSA-965h-392x-2mh5](https://github.com/advisories/GHSA-965h-392x-2mh5).
  Closes [#288](https://github.com/affinidi/affinidi-tdk-rs/issues/288).
- **CHANGED:** `WebResolver` now wraps a reusable `affinidi_did_web::DIDWeb`
  (and therefore its `reqwest::Client`) instead of constructing a fresh
  resolver per request. Public API (`AsyncResolver` implementation) is
  unchanged.
- **CHANGED:** MSRV bumped `1.90.0 → 1.94.0` via the workspace
  `rust-version`, required by the workspace-wide dep refresh.

## [0.8.4] - 2026-03-27

- **FIX:** Updated `didwebvh-rs` 0.4.0 API call — `resolve()` now takes a
  `ResolveOptions` struct instead of positional `(Option, bool)` arguments,
  matching the upstream API change
