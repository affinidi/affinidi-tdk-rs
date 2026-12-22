# affinidi-did-resolver-cache-sdk

[![Crates.io](https://img.shields.io/crates/v/affinidi-did-resolver-cache-sdk.svg)](https://crates.io/crates/affinidi-did-resolver-cache-sdk)
[![Documentation](https://docs.rs/affinidi-did-resolver-cache-sdk/badge.svg)](https://docs.rs/affinidi-did-resolver-cache-sdk)
[![Rust](https://img.shields.io/badge/rust-1.95.0%2B-blue.svg?maxAge=3600)](https://github.com/affinidi/affinidi-tdk-rs/tree/main/crates/identity/affinidi-did-resolver-cache-sdk/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green.svg)](https://github.com/affinidi/affinidi-tdk-rs/blob/main/LICENSE)

SDK for resolving [Decentralised Identifiers (DIDs)](https://www.w3.org/TR/did-1.0/)
with built-in local caching. Operates in **local mode** (resolving happens in
your process) or **network mode** (requests are forwarded to a remote
[cache server](https://github.com/affinidi/affinidi-tdk-rs/tree/main/crates/identity/affinidi-did-resolver-cache-server/)).

## Installation

```toml
[dependencies]
affinidi-did-resolver-cache-sdk = "0.10"
```

## Supported DID Methods

| Method | Default | Feature Flag |
|---|---|---|
| `did:key` | Yes | — |
| `did:peer` | Yes | — |
| `did:web` | Yes | — |
| `did:ethr` | No | `did-ethr` (opt-in — pulls the `ssi-*` stack, see below) |
| `did:pkh` | No | `did-pkh` (opt-in — pulls the `ssi-*` stack, see below) |
| `did:webvh` | Yes | `did-methods` |
| `did:scid` | Yes | `did-methods` |
| `did:cheqd` | **Retired** | parses, but is no longer resolved — see below |
| `did:ebsi` | No | `did-ebsi` (EBSI DID Registry API) |
| `did:webs` | No | `affinidi-did-webs` (KERI-verified key state) |
| `did:example` | No | `did_example` (must be manually loaded) |

## Feature Flags

| Feature | Default | Description |
|---|---|---|
| `local` | Yes | Reserved for future local-only features |
| `did-methods` | Yes | Includes `did-webvh`, `did-scid` |
| `did-ethr` | No | `did:ethr` resolution. Pulls the `ssi-*` stack, which pins `p256`/`k256` 0.13 — enabling it puts two generations of the elliptic-curve stack in your graph. |
| `did-pkh` | No | `did:pkh` resolution. Same `ssi-*` cost as `did-ethr`. |
| `did-ebsi` | No | EBSI DID method (requires network access to EU API) |
| `did-webs` | No | did:webs — did:web discovery with a KERI-verified key event log |
| `network` | No | Enable network mode for remote cache server |
| `did-webvh` | — | WebVH DID method support |
| `did-scid` | — | Self-Certifying Identifier DID method |
| `did_example` | — | Example DID method for testing |
| `ml-dsa` | No | ML-DSA-44/65/87 `did:key` / `did:peer` resolution, with a size-guard allowance for one ML-DSA key per DID |

### ML-DSA DIDs and the size guard

`with_max_did_size_in_bytes` (default 1000) and `with_max_did_parts`
(default 12) are this client's own denial-of-service guard; no DID
specification sets a maximum length. Both are checked on the DID string before
anything in it is decoded or parsed. An ML-DSA `did:key` is 1804, 2678 or 3552
characters, so with the `ml-dsa` feature the guard does not count **one**
ML-DSA public key per DID: the multikey of a `did:key` / `did:peer:0` (and the
same multikey as its fragment, the verification method's id), or the first
ML-DSA key under purpose `V` of a `did:peer:2`. Every other byte counts,
including any second ML-DSA key, so a DID that passes is at most
`max_did_size_in_bytes` + 7088 bytes. The key the guard did not count must
parse as an ML-DSA key: the parse accepts a key only at its codec's fixed
length, and only ML-DSA keys have those lengths.

### Post-quantum key-agreement keys in did:peer:2

A `did:peer:2` may carry an ML-KEM-512/768/1024 or `MLKEM768-X25519` key under
purpose `E` (the hybrid post-quantum DIDComm and TSP key); its multikey is 1097
to 2145 characters. In every build (no feature needed: the key needs no crypto
to resolve) the guard also does not count the first ML-KEM key (DIDComm) and the first
`MLKEM768-X25519` key (TSP) under `E` of a `did:peer:2`. A second key of the
same kind, or one under another purpose, counts in full. A `did:peer:2` that
passes is therefore at most `max_did_size_in_bytes` + 3544 + 2145 + 1667 bytes
with the `ml-dsa` feature, and `max_did_size_in_bytes` + 2145 + 1667 without it.

### The cache is bounded in bytes as well as entries

`with_cache_capacity` (default 100) bounds the number of cached documents and
`with_cache_max_bytes` (default 32 MiB) their total size, weighed by the length
of each document's JSON serialisation; whichever is reached first evicts. A
document's size is chosen by whoever chose the DID — a `did:peer:2` document
repeats the whole DID in every verification method and reference — so an entry
count alone does not bound memory. At the default guard settings the largest
locally resolved document is about 350 KB (a `did:peer:2` of one ML-DSA-87 key,
one ML-KEM-1024 key, one `MLKEM768-X25519` key and eight classical keys); an ML-DSA-87 `did:key` document is
about 46 KB and a classical one about 1 KB. The budget is the operator's, with no
maximum; at `build()` a budget below 384 KiB (`config::MIN_CACHE_MAX_BYTES`, room for that
largest document) is raised to it, and a capacity of 0 is raised to 1.

### `did:ethr`, `did:pkh` and `did:jwk` are resolved in-tree

These three methods are implemented by `affinidi-did-ethr`, `affinidi-did-pkh`
and `affinidi-did-jwk` in this workspace, not by the spruceid crates of the
same names. Enabling them costs three small dependencies rather than the whole
`ssi-*` stack. See each crate's README for scope and conformance.

### `did:cheqd` resolution was retired in 0.8.36

`did:cheqd` still **parses** — `DIDMethod::Cheqd` is unchanged in
`affinidi-did-common` — but this SDK no longer **resolves** it: resolving one fails with an
`UnsupportedMethod` error that says so. The inert `did-cheqd` feature and the
declining `CheqdResolver` it gated were removed after 0.9.0.

The implementation came from `did-resolver-cheqd`: a crate with no published
source repository, a single release from 2025, pinning `ssi-dids-core 0.1`. It
was off by default and enabled by nothing in this workspace, yet its presence as
an optional dependency put eight advisories into `Cargo.lock` — seven
unmaintained crates plus a live `h2` denial-of-service that had to be suppressed
in CI to keep the build green. Removing it cleared all eight and dropped 122
crates from the resolved graph. It also removed the `tonic 0.12` / rustls `ring`
conflict that made this feature awkward to enable in the first place.

To resolve `did:cheqd`, append your own resolver — the chain is a public
extension point for exactly this:

```rust,ignore
client.append_resolver(MethodName::Cheqd, Box::new(MyCheqdResolver));
```


## Usage

### Local Mode (default)

```rust
use affinidi_did_resolver_cache_sdk::{config::DIDCacheConfigBuilder, DIDCacheClient};

let config = DIDCacheConfigBuilder::default().build();
let resolver = DIDCacheClient::new(config).await?;

match resolver.resolve("did:key:z6Mkr...").await {
    Ok(result) => println!("Document: {:#?}", result.doc),
    Err(e) => println!("Error: {:?}", e),
}
```

### Network Mode

Enable the `network` feature, then point to a running cache server:

```rust
let config = DIDCacheConfigBuilder::default()
    // wss:// for anything but a cache server on this machine (see below)
    .with_network_mode("wss://did-cache.example.com/did/v1/ws")
    .with_cache_ttl(60)            // Cache TTL in seconds
    .with_network_timeout(20_000)  // Timeout in milliseconds
    .build();
let resolver = DIDCacheClient::new(config).await?;
```

Network mode still caches locally to reduce remote calls.

The client keeps one WebSocket to the server and reconnects with backoff when
it drops. `connection_state()` returns a `tokio::sync::watch::Receiver` that
reports every drop (`Disconnected`), every reconnect (`Connected`, with an
`epoch` that counts connections) and the end (`Stopped`). While the client is
disconnected, a request that needs the server fails at once with a transport
error; a request in flight when the connection drops fails then, rather than
waiting out `network_timeout`. Every request is bounded by `network_timeout`
as a whole.

What the server answers is checked against the DID asked for, as local
resolution would check it:

- did:key, did:peer, did:jwk, did:ethr, did:pkh, did:scid and did:webs are
  never asked of the server. They are resolved by this client when it is built
  with the method's feature, and are unsupported otherwise, as in local mode.
  (did:scid and did:webs are verified against a log the server does not send.)
- did:webvh: the server sends the DID log, which is verified here; its
  document must be the one the log produces, and the log must not be behind
  the latest version already verified for that DID. An answer without the log
  is resolved locally instead.
- Any other method: the document's `id` must be the DID requested. Beyond that
  the server's answer is used as is — for did:web there is nothing else a
  client could check — so connect with `wss://` to anything but a local
  server. The client logs a warning at start-up when it is given `ws://` to
  another host.
- Agent names over the WebSocket: the server's name → DID answer is only a
  hint; the name is confirmed through the registered name resolvers.

### Custom Resolvers

Each DID method is resolved through a chain of pluggable resolvers. You can
replace, extend, or add priority/fallback layers for a method by implementing a
resolver trait and registering it on the client.

Implement the **sync** [`Resolver`] trait when resolution is pure computation
(the SDK's blanket impl makes it an `AsyncResolver` automatically), or implement
[`AsyncResolver`] directly when it needs network/database IO. A resolver returns
`None` for DIDs it doesn't handle, so the next resolver in the chain gets a turn.

```rust
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, MethodName, Resolution, Resolver};
use affinidi_did_common::{DID, Document};

struct StubKeyResolver;
impl Resolver for StubKeyResolver {
    fn name(&self) -> &str { "StubKeyResolver" }
    fn resolve(&self, did: &DID) -> Resolution {
        if did.method().name() != "key" { return None; }
        // ... build and return Some(Ok(document)) ...
    }
}

let mut client = DIDCacheClient::new(config).await?;
client.set_resolver(MethodName::Key, Box::new(StubKeyResolver)); // replaces the built-in
```

Registration API:

- `set_resolver(method, r)` — replace all resolvers for a method with `r`.
- `prepend_resolver(method, r)` — try `r` first, then fall through to existing (e.g. override-with-fallback).
- `append_resolver(method, r)` — try `r` last (fallback).
- `clear_resolvers` / `remove_resolver` / `find_resolver` — manage the chain.

**Register during setup, before the client is cloned/shared** — registration
takes `&mut self` and panics if the client has already been cloned.

**Caching interaction:** `resolve()` checks the cache first, so re-registering a
resolver does not affect DIDs already cached (immutable methods like `did:key`
are cached until capacity-evicted). Register resolvers before resolving, or use a
fresh client.

**Brand-new methods:** registering a resolver for a method with no built-in
support (e.g. `did:example`) works through the public `resolve()` API — an
unrecognised method is tagged `DIDMethod::OTHER` and dispatched to the
registered resolver (the concrete name is preserved in `ResolveResponse::did`).
If no resolver is registered for the method, `resolve()` returns
`UnsupportedMethod`.

Runnable example: [`examples/custom_resolver.rs`](https://github.com/affinidi/affinidi-tdk-rs/blob/main/crates/identity/affinidi-did-resolver-cache-sdk/examples/custom_resolver.rs) —
`cargo run --example custom_resolver`.

[`Resolver`]: https://docs.rs/affinidi-did-resolver-traits
[`AsyncResolver`]: https://docs.rs/affinidi-did-resolver-traits

## Caching Strategy

The cache uses **per-method TTL** to avoid unnecessary re-resolution:

| Category | Methods | TTL | Rationale |
|---|---|---|---|
| **Immutable** | `did:key`, `did:peer`, `did:jwk`, `did:ethr`, `did:pkh` (last three feature-gated) | None (capacity-evicted only) | Document is derived deterministically from the DID string |
| **Mutable** | `did:web`, `did:webvh`, `did:scid`, `did:ebsi`, `did:webs`, `did:cheqd` (retired), and any method handled by a custom resolver | Configurable (`cache_ttl`, default 300s) | Document is fetched from external infrastructure and can change |

The `cache_ttl` configuration option only applies to mutable DID methods.
Immutable DIDs stay cached until evicted by capacity pressure, since their
documents can never change.

## Benchmarks

```bash
cargo run --features network --example benchmark -- \
  -g 1000 -r 10000 -n ws://127.0.0.1:8080/did/v1/ws
```

## Running Tests

Integration tests require the `network` feature:

```bash
cargo test --features network
```

## Related Crates

- [`affinidi-did-resolver-cache-server`](https://github.com/affinidi/affinidi-tdk-rs/tree/main/crates/identity/affinidi-did-resolver-cache-server/) — Remote cache server
- [`affinidi-did-common`](https://github.com/affinidi/affinidi-tdk-rs/tree/main/crates/identity/affinidi-did-common/) — DID Document types (dependency)
- [`affinidi-did-resolver-traits`](https://github.com/affinidi/affinidi-tdk-rs/tree/main/crates/identity/affinidi-did-resolver-traits/) — Pluggable resolver traits (dependency)

## License

[Apache-2.0](https://github.com/affinidi/affinidi-tdk-rs/blob/main/LICENSE)
