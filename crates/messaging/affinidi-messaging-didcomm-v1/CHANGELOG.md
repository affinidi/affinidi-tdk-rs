# affinidi-messaging-didcomm-v1 changelog

## [0.4.1] - 2026-12-31

- **Changed: `Verkey::from_base58` refuses more than 44 characters**, the most
  that 32 bytes take, with the same `InvalidKey` as before.

## [0.4.0] - 2026-12-02

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-crypto's `CryptoError` appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- Removed the unused `subtle` dependency (`cargo machete`) (#1203).

## [0.3.0] - 2026-11-17

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-crypto's `CryptoError` appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

## [0.2.5] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-crypto` 0.3
  -> 0.3.2, `affinidi-messaging-core` 0.1.6 -> 0.1.13,
  `affinidi-messaging-didcomm` 0.15.14 -> 0.15.15, `zeroize` 1 -> 1.8.

## [0.2.4] - 2026-11-13

affinidi-crypto 0.3

- **Changed:** requires `affinidi-crypto` 0.3. No code change. The
  `CryptoError` conversion now refers to `affinidi-crypto` 0.3.

## [0.2.3] - 2026-11-12

re-adding an identity replaces its verkey binding

### Changed (behaviour, R3.6)

- `DIDCommV1Store::add_resolved` and `add_local` (and so
  `DIDCommV1Agent::add_peer` / `add_identity`) now unbind the verkey a DID
  had before when the DID is added again with a different verkey, for
  example after a key rotation. Previously the old verkey stayed bound to the
  DID, so an authcrypt message from it still unpacked as
  `UnpackResult::Authcrypt` from that DID, and a later `remove_resolved` left
  it bound for good. It now unpacks as `AuthcryptUnknownSender`. A verkey the
  DID held that has since been bound to another DID keeps that binding, and
  so does a verkey the DID's other identity (local or resolved) still holds.
- Adding a verkey that is already bound to a different DID still binds it to
  the newly added DID (unchanged, now documented). No signature change.

## [0.2.2] - 2026-10-01

`chacha20poly1305`, `salsa20`, `blake2` 0.11

No behaviour change and no public API change: these are private dependencies
here. Content encryption moves to aead 0.6's `AeadInOut` detached API, and the
HSalsa20 key derivation takes salsa20 0.11's own key type. `crypto_secretbox`
stays on 0.1 (no stable 0.2 yet). The libsodium known-answer vectors pass
unchanged.

## [0.2.1] - 2026-08-23

dependency refresh

- Bumps `base64` 0.22 → 0.23.
- No source or API change; the bumps are declaration-only and the crate
  compiles unmodified against them. Bumped workspace-wide in the same
  change so no two versions of these crates are compiled side by side.

## [0.2.0] - 2026-08-08

Adds the two Aries protocols a wallet needs to use a mediator.

### Added

- **`protocols::coordinate_mediation`** (RFC 0211) — `mediate-request` /
  `-grant` / `-deny`, `keylist-update` and its response, `keylist-query` /
  `keylist`.
- **`protocols::message_pickup`** (RFC 0685, 2.0) — `status-request` /
  `status`, `delivery-request` / `delivery`, `messages-received`,
  `live-delivery-change`, plus `~transport.return_route` helpers.
- **`Verkey::parse` / `from_did_key` / `to_did_key`** — a key field written as
  bare base58 or as `did:key` names the same key, and both spellings are on the
  wire.

### Wire-format notes

- **A third dual-spelling trap.** `recipient_key` and `routing_keys` accept
  base58 *or* `did:key`: RFC 0211 specifies the latter, base58 predates it and
  is still widely sent, and Credo normalises on receipt while choosing its
  outbound form from `useDidKeyInProtocols`. Comparing the strings drops half
  the ecosystem — the same shape as the two message-type document URIs, one
  field down. Parse, then compare `Verkey`s. This crate emits base58.
- **Delivery is not deletion.** A `delivery` removes nothing; only
  `messages-received` may. A mediator that deletes on delivery loses any
  message whose delivery was lost in flight.
- **`~transport: { return_route: "all" }`** is how these requests expect their
  reply in the HTTP response body. Credo's `isValidJweStructure` requires only
  `protected` / `iv` / `ciphertext` / `tag`, so a v1 envelope is accepted there
  unchanged.

Scoped to pickup 2.0: Credo's default strategy is PickUpV2 and 1.0
(`batch-pickup`) is legacy.

## [0.1.1] - 2026-08-08

Manifest fix. No code change.

- **Require `affinidi-messaging-core` 0.1.6, not 0.1.** The optional
  `messaging-core` feature compiles `adapter.rs`, which names
  `Protocol::DIDCommV1` — a variant that only exists from 0.1.6. The published
  0.1.0 asked for `"0.1"`, which resolves to 0.1.6 on a fresh build (so publish
  verification was green) but lets a consumer with an existing lockfile, or one
  pinning `--precise 0.1.5`, fail with `no variant named DIDCommV1`.

  The general shape is worth noting: when an optional feature depends on an API
  added in the *same release train*, a loose minor requirement only looks
  correct because no stale lockfile exists yet.

## [0.1.0] - 2026-08-08

Initial release: DIDComm v1 (Aries RFC 0019) transport primitives, alongside the
existing DIDComm v2.1 support in `affinidi-messaging-didcomm`.

### Added

- **Envelope** — RFC 0019 pack/open for authcrypt and anoncrypt, with the NaCl
  primitives it is specified in terms of (`crypto_box`, `crypto_box_seal`,
  ChaCha20-Poly1305 IETF) implemented over `x25519-dalek` 3, `salsa20`,
  `crypto_secretbox` and `chacha20poly1305`. The RustCrypto `crypto_box` crate
  was deliberately not used: it depends on `curve25519-dalek` 4 and would put a
  second dalek generation in the workspace graph.
- **`UnpackResult`** — authcrypt, authcrypt-from-an-unbound-key, anoncrypt and
  plaintext as disjoint variants, plus `require_authenticated()` as a one-call
  transport gate. There is no `Option<Did>` for a caller to unwrap carelessly.
- **`MessageV1`** — `@id` / `@type` with a flattened top-level body, and the
  `~thread` decorator preserving the absent-vs-defaulted `thid` distinction.
- **`Did` / `Verkey`** — bare-DID normalisation for exact string comparison, and
  base58 Ed25519 verkeys with X25519 derivation.
- **Protocols** — Basic Message 1.0 (RFC 0095) and Forward 1.0 (RFC 0094).
- **`DIDCommV1Agent` / `DIDCommV1Store`** — mirroring the v2.1 `DIDCommAgent` and
  `DIDCommStore`, with the verkey → DID index v1 unpack requires.
- **`messaging-core` feature** — `DIDCommV1Adapter` implementing
  `MessagingProtocol`, so v1 and v2.1 can be driven through one trait object.

### Interop

Verified in both directions against **Credo 0.6.3 / askar 0.4.3**:

- Credo → this crate: 12 tests in `tests/credo_interop.rs` against committed
  envelopes generated by a live Credo agent's `DidCommEnvelopeService`.
  Runs in CI; needs no Node.
- This crate → Credo: 5/5 envelopes opened by Credo's own decryption path
  (authcrypt, anoncrypt, no-thread, multi-recipient, mediator forward), via the
  developer harness in `interop/didcomm-v1`.

### Wire-format notes for implementers

Three findings from that interop work, each pinned by a test:

- The protected header's `enc` is **`xchacha20poly1305_ietf`, and it is a
  misnomer** — the AEAD is ChaCha20-Poly1305 IETF with a 12-byte nonce.
  Implementing what the header says yields envelopes no Aries agent can open.
- `crypto_box` output is `MAC || ciphertext` (libsodium order); the RustCrypto
  AEAD convenience API appends the tag instead.
- v1 message types have **two interchangeable document URIs**,
  `did:sov:BzCbsNYhMrjHiqZDTUASHg;spec` and `https://didcomm.org`. Credo emits
  the latter by default — including for `routing/1.0/forward` — while most
  specification examples show the former. Use `types_match`, not `==`.
- Anoncrypt recipient headers **omit** `sender` / `iv` in Credo's output, where
  RFC 0019's example and older indy-sdk use explicit `null`s. Both are accepted;
  omission is emitted.

### Publishing

This crate has never been published, so its first version must be
`cargo publish`ed by a human — CI's Trusted Publishing cannot create a new
crates.io entry (403).
