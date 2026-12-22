# Changelog

## [0.17.5] - 2026-12-21

Split `HPKE-10-KE` decrypt so the CEK can be unwrapped by a remote key holder, behind `post-quantum`

- **Added: `hpke_10_ke_unwrap_request`, `Hpke10KeUnwrapRequest` and `decrypt_hpke_10_ke_with_cek`.** `decrypt_hpke_10_ke` is now these two steps around a local unwrap; its behaviour is unchanged.

## [0.17.4] - 2026-12-21

JOSE `HPKE-10-KE` (MLKEM1024-P384) anoncrypt beside the hybrid envelope, behind `post-quantum`

- **Added: `anoncrypt_hpke_10_ke`, `decrypt_hpke_10_ke`, `jwe_alg` and
  `ALG_ANONCRYPT_HPKE_10_KE`** (`draft-ietf-jose-hpke-pq`, Table 3). The CEK is HPKE-sealed
  to each recipient's public key, with the encapsulated key as the per-recipient `ek`; no
  sender key. ML-KEM-1024 is the CNSA 2.0 parameter set; the P-384 half and the SHAKE256 KDF (fixed by the draft) are not, so the suite is not claimed CNSA 2.0 compliant. The content
  encryption stays `A256CBC-HS512`. The hybrid `ECDH-ES/1PU+MLKEM*+A256KW` algs are unchanged.
  - Pick the decrypt function with `jwe_alg`. The protected header has no `epk` or `apv`, so
    `decrypt_bound` and `decrypt_bound_pq` refuse `HPKE-10-KE`, and `authcrypt_sender_kid` and
    `recipient_pq_kid` do not apply to it.
  - `DecryptedJwe::is_post_quantum` is also true for `HPKE-10-KE`; its `header` has an empty
    `apv` and a null `epk`.
  - A wrong key, tampered `ek` or `encrypted_key`, or another `alg` or `enc` is refused; key
    failures are one generic key-wrap error.
  - Nothing in messaging-sdk dispatches on `jwe_alg` yet, so the SDK cannot unpack
    `HPKE-10-KE` envelopes.
- `post-quantum` now also enables `affinidi-crypto/hpke-10-ke`. Requires `affinidi-crypto` 0.5.7.

## [0.17.3] - 2026-12-13

Hybrid envelopes with ML-KEM-1024, the CNSA 2.0 parameter set, beside ML-KEM-768

- **Added (feature `post-quantum`): `ECDH-1PU+MLKEM1024+A256KW` and
  `ECDH-ES+MLKEM1024+A256KW`, `ALG_AUTHCRYPT_PQ_1024`, `ALG_ANONCRYPT_PQ_1024`.**
  The alg is in the KDF input, as for 768.
- **Added: `authcrypt_pq_for`, `anoncrypt_pq_for` and `decrypt_bound_pq_for`,**
  generic over the ML-KEM key (`MlKem768*`, `MlKem1024*` or the run-time
  `MlKem*Key`). `authcrypt_pq`, `anoncrypt_pq` and `decrypt_bound_pq` keep
  their 0.17.2 signatures and stay ML-KEM-768 only. `PqRecipient` gains a
  key type parameter that defaults to the 768 key, so existing callers
  compile unchanged. The recipients' parameter set picks the alg; mixing 768
  and 1024 recipients in one envelope is refused.
- Decryption takes the parameter set from the alg and refuses a key of the
  other set before any decapsulation (no alg confusion).
- `is_post_quantum` and `authcrypt_sender_kid` recognise the 1024 algs.
- A 1 KiB authcrypt to one recipient is 4,437 bytes with 1024 against
  3,796 with 768 (`examples/pq_sizes.rs`).
- Requires affinidi-crypto 0.5.4.

## [0.17.2] - 2026-12-11

ML-DSA-44 and ML-DSA-87 JWS signatures beside ML-DSA-65, the parameter set fixed by the key

- **Added (feature `post-quantum`): `jws::sign::{sign_ml_dsa, sign_ml_dsa_44,
  sign_ml_dsa_87}`, `ALG_ML_DSA_44`, `ALG_ML_DSA_87`, and
  `jws::verify::{verify_ml_dsa_signature, verify_ml_dsa_bound,
  MlDsaParameterSet}`.**
- The verifier takes the parameter set of the *resolved key*, never the JWS
  header. A header `alg` naming another set (or no ML-DSA set) is refused
  as `UnsupportedAlgorithm` before any signature check, so a header cannot
  choose the algorithm (JOSE algorithm confusion).
- The ML-DSA-65 functions are unchanged and now wrap the generic ones.
- Requires affinidi-crypto 0.5.2.

## [0.17.1] - 2026-12-07

Opt-in hybrid post-quantum envelopes and ML-DSA-65 signatures, behind a new `post-quantum` feature

An Affinidi extension, outside DIDComm v2.1. Classical envelopes are
byte-for-byte unchanged, and no public type changes shape.

- **Added: `jwe::encrypt::{authcrypt_pq, anoncrypt_pq, PqRecipient}`.** Each
  recipient is wrapped with X25519 *and* ML-KEM-768 (`alg`
  `ECDH-1PU+MLKEM768+A256KW` / `ECDH-ES+MLKEM768+A256KW`, `enc` unchanged
  `A256CBC-HS512`). The recipient entry carries `pq_kid` and `ek` (the
  ML-KEM ciphertext). Sender authentication stays X25519 ECDH-1PU.
- **Added: `jwe::decrypt::{decrypt_bound_pq, recipient_pq_kid}` and
  `DecryptedJwe::is_post_quantum`.** `decrypt_bound_pq` opens hybrid and
  classical envelopes, with `decrypt_bound`'s sender binding. `decrypt_bound`
  refuses a hybrid envelope (it has no ML-KEM key), and without the feature a
  hybrid `alg` is `UnsupportedAlgorithm`.
- **Added: `jws::sign::{sign_ml_dsa_65, ALG_ML_DSA_65}` and
  `jws::verify::verify_ml_dsa_65_bound`**, with `verify_bound`'s kid binding.
  `parse_jws` / `verify_bound` still accept only 64-byte signatures, so they
  refuse an ML-DSA-65 JWS as before.
- **Added: `jws::verify::{parse_jws_any_with_limits, AnyParsedJws,
  AnyParsedSignature, verify_ml_dsa_65_signature}`**: the parse-then-verify
  flow (`parse_jws` + `verify_parsed_signature`) at any signature length, for
  a verifier that resolves keys between the two steps. `AnyParsedSignature::
  to_classical` / `into_classical` give the `ParsedSignature` a classical key
  verifies.
- **Added: `jwe::envelope::{ALG_AUTHCRYPT_PQ, ALG_ANONCRYPT_PQ,
  PQ_HYBRID_PROFILE, is_post_quantum_alg}`**; `authcrypt_sender_kid` accepts
  the hybrid authcrypt `alg`.
- A hybrid envelope parsed into the public `Jwe` type loses `pq_kid` and `ek`:
  forward it as the string it arrived as.
- Added the `pq_vs_classical` criterion bench and the `pq_sizes` example.
- Requires affinidi-crypto 0.5.1.

## [0.17.0] - 2026-12-02

the deprecated unbound unpack / decrypt / verify entry points are gone (#1200)

**Breaking (R3.6).** Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- **Removed: `message::unpack::unpack`, `jwe::decrypt::decrypt` (and its alias `message::pack::unpack_encrypted`)
  and `jws::verify::{verify_ed25519, verify_p256, verify_secp256k1}`**, deprecated since 0.15.9. Use
  `unpack_bound`, `decrypt_bound` (`pack::unpack_encrypted_bound`) and `verify_bound`; nothing tied the key the
  unbound functions took to the JWE `skid` / JWS `kid`.
- **Removed: the always-`false` `legacy_kek_used` field** of `UnpackResult::Encrypted` and `DecryptedJwe`.
  Code that matches with `..` is unaffected.
- The #322 regression tests are kept: a `#[cfg(test)]` helper now derives the legacy KEK, pinned to the
  conformant derivation by `kek_helper_matches_conformant_derivation`.
- Removed the unused `url` dependency (`cargo machete`; nothing referenced it) (#1203).

- Moves to the new generation of its affinidi dependencies (affinidi-crypto's `CryptoError`, `Curve` and `PublicKeyAgreement` are in this crate's public API).

## [0.16.0] - 2026-11-17

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-crypto's `CryptoError`, `Curve` and `PublicKeyAgreement` appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

## [0.15.16] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-crypto` 0.3
  -> 0.3.2, `affinidi-did-common` 0.4.7 -> 0.4.8, `affinidi-messaging-core`
  0.1 -> 0.1.13, `url` 2 -> 2.5, `zeroize` 1 -> 1.8.

## [0.15.15] - 2026-11-15

relays address the final recipient; sign-then-encrypt keeps its signature facts

- **Fixed (#1031):** `DIDCommAdapter::wrap_for_relay` put the relay's own DID
  in the forward's `next`, so the mediator was told to deliver the message to
  itself, and ignored `final_recipient`. `next` is now the final recipient; the
  forward is still encrypted to `next_hop`.
- **Fixed:** `message::forward::unwrap_forward` failed with "missing
  attachments in forward" on a forward that had been serialized and parsed —
  that is, on any forward a relay actually receives — because the attachment
  then sits in `Message::attachments`, not in `extra`. Both places are read.
- **Fixed (#1035):** `UnpackMetadata::from_unpack_result` dropped
  `non_repudiation` and `signer_kid` for an encrypted result, so a verified
  sign-then-encrypt message reported `non_repudiation: false` and no
  `sign_from`. Both are now carried.
- **Fixed (#1035):** `DIDCommAgent::unpack` refused every sign-then-encrypt
  JWE ("a signer key is required") because it passed no signer. With a
  `sender_did` whose stored identity has a signing key, the inner JWS is now
  verified against it. Without one the message is still refused.
- **Behaviour note (R3.6):** policy code keyed on
  `UnpackMetadata::non_repudiation` now sees `true` for signed-and-encrypted
  messages, as it always should have.


## [0.15.14] - 2026-11-13

affinidi-crypto 0.3

- **Changed:** requires `affinidi-crypto` 0.3. The KEKs and CEKs it derives
  and unwraps already come back in `Zeroizing` buffers, so the wrappers this
  crate added around them are gone. No behaviour change.
- **Compatibility (R3.6):** no signature change in this crate. The
  `PrivateKeyAgreement`, `PublicKeyAgreement` and `Curve` in `identity` and
  the `CryptoError` conversion now refer to `affinidi-crypto` 0.3; a caller
  that builds them from its own `affinidi-crypto` needs 0.3.

## [0.15.13] - 2026-11-12

key material is wiped after use

- **Changed:** `PrivateIdentity` wipes `signing_private` when it is dropped.
  It has a `Drop` impl and implements `ZeroizeOnDrop`, as
  `key_agreement_private` already did. `verifying_key()` borrows the signing
  key instead of copying it.
- **Changed:** JWE encryption and `decrypt_bound` hold the CEK and every KEK
  in `Zeroizing`, so they are wiped when the call returns. `sign_multi`
  borrows each signer's private key instead of copying it into a closure.
- `zeroize` 1 joins the dependencies. It was already in the workspace
  lockfile through `affinidi-crypto`, so no new crate is pulled in.
- **Compatibility (R3.6):** no signature change, and `PrivateIdentity` is
  still built with a struct literal. The new `Drop` impl means a field can no
  longer be moved out of a `PrivateIdentity` (`let did = identity.did;`,
  `let PrivateIdentity { did, .. } = identity;`). Borrowing or cloning a field
  still works. No such move exists in this workspace. The one downstream
  construction found, `verifiable-trust-infrastructure`'s
  `vta-mobile-core/src/didcomm.rs`, builds it with a struct literal and hands
  it to `DIDCommAgent::add_identity`, which still compiles.

## [0.15.12] - 2026-11-12

bounded JWS parsing

- **Behaviour:** `jws::verify::parse_jws` refuses a JWS with more than
  `DEFAULT_MAX_JWS_SIGNATURES` (16) signatures, checked before any signature
  entry is decoded. Each parsed signature holds its own payload-length
  signing input, so the count was what set the memory a JWS could take to
  parse. `verify_bound` and `DIDCommAgent::unpack` go through `parse_jws` and
  get the same bound. So does `affinidi-messaging-sdk`'s unpack until it
  passes its own `UnpackPolicy::max_signatures` to `parse_jws_with_limits`:
  a policy above 16 is held to 16 until then (R3.6).
- New `parse_jws_with_limits` and `JwsLimits` (`#[non_exhaustive]`) let a
  caller set the signature count and an optional cap on the encoded payload
  length; both are checked before the per-signature loop.
- The payload is decoded before the signature entries, so a JWS whose
  payload is not base64url is refused before any signing input is built.
## [0.15.11] - 2026-10-21

did:scid sender binding

- **Behaviour (`messaging-core` adapter):** the plaintext `from` is checked
  against the authenticated sender by DID, ignoring a did:scid `src` locator,
  and `ReceivedMessage::sender` is the sender's identity: the bare
  `did:scid:vh:1:<scid>` for a did:scid sender that presented
  `did:scid:vh:1:<scid>?src=…`. Other DIDs are unchanged.
- The `messaging-core` feature now depends on `affinidi-did-common`.

## [0.15.10] - 2026-10-01

`sha2` 0.11, drop `rand_core` 0.6

No behaviour change and no public API change. `sha2` is a private dependency;
`rand_core` 0.6 was declared but unused and is removed.

## [0.15.9] - 2026-09-25

### Security

- **Authcrypt decryption binds the sender key id to the key used.** An
  ECDH-1PU JWE is now accepted only when its protected header carries both
  `skid` and `apu`, `skid` is a DID URL with a `#fragment`, and `apu` decodes
  to exactly the bytes of `skid`; `sender_kid` in the result is that `skid`.
  Previously the sender key id was reported from `apu` while callers resolved
  the key from `skid`, and nothing required the two to agree. Anything else is
  refused with the new `DIDCommError::SenderKeyBinding`.
- **The key-only entry points no longer open authcrypt.**
  `jwe::decrypt::decrypt`, `message::unpack::unpack` and
  `message::pack::unpack_encrypted` take a sender public key with no key id,
  so nothing can tell whether it is the key of the JWE's `skid`; a caller that
  looked the key up for the peer it expected would have had any message from
  that key reported as sent by whoever `skid` named. They now refuse an
  ECDH-1PU JWE when given a sender key (`SenderKeyBinding`); anoncrypt,
  signed and plaintext messages unpack as before. Use the `_bound` functions.
- **A signed message's `signer_kid` is the key id the caller verified it
  under.** `unpack_bound` takes the signer key with its key id (`SignerKey`)
  and refuses a JWS with no signature by that key id
  (`DIDCommError::SignerKeyBinding`); previously `signer_kid` came from the
  header whatever key verified it. `DIDCommAgent::unpack` verifies a JWS
  against the expected peer's signing key id, so a JWS naming another key is
  refused.
- The pre-0.14 ECDH-1PU KEK fallback (issue #322) is removed: a JWE from a
  sender still deriving the unprefixed-tag KEK no longer decrypts.
- `DIDCommAgent::unpack` passes the expected peer's key agreement key id with
  its key, so an authcrypt JWE from any other key id is refused.
- Anoncrypt (ECDH-ES) is unchanged.

### Added

- `jwe::decrypt::decrypt_bound`, `message::pack::unpack_encrypted_bound` and
  `message::unpack::unpack_bound`. They take `Option<SenderKey<'_>>` — the
  sender public key together with the key id it was resolved for
  (`SenderKey::new(kid, &public)`) — and refuse the message unless that key id
  is the `skid`; `unpack_bound` also takes `Option<SignerKey<'_>>`
  (`SignerKey::new(kid, &VerifyKey)`) for signed messages.
- `jws::verify::verify_bound(jws, SignerKey)`: verifies the signature by that
  key id and reports it as `signer_kid`.
- `jwe::decrypt::authcrypt_sender_kid(jwe)` and
  `ProtectedHeader::authcrypt_sender_kid()` return the checked key id to
  resolve (`None` for anoncrypt); `ProtectedHeader::from_base64url`;
  `jwe::envelope::{ALG_AUTHCRYPT, ALG_ANONCRYPT}`.
- `SenderKey` and `SignerKey` are re-exported at the crate root;
  `SenderKey` also from `message::pack`.
- `DIDCommError::SenderKeyBinding`, `DIDCommError::SignerKeyBinding`.

### Deprecated

- `jwe::decrypt::decrypt`, `message::unpack::unpack`,
  `message::pack::unpack_encrypted` (see Security above), and
  `jws::verify::{verify_ed25519, verify_p256, verify_secp256k1}`, which report
  `signer_kid` from the header without tying it to the key passed; use
  `verify_bound`.
- `DecryptedJwe::legacy_kek_used` and `UnpackResult::Encrypted::legacy_kek_used`
  are always `false` and will be removed in the next minor.

## [0.15.8] - 2026-08-04

> Renumbered from the `0.15.6`/`0.15.7` this work originally carried: those
> two numbers were published from `main` in the meantime (curve25519-dalek 5
> and elliptic-curve 0.14 respectively), so the multi-signature and
> `kid`-header changes below ship as a single `0.15.8`.

### Security

- **`ParsedSignature::kid_from_protected` — signer-`kid` provenance (SSRF
  enabler).** `parse_jws` falls back to the per-signature *unprotected* header
  for the signer `kid` (interop with credo-ts / didcomm-python). That header is
  outside the signing input, so **any intermediary** — a mediator, a relay — can
  rewrite it in transit without invalidating the signature. A caller that turns
  a `kid` into a DID resolution (an outbound HTTPS fetch for `did:web`) was
  therefore letting such an intermediary choose the host contacted, on a message
  that had not been verified yet. `ParsedSignature` now reports whether the
  `kid` came from the integrity-protected header so callers can refuse to act on
  the rewritable one; `affinidi-messaging-sdk` 0.19.0 uses this to bind an
  unprotected `kid` to the signed payload's `from`. `ParsedSignature` is also now
  `#[non_exhaustive]` (ADR 0003 point 1) — both changes are free here, as this
  type has not previously been published.

### Added

- **Multi-signature JWS verification primitives.** `jws::verify::parse_jws`
  splits a JWS (General JSON Serialization) into its payload and **every**
  signature entry (`ParsedSignature { kid, alg, signing_input, signature }`),
  and `jws::verify::verify_parsed_signature` verifies one entry against
  resolved key material (`VerifyKey::{Ed25519, P256, Secp256k1}`), enforcing
  that the key family matches the signature `alg`. This lets a caller resolve
  each signer's key (e.g. via DID resolution) and verify all signatures on a
  message, instead of only the first. The existing single-signature
  `verify_ed25519` / `verify_p256` / `verify_secp256k1` helpers are unchanged.
- **Multi-signature signing.** `jws::sign::sign_multi` (and the
  `message::pack::pack_signed_multi` convenience) produce a JWS carrying one
  signature per `JwsSigner` over the same payload, mixing Ed25519 (`EdDSA`),
  P-256 (`ES256`), and secp256k1 (`ES256K`). `ecdsa` is enabled on the runtime
  `p256`/`k256` dependencies to provide ES256/ES256K signing.

### Changed

- **Signed messages now carry the signer `kid` in *both* the protected and the
  per-signature unprotected header.** Previously `sign_ed25519` and `sign_multi`
  placed `kid` only in the protected header. This applies to **every** signature
  algorithm — `sign_multi` routes Ed25519 (`EdDSA`), P-256 (`ES256`) and
  secp256k1 (`ES256K`) signers through the same builder, so all three now emit
  `kid` in both headers. The DIDComm v2.1 signed-message
  test vectors (§Appendix C.2) — and interoperating implementations that follow
  them (e.g. credo-ts, SICPA `didcomm-python`) — read the signer `kid` from the
  *unprotected* `header.kid`, so a message signed by this crate could not be
  attributed by those verifiers (they found no `kid` where they look). Emitting
  `kid` in both locations keeps it integrity-protected (the JOSE convention that
  key-selection material be signed over, matching the spec's §5.2.2
  construction) while also being consumable by test-vector-conformant verifiers.
  The two copies always carry identical values.

  This is wire-compatible and non-breaking:
  - the signing input is unchanged (the unprotected header is never signed
    over), so signatures remain cryptographically valid and byte-identical apart
    from the added header;
  - `jws::verify` already **prefers** the protected `kid` and falls back to the
    unprotected one, so verification of both old (protected-only) and
    third-party (unprotected-only) messages is unaffected — no verifier change
    was required.

## [0.15.7] - 2026-08-02

The unused `jwk` feature is dropped from the `p256`/`k256` deps — JWK
handling goes through `affinidi-crypto`'s own `to_jwk`/`from_jwk`, and the
feature does not exist in 0.14.

Moves this crate to the **elliptic-curve 0.14** family (`p256` / `k256` /
`p384` / `p521` 0.13 -> 0.14), which brings rand_core 0.10, digest 0.11 and
signature 3 with it.

API changes handled: the sec1 traits were renamed (`ToEncodedPoint` ->
`ToSec1Point`, `FromEncodedPoint` -> `FromSec1Point`), `EncodedPoint` became a
generic alias for `Sec1Point<C>` so it needs a per-module binding, and the
deprecated `SigningKey::random(rng)` is now `Generate::generate()` (system
CSPRNG, panics on failure).

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk` and `didwebvh-rs` redirect
this crate through `[patch.crates-io]`, and a minor bump breaks the redirect.

Crypto behaviour is unchanged — the golden/KAT vectors (`p256_sign_verify_roundtrip`,
`secp256k1_es256k_golden` RFC 6979, `ecdh_1pu_x25519_kek_golden`,
`concat_kdf_es_golden`, `a256cbc_hs512_golden`) all still pass.

## [0.15.6] - 2026-07-31

Moves to **curve25519-dalek 5** (`ed25519-dalek` 2 -> 3, `x25519-dalek` 2 -> 3),
which brings rand_core 0.10 and signature 3 with it. rand 0.10 renamed `OsRng`
to `SysRng` *and* made it fallible (`TryRng<Error = SysError>`), so it no longer
satisfies dalek's `CryptoRng` bound; key generation moves to `rand::rng()`.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk` pins this crate through
`[patch.crates-io]`, and a minor bump would break the redirect and pull a second
copy from crates.io.

All notable changes to `affinidi-messaging-didcomm` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this crate follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.15.5] - 2026-07-16

### Added

- **ES256K (ECDSA secp256k1) JWS verification.** `jws::verify::verify_secp256k1`
  verifies DIDComm signed messages whose protected header declares `alg: ES256K`,
  alongside the existing `EdDSA` and `ES256` paths. The signer `kid` is
  attributed from the protected header, falling back to the per-signature
  unprotected header. Verify-only — this crate does not sign ES256K. Signer-key
  resolution and the inner/top-level JWS dispatch live in the mediator's
  `didcomm_compat` shim.

### Changed

- Internal: `verify_ed25519` / `verify_p256` / `verify_secp256k1` now share one
  JWS parsing/dispatch skeleton instead of three copies. Public signatures and
  behavior are unchanged (the Ed25519 wrong-length-signature error message now
  names the accepted algs).

## [0.15.4] - 2026-06-30

### Added

- **ES256 (ECDSA P-256) JWS verification.** `jws::verify::verify_p256` verifies
  DIDComm signed messages whose protected header declares `alg: ES256`,
  alongside the existing `EdDSA` path. The signer `kid` is attributed from the
  protected header, falling back to the per-signature unprotected header
  (#323 semantics). Signer-key resolution and the inner/top-level JWS dispatch
  live in the mediator's `didcomm_compat` shim. Verify-only — this crate does
  not sign ES256.
- **Fully-specified `Ed25519` alg accepted on verification.** `verify_ed25519`
  now accepts a protected-header `alg` of either `EdDSA` (polymorphic, RFC 8037)
  or `Ed25519` (fully-specified, draft-ietf-jose-fully-specified-algorithms) —
  both denote Ed25519 signatures. Signing still emits `EdDSA` for broad interop.

## [0.15.3] - 2026-06-14

### Added

- **Off-by-default `arbitrary` feature (#477).** Adds hand-written, depth- and
  width-bounded `arbitrary::Arbitrary` impls for the wire types (`Message`,
  `Attachment`, `AttachmentData`) for structure-aware coverage-guided fuzzing.
  No runtime/behaviour change and nothing is pulled in unless the feature is
  enabled. Patch bump (additive) keeps the `vta-sdk` `[patch.crates-io]`
  coupling valid — see ADR 0003.

## [0.15.2] - 2026-06-13

### Changed

- `DIDCommError` is now `#[non_exhaustive]` (semver wave W7, released W11). Match
  with a wildcard arm. Patch bump preserves the `vta-sdk` `[patch.crates-io]`
  coupling — see ADR 0003 and `docs/migration/2026-06-semver-wave.md`.

## [0.15.1] - 2026-06-06

### Added

- **P-384 and P-521 authcrypt/anoncrypt (#357).** The JWE encrypt/decrypt
  paths are curve-agnostic (the ephemeral key is generated on the
  recipient's curve, and the `alg`/`enc`/KDF/key-wrap are uniform), so the
  new `affinidi-crypto` P-384/P-521 key-agreement curves work on the wire
  with no protocol changes. Added full ECDH-1PU and ECDH-ES JWE roundtrip
  tests for both curves.

## [0.15.0] - 2026-06-01

Completes #327: this crate now contains **no bespoke crypto** — only the
DIDComm/JOSE envelope layer. All key agreement, the Concat KDF, A256KW,
A256CBC-HS512, and EdDSA now come from `affinidi-crypto`'s `jose` module
(landed in affinidi-crypto 0.1.8–0.1.10). **Wire output is unchanged** —
proven byte-identical by the known-answer vectors shared between the two
crates (the ECDH-1PU KEK, Concat-KDF, A256CBC-HS512, and EdDSA vectors all
match across the move; see affinidi-crypto `jose::kat` and PR #336).

### Removed (breaking)

- The `crypto` module (`affinidi_messaging_didcomm::crypto::*`:
  `aes_kw`, `content_encryption`, `ecdh_1pu`, `ecdh_es`, `key_agreement`,
  `signing`) is **deleted**. The key-agreement *types* (`Curve`,
  `PublicKeyAgreement`, `PrivateKeyAgreement`, `EphemeralKeyPair`) now live
  at `affinidi_crypto::jose::key_agreement`; import them from there.
- This is the reason for the **minor** version bump.

### Changed

- `pack`/`unpack`, JWE encrypt/decrypt, and JWS sign/verify now call
  `affinidi-crypto::jose`. `DIDCommError` gains `From<CryptoError>` so the
  envelope layer surfaces the same error variants as before.
- Dropped now-unused direct deps (`aes`, `cbc`, `hmac`, `subtle`,
  `x25519-dalek`, `zeroize`); added `affinidi-crypto` with the `jose`
  feature.

### Compatibility note

This minor bump un-unifies `vta-sdk` (which pins `didcomm ^0.14`) from the
workspace `[patch.crates-io]` redirect: the tree temporarily carries two
didcomm versions (internal `0.15`, vta-sdk's registry `0.14`). This is
intentional and resolves once `vta-sdk` is republished against `0.15`
(tracked alongside #328). Internal dependents' requirement pins were moved
to `"0.15"` in the same change; their own release-version bumps are
deferred to that coordinated vta-sdk release.

## [0.14.1] - 2026-06-01

Test-only; no shipped behaviour change (the published crate is
byte-identical to 0.14.0). Patch-level so the workspace `[patch.crates-io]`
keeps `vta-sdk` unified on one didcomm version.

### Added

- **Known-answer test harness for the JOSE crypto primitives**
  (`src/crypto/kat.rs`). Pins the byte-level output of AES-256 Key Wrap
  (a real RFC 3394 §4.6 vector), the ECDH-ES Concat KDF, the ECDH-1PU KEK
  derivation (including the #322 length-prefixed `cc_tag`), A256CBC-HS512,
  and EdDSA. This is the safety net for the #327 migration of this
  crate's hand-rolled crypto into `affinidi-crypto`: the relocated
  implementation must keep these vectors passing byte-for-byte. See
  `docs/adr/0001-centralize-jose-crypto-in-affinidi-crypto.md`.

## [0.14.0] - 2026-05-31

DIDComm v2.1 interop fixes found via an interop matrix against
[credo-ts](https://github.com/openwallet-foundation/credo-ts) (issues
#322, #323, #324). Authcrypt is **wire-affecting** — see Migration.

### Fixed

- **ECDH-1PU Concat KDF: length-prefix the content-encryption tag
  (#322).** `concat_kdf_1pu` fed `cc_tag` into the KDF without the 32-bit
  big-endian length prefix that every other OtherInfo field carries,
  yielding a key-encryption-key four bytes' worth of input different from
  every spec-following implementation (credo-ts/Askar, SICPA
  didcomm-python). `ECDH-1PU+A256KW` authcrypt now interoperates with
  spec-compliant peers. Affects key-agreement keys (X25519, P-256,
  K-256); anoncrypt (ECDH-ES) was never affected.
- **JWS verification: honour `kid` in the per-signature *unprotected*
  header (#323).** `JwsSignature` gained an optional unprotected `header`
  (RFC 7515 §7.2.1). DIDComm / credo-ts / didcomm-python place the signer
  `kid` there; it was previously dropped, so `signer_kid` came back
  `None`. Verification reads the protected header first, then the
  unprotected one.
- **`unpack()`: auto-unwrap sign-then-encrypt (#324).** When a decrypted
  JWE turns out to wrap a JWS (DIDComm v2.1 non-repudiation), the inner
  signature is now verified instead of failing with a missing-field
  error. `signer_public` is then required, and the result reports
  `non_repudiation = true` with the inner `signer_kid`.

### Added

- **Dual-KEK decrypt fallback (transitional).** To keep working during a
  staged rollout, decryption tries the spec-correct KEK first and, on
  AES-Key-Wrap failure, retries with the legacy (pre-0.14, unprefixed)
  KEK. `DecryptedJwe.legacy_kek_used` / `UnpackResult::Encrypted
  { legacy_kek_used, .. }` report when the legacy path was taken — a
  migration signal. Remove the fallback once it stops occurring.

### Changed

- `UnpackResult` is now `#[non_exhaustive]`; `UnpackResult::Encrypted`
  gained `legacy_kek_used`, `non_repudiation`, and `signer_kid` fields.
  Match with a `..` rest pattern.
- `DecryptedJwe` gained `legacy_kek_used`.

### Migration

Packing now emits the **spec-correct** KEK, so a 0.14 sender's authcrypt
cannot be decrypted by an un-upgraded 0.13 recipient. The dual-KEK
fallback only helps the receive side. **Upgrade recipients before
senders**: once all parties run ≥0.14 (they accept both old and new),
senders are safe. The previous behaviour only interoperated with other
affinidi 0.13 nodes — no working external interop is lost.
