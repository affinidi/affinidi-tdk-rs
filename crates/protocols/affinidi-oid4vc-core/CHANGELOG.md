# Affinidi OID4VC Core Changelog

## [0.2.1] - 2026-12-31

`Es256Verifier::from_jwk` checks the key type and curve

- `Es256Verifier::from_jwk` refuses a JWK whose `kty` isn't `EC` or whose `crv` isn't `P-256`, or that lacks either. It used to read `x` and `y` and ignore both, unlike `EdDsaVerifier::from_jwk`. If a key is now refused, add `"kty": "EC"` and `"crv": "P-256"` to it, as RFC 7518 §6.2.1 requires.

## [0.2.0] - 2026-12-02

the deprecated any-alg JWS decoder is gone (#1201)

**Breaking (R3.6).** Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- **Removed: `jwt::decode_compact_jws_verified`**, deprecated since 0.1.4. It accepted any alg except `none`
  (algorithm substitution). Use `decode_compact_jws_verified_with_algs`.
- Removed the unused `url` dependency (`cargo machete`; nothing referenced it) (#1203).
- Moves to affinidi-crypto 0.5 (used privately).

## [0.1.14] - 2026-11-17

moves to affinidi-crypto 0.4

Patch: affinidi-crypto is used privately (the `jwe` feature's ECDH-ES and
AES-GCM), no type of it is in this crate's API. Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

## [0.1.13] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Now inherits the workspace lints (`[lints] workspace = true`, #1064):
  `unsafe_code` is denied and the workspace clippy lints apply.
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-crypto` 0.3
  -> 0.3.2, `url` 2 -> 2.5, `zeroize` 1 -> 1.8.

## [0.1.12] - 2026-11-15

SD-JWT adapters for the raw-bytes signer/verifier

Additive.

- **Added (#1057):** `sd-jwt` feature and `sd_jwt` module, bridging this
  crate's raw-bytes `jwt::JwtSigner` / `jwt::JwtVerifier` to
  `affinidi-sd-jwt`'s compact-JWS traits:
  - `AllowlistVerifier<V>` implements `affinidi_sd_jwt::JwtVerifier` over any
    raw-bytes verifier plus the algorithms the caller accepts; parsing,
    `alg=none` refusal and the allowlist are `decode_compact_jws_verified_with_algs`.
    `Es256Verifier` / `EdDsaVerifier` now plug straight into
    `affinidi_sd_jwt::verifier::verify`.
  - `SdJwtSigner<S>` implements `affinidi_sd_jwt::JwtSigner` over a raw-bytes
    signer.
  - `holder_key_verifier` (with `es256` and/or `eddsa`): a production
    `HolderKeyVerifier` for KB-JWTs — EC P-256 → ES256 only, OKP Ed25519 →
    EdDSA only, anything else refused.
  The `affinidi-sd-jwt` dependency (0.2) is optional and only enabled by the
  feature. Deprecating the sd-jwt-specific traits is left for later.
- **Changed:** the test-only `HmacTestVerifier` (`_test-utils`) compares
  signatures in constant time (it used `!=`).
- **Internal:** compact-JWS splitting and segment decoding are shared by the
  unverified and verified decoders. Same results and errors.

## [0.1.11] - 2026-11-13

affinidi-crypto 0.3

- **Changed:** requires `affinidi-crypto` 0.3 (`jwe` feature).
  `EcdhEsDecryptionKey::generate` moves the scalar out of the generated key
  pair instead of cloning it, and the derived CEK comes back from
  `affinidi-crypto` already in a `Zeroizing` buffer. No behaviour change and
  no `affinidi-crypto` type in this crate's API.

## [0.1.10] - 2026-10-11

compact JWE with `ECDH-ES` direct (`jwe` feature

New opt-in `jwe` feature and module: the OpenID4VP 1.0 encrypted authorization
response (`response_mode=direct_post.jwt`).

- `EcdhEsDecryptionKey` — a per-exchange P-256 key. `public_jwk()` is what a
  verifier publishes in `client_metadata.jwks` (`use: enc`, `alg: ECDH-ES`).
  The scalar is exposed (`scalar_bytes` / `from_scalar`) so a verifier can keep
  the key between request and response; it is zeroized on drop and never
  printed.
- `decrypt_compact(jwe, key, allowed_enc)` — `alg` must be `ECDH-ES` (direct, so
  an empty encrypted-key segment), `enc` must be one the caller allows
  (`A128GCM`, `A256GCM`), the `epk` must be on P-256, a `kid` must name this key,
  and `zip` or `crit` are refused, all before any key agreement. A tag failure
  is one `Decryption` error whatever caused it.
- `encrypt_compact` — the wallet's side, used by the tests.

Builds on `affinidi-crypto` 0.2.11's `jose::gcm` and `jose::ecdh`. Additive;
the feature is off by default.

## [0.1.9] - 2026-10-01

`sha2` 0.11

No behaviour change and no public API change: this is a private dependencies here.
Verified by the crate's test suite.

## [0.1.8] - 2026-08-23

dependency refresh

- Bumps `base64` 0.22 → 0.23.
- No source or API change; the bumps are declaration-only and the crate
  compiles unmodified against them. Bumped workspace-wide in the same
  change so no two versions of these crates are compiled side by side.

## [0.1.7] - 2026-08-02

**`Es256Signer::generate_with_rng` now bounds `R: rand::CryptoRng`** (rand
0.10) instead of the rand_core 0.6 traits. Callers passing a rand 0.8-era
RNG must update. This mirrors the same change made to `EddsaSigner` in the
curve25519-dalek 5 move.

The `es256` feature now also enables `rand_10`, which it needs directly.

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

## [0.1.6] - 2026-07-31

`EddsaSigner::generate_with_rng` now bounds `R: rand::CryptoRng` (rand 0.10)
instead of the rand_core 0.6 traits. Callers passing a rand 0.8-era RNG must
update. `Es256Signer` is unchanged — p256 is still on elliptic-curve 0.13, so
this crate carries both rand generations.

Moves to **curve25519-dalek 5** (`ed25519-dalek` 2 -> 3, `x25519-dalek` 2 -> 3),
which brings rand_core 0.10 and signature 3 with it. rand 0.10 renamed `OsRng`
to `SysRng` *and* made it fallible (`TryRng<Error = SysError>`), so it no longer
satisfies dalek's `CryptoRng` bound; key generation moves to `rand::rng()`.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk` pins this crate through
`[patch.crates-io]`, and a minor bump would break the redirect and pull a second
copy from crates.io.

## [0.1.5] - 2026-06-14

- `JwtError` and `OAuthError` are now `#[non_exhaustive]` (ADR-0003) so new
  variants land additively. Patch bump keeps the `0.1` pin valid; consumers that
  `match` them must add a `_` wildcard arm. No behaviour change. (W7 sweep)

## [0.1.3] - 2026-06-03

### Added

- **`eddsa` feature — Ed25519 `JwtSigner` / `JwtVerifier`.** New
  `EdDsaSigner` / `EdDsaVerifier` (`eddsa` module) mirroring the existing
  `es256` impls, for the `EdDSA` JWS algorithm (RFC 8037). Ed25519
  `did:key` is the dominant holder-key shape in the stack, so consumers no
  longer hand-roll `verify_strict` to check an Ed25519-signed compact JWS.
  `from_bytes` / `generate` / `with_kid` / `public_key_bytes` /
  `public_key_jwk` (OKP) / `from_jwk`, symmetric with `es256`. Enabled by
  default alongside `es256`.
- **`jwt::Audience` — string-or-array `aud` helper.** RFC 7519 §4.1.3
  allows the `aud` claim to be a single string *or* an array. The new
  untagged `Audience` type deserialises both and offers `.contains()` /
  `.iter()`, so consumers stop re-implementing (and occasionally
  mishandling) the array form.

## [0.1.2] - 2026-05-28

### Security

- **CRITICAL — `alg=none` / empty signature accepted as verified.**
  `decode_compact_jws_verified()` handed the signing input straight to
  the caller-supplied `JwtVerifier` without inspecting the protected
  header. That made the security of every SIOPv2 / OID4VCI / OID4VP
  token check depend on each verifier impl *happening to* reject a
  zero-length input — true for `Es256Verifier` today, but one
  permissive impl turns `{"alg":"none"}.<payload>.` into a verified
  token. The header is now decoded first; `alg: none`
  (case-insensitive), missing `alg`, and an empty signature segment
  are refused **before any verifier is consulted**. New regression
  test `jwt::tests::rejects_alg_none`.
