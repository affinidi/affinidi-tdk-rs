# Affinidi OpenID4VCI Changelog

## [0.3.1] - 2026-12-31

`KeyProof::parse` accepts an `iat` with a fraction

- `KeyProof::parse` accepts an `iat` such as `1700000000.5`, which RFC 7519 §2 allows, and rounds it down to a whole second. It used to refuse the proof. `KeyProofClaims::iat` is still an `i64`.

## [0.3.0] - 2026-12-02

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-oid4vc-core's `JwtSigner` / `JwtVerifier` (`build_key_proof_jwt`, `KeyProof::verify*`) appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- Removed the unused `tracing` dependency (`cargo machete`; nothing referenced it) (#1203).

## [0.2.5] - 2026-11-15

OpenID4VCI 1.0 Final support in a new `v1` module (#1152). Additive: the
draft-13 types, helpers and crate-root re-exports are unchanged.

- **New `v1` module** modelling
  [OpenID4VCI 1.0 Final](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)
  wire types, each citing its spec section: Credential Issuer Metadata
  (`nonce_endpoint`, `deferred_credential_endpoint`, `notification_endpoint`,
  `batch_credential_issuance`, `credential_request_encryption` /
  `credential_response_encryption`, `credential_metadata`, COSE algorithm
  identifiers for mdoc), Credential Offer (`authorization_code` with
  `issuer_state` / `authorization_server`, `pre-authorized_code` with the
  `tx_code` object), authorization details, Token Request (form-encoded,
  `pre-authorized_code` + `tx_code`) and Token Response
  (`credential_identifiers`), Nonce Response, Credential Request
  (`credential_identifier` | `credential_configuration_id`, `proofs`,
  `credential_response_encryption`), Credential Response (`credentials`
  array, `transaction_id` + `interval`, `notification_id`), Deferred
  Credential Request/Response, Notification Request, and the Token /
  Credential / Notification error responses with typed error codes.
  `v1::FORMAT_DC_SD_JWT` is `dc+sd-jwt`.
- **`v1::issuer`**: offer builders and offer URIs, the pre-authorized code +
  `tx_code` Token Request check (section 6.3 error codes, constant-time
  compare, expiry), Credential Request validation against issuer metadata,
  and `jwt` key proof verification for a whole `proofs` array via the
  existing `proof` module (`invalid_nonce` vs `invalid_proof`).
- **`v1::wallet`**: offer URI parsing (by value / by reference), the 1.0
  metadata URL (well-known segment inserted *before* the issuer path, which
  differs from the draft-13 `wallet::metadata_url` for issuers with a path),
  issuer metadata checks, the pre-authorized Token Request with `tx_code`
  shape checks, request builders and credential response checks.
- New `Oid4vciError::InvalidResponse` variant (the enum is
  `#[non_exhaustive]`).
- Serde round-trip tests against the JSON examples in the spec text.
- Not modelled: JWE encryption (section 10), signed metadata verification
  (section 12.2.3), the Authorization Endpoint / PAR / PKCE, wallet and key
  attestation evaluation, `di_vp` / `attestation` proof verification.

## [0.2.4] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Now inherits the workspace lints (`[lints] workspace = true`, #1064):
  `unsafe_code` is denied and the workspace clippy lints apply.
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-oid4vc-core`
  0.1 -> 0.1.12, `url` 2 -> 2.5.

## [0.2.3] - 2026-11-15

documented as OpenID4VCI draft 13

Docs only; no code or wire change (#1060).

- The crate, README and module docs said "OpenID4VCI 1.0". The wire types are
  the **draft-13** shapes (`format` + `proof` in the credential request, a
  single `credential` + `c_nonce` in the response, `batch_credential_endpoint`
  in issuer metadata, `vc+sd-jwt`), which a 1.0 Final peer cannot exchange.
  The docs now name draft 13 and say so.
- Removed claims of features the crate does not have: no token endpoint
  types, PKCE or `tx_code` verification (the offer only carries the grant),
  and no batch request/response types.
- OpenID4VCI 1.0 Final types are tracked in #1152.

## [0.2.2] - 2026-11-12

key proof freshness check does not overflow

- **Fixed:** `KeyProof::verify_claims` (and so `verify`) computed
  `now + IAT_FUTURE_LEEWAY_SECS` and `now - iat` with plain `i64` arithmetic on
  the proof's `iat`. An `iat` of `i64::MIN` overflowed `now - iat`: a panic
  where overflow checks are on, and without them a wrapped negative age that
  passed the `max_age_secs` check. Both bounds now saturate.
- **Behaviour (stricter):** a proof with a negative `iat` is refused.

## [0.2.1] - 2026-06-14

- `Oid4vciError` is now `#[non_exhaustive]` (ADR-0003) so new variants land
  additively. Patch bump keeps the `0.2` pin valid; consumers that `match` it
  must add a `_` wildcard arm. No behaviour change. (W7 sweep)

## [0.1.3] - 2026-06-03

### Added

- **`proof` module — key-binding proof build + verify.** The credential
  endpoint requires the wallet to prove possession of the key the credential
  binds to (§8.2.1, `typ: "openid4vci-proof+jwt"`). Previously the proof was
  an opaque `String` on both sides and every consumer hand-rolled the
  security-critical JWT assembly / verification. Now:
  - `build_key_proof_jwt(signer, aud, nonce, iat)` (wallet) assembles and
    signs the proof over the `oid4vc-core` `JwtSigner` trait.
  - `KeyProof::parse` → `verify` (issuer) does the structural decode
    (`typ`/`alg`/key-id/claims), then signature + claim checks against a
    `ProofPolicy { audience, nonce, now, max_age_secs }`. The policy is a
    named-field struct on purpose — `nonce` (the `c_nonce` replay binding,
    §8.2.1.1) is easy to forget as a positional arg, so it must be stated
    explicitly. `aud`, `c_nonce`, and `iat` freshness are all enforced.
    **DID resolution stays with the caller** — `parse` surfaces the claimed
    `kid` / `jwk`; the consumer resolves it to a `JwtVerifier` (and must
    confirm the key's algorithm matches `proof.algorithm()`). The module is
    crypto-agnostic (depends only on `oid4vc-core`'s always-on `jwt`
    module, `default-features = false`).

### Changed

- `validate_credential_request` docs now state explicitly that it is a
  **structural check only** and does **not** verify the proof — issuers must
  call `proof::KeyProof` before issuing. (Closing a footgun: the function
  returned `Ok` for a request bearing a forged/expired proof.)

## [0.1.2] - 2026-05-28

### Security

- **HIGH — bearer credential in `Debug`.**
  `PreAuthorizedCodeGrant::pre_authorized_code` is a bearer credential:
  presenting it at the token endpoint is sufficient to obtain an access
  token (and so the credential) on behalf of the holder
  (OpenID4VCI §3.5). Deriving `Debug` meant any
  `tracing::debug!("{:?}", offer)` or panic-on-unwrap would leak it
  into logs. Manual `Debug` impl now redacts `pre_authorized_code`;
  `tx_code` only carries config metadata (input mode, length,
  description) and remains visible.
- Picks up the `affinidi-oid4vc-core` 0.1.2 `alg=none` rejection
  through the workspace path dep (no Cargo.toml edit required — pinned
  on `0.1`).
