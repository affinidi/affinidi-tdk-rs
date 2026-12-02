# Affinidi OpenID4VP Changelog

## [0.2.0] - 2026-12-02

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-oid4vc-core's `JwtSigner` (`RequestObject::sign`) and JWE decryption key types (`receive_direct_post_jwt`) appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- Removed the unused `tracing` dependency (`cargo machete`; nothing referenced it) (#1203).

## [0.1.6] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Now inherits the workspace lints (`[lints] workspace = true`, #1064):
  `unsafe_code` is denied and the workspace clippy lints apply.
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-oid4vc-core`
  0.1.10 -> 0.1.12, `url` 2 -> 2.5.
- `uninlined_format_args` fix in `wallet.rs` (message text unchanged).

## [0.1.5] - 2026-11-13

docs say what is verified and what is not

Documentation only; no code change.

- `verifier::validate_authorization_response` lists what it checks (`state`,
  the submission's `definition_id`, a non-empty `descriptor_map`); it never
  checked that a VP token is present or matched the submission against the
  input descriptors, and its docs no longer say so.
- The `verifier` and `wallet` module docs describe the pre-1.0 helpers as the
  builders they are, and the crate docs drop the seven-step flow (credential
  matching, VP token verification) that no code performs. They say instead
  that presentations must be verified by their format's crate before
  `DcqlQuery::evaluate_presentation`.
- `RequestObject::validate` is described as the verifier's check before
  signing; there is no wallet-side verification of a request object.

## [0.1.4] - 2026-10-11

OpenID4VP 1.0 verifier pieces

Additive: the verifier side of OpenID4VP 1.0, beside the existing pre-1.0 and
Presentation Exchange types, which are unchanged.

- `client_id` — `ClientId` / `ClientIdPrefix` (§5.9): build and parse prefixed
  client identifiers (`decentralized_identifier:`, `x509_hash:`,
  `x509_san_dns:`, …). `ClientId::x509_hash` computes the base64url SHA-256 of
  the leaf certificate's DER. `Display` is the full identifier, prefix
  included — the audience a key-binding proof names. An unprefixed identifier
  is refused.
- `request_object` — `RequestObject` with the 1.0 members (`response_uri`,
  `dcql_query`, `client_metadata` with `jwks` and
  `encrypted_response_enc_values_supported`, `verifier_info`), the
  `direct_post_jwt` constructor, `validate` (prefixed `client_id`, a nonce, an
  `https` `response_uri`, an encryption key and `enc` value), `sign` — a JAR,
  `typ: oauth-authz-req+jwt`, the key named by `kid` or `x5c`, with profile
  header members (`JarHeader::extra`, e.g. swiyu's `profile_version`) — and
  `wallet_invocation_uri` (`<scheme>://?client_id=…&request_uri=…`).
- `response` (feature `direct-post-jwt`) — `receive_direct_post_jwt`: reads the
  form a wallet posts to `response_uri`, decrypts `response=<JWE>` with the
  caller's `EcdhEsDecryptionKey` and allowed `enc` values, or returns the
  wallet's clear error (`error`, `error_description`, `state`). The decrypted
  `vp_token` is the 1.0 map from credential query id to presentations; the
  pre-1.0 bare `vp_token` is refused.
- `DcqlQuery::evaluate_presentation` — the verifier's mirror of
  `match_credentials`: whether verified presentations satisfy the query. Every
  presentation must meet its query (format, `meta`, holder binding, `claims`,
  `claim_sets`); an id the query did not ask for, or a repeat without
  `multiple`, is refused; required `credential_sets` need an answered option.

Requires `affinidi-oid4vc-core` 0.1.10.

## [0.1.3] - 2026-06-14

- `Oid4vpError` is now `#[non_exhaustive]` (ADR-0003) so new variants land
  additively. Patch bump keeps the `0.1` pin valid; consumers that `match` it
  must add a `_` wildcard arm. No behaviour change. (W7 sweep)
