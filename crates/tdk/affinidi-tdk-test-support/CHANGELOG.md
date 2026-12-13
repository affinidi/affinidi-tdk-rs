# Affinidi TDK Test Support

## [0.14.1] - 2026-12-13

Builds against affinidi-vc 0.4 (#1176). No change to this crate's API: no affinidi-vc type appears in it.

## [0.14.0] - 2026-12-02

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-did-common's `Document` / `PeerKeyPurpose`, affinidi-secrets-resolver's `Secret` / `KeyType` (re-exported), affinidi-messaging-didcomm's `Message` and affinidi-openid4vp's `AuthorizationRequest` / `PresentationDefinition` appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- Doc comments in `didcomm_fuzz.rs` now link `unpack_bound` / `decrypt_bound` (#1200).
- Removed the unused `tracing` dependency (`cargo machete`; nothing referenced it) (#1203).

## [0.13.0] - 2026-11-17

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-did-common's `Document` / `PeerKeyPurpose` and affinidi-secrets-resolver's `Secret` / `KeyType` (re-exported) appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

## [0.12.3] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-crypto` 0.3
  -> 0.3.2, `affinidi-did-common` 0.4.7 -> 0.4.8,
  `affinidi-did-resolver-traits` 0.1 -> 0.1.5, `affinidi-messaging-didcomm`
  0.15.14 -> 0.15.15, `affinidi-secrets-resolver` 0.5.18 -> 0.5.19.

## [0.12.2] - 2026-11-15

affinidi-status-list 0.2

- **Changed:** requires `affinidi-status-list` 0.2. `CredentialScenario`
  allocates status indices from a `StatusListAllocator` (index allocation
  moved there). No public API change: the status list is private to the
  scenario.

## [0.12.1] - 2026-11-13

affinidi-crypto 0.3

- **Changed:** requires `affinidi-crypto` 0.3, from the workspace path again.
  No code change. The re-exported `Curve`, `PrivateKeyAgreement` and
  `PublicKeyAgreement` now refer to `affinidi-crypto` 0.3.
## [0.12.0] - 2026-11-13

mdoc 0.6

`mdoc_scenario` takes and returns `affinidi-mdoc` types, and `affinidi-mdoc`
moves to 0.6, so this crate moves a minor with it. No source change: the
scenario already sets the device key and validity that `MdocBuilder` now
requires.

## [0.11.1] - 2026-11-13

affinidi-crypto from the registry

- **Changed:** `affinidi-crypto` is a plain `"0.2"` requirement instead of a
  path dependency, because the workspace copy is now 0.3. This crate builds
  against the published 0.2.12 until the workspace moves to 0.3. No code or
  behaviour change.

## [0.11.0] - 2026-11-12

affinidi-sd-jwt 0.2

- **Changed:** `CredentialScenario::verify_with` takes a
  `&dyn HolderKeyVerifier` in place of the holder `JwtVerifier`: the KB-JWT is
  checked under the credential's `cnf.jwk`. `verify` uses the new
  `eddsa_holder_key`, which builds an `EdDSA`-only verifier from an OKP Ed25519
  JWK, and requires the KB-JWT `iat` within five minutes of now.
- **Added:** `Ed25519Verifier::from_jwk`, `eddsa_holder_key`, and
  `CredentialScenario::issue_sd_jwt_vc_bound_to` (issue with another `cnf.jwk`).
- `affinidi-sd-jwt` 0.2 and `affinidi-vc` 0.3.

## [0.10.0] - 2026-11-12

mdoc 0.5

`mdoc_scenario` takes and returns `affinidi-mdoc` types, and `affinidi-mdoc`
moves to 0.5, so this crate moves a minor with it. No library source change.
The `mdoc_disallowed_alg_is_rejected` test now expects a mislabelled
`issuerAuth` to be refused even when the caller names its declared `alg`, as
mdoc 0.5 checks the header against the verifier's algorithm.

## [0.9.0] - 2026-10-21

mdoc 0.4

`mdoc_scenario` takes and returns `affinidi-mdoc` types (`SessionTranscript`,
`DeviceResponse`), and `affinidi-mdoc` moves to 0.4, so this crate moves a minor
with it. No source change.

## [0.8.6] - 2026-09-25

authcrypt fixtures name their sender key id

- `didcomm_fuzz::PackedEnvelope::sender_kid()` returns the envelope's bound
  `skid`, and `signer_kid()` a signed envelope's signature `kid`, for building
  the `SenderKey` / `SignerKey` that `affinidi-messaging-didcomm` 0.15.9's
  `unpack_bound` / `decrypt_bound` take. Additive; the struct is unchanged.

## [0.8.5] - 2026-09-12

document the did:webvh host policy

- Documentation only. A DID minted with `MockDidWebServer::webvh_authority`
  (`did:webvh:…:localhost%3A<port>`) resolves only through a resolver that
  allows private hosts, because `didwebvh-rs` 0.7 refuses `localhost` by
  default. The module docs now show the `HostPolicy::AllowPrivate` opt-in.

## [0.8.4] - 2026-09-01

dependency refresh

- Bumps `base64` 0.22 → 0.23.
- Bumps `coset` 0.3 → 0.4, alongside `affinidi-mdoc` 0.3. `coset` is internal
  here (no public API names it), but this crate and `affinidi-mdoc` exchange
  COSE values, so they have to compile against one `coset` or the types do not
  match.
- No source or API change; the bumps are declaration-only and the crate
  compiles unmodified against them. Bumped workspace-wide in the same
  change so no two versions of these crates are compiled side by side.

## [0.8.2] - 2026-07-31

Moves to **curve25519-dalek 5** (`ed25519-dalek` 2 -> 3, `x25519-dalek` 2 -> 3),
which brings rand_core 0.10 and signature 3 with it. rand 0.10 renamed `OsRng`
to `SysRng` *and* made it fallible (`TryRng<Error = SysError>`), so it no longer
satisfies dalek's `CryptoRng` bound; key generation moves to `rand::rng()`.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk` pins this crate through
`[patch.crates-io]`, and a minor bump would break the redirect and pull a second
copy from crates.io.

## Changelog history

## [0.8.1] - 2026-07-19

affinidi-did-common 0.4

- Bumped the `affinidi-did-common` requirement from `"0.3"` to `"0.4"`.
  No functional change to this crate: `Document` gained a typed
  `also_known_as` field, which is additive.

## [0.7.0] - 2026-06-14

documented testing API + cookbook (TI6)

- **Published.** `publish` flipped to `true` — the fixture API stabilised with
  the TI-series and external consumers can now pull this in as a
  `dev-dependency` from crates.io. It remains a `0.x` testing crate (additive
  where possible; breaking changes get a minor bump + a `CHANGELOG` entry).
- **Stability.** The fixture config enums (`did_web::Fault`, `resolver::Outcome`)
  and the error enums (`ScenarioError`, `DeterminismError`, `VectorError`) are
  now `#[non_exhaustive]`, so new variants land additively. Match arms over them
  must carry a `_` wildcard.
- **Docs.** Each module now carries a runnable, CI-compiled (`cargo test --doc`)
  doc example of its happy path (`did_web` was the last one without). A
  copy-paste scenario cookbook spanning these fixtures, the embedded mediator
  (`affinidi-messaging-test-mediator`), and the language-agnostic
  `docker-compose.test.yml` path lives at `docs/testing/cookbook.md`.
- No behaviour change to any fixture.

## [0.6.0] - 2026-06-14

seeded did:peer generation (TI4a)

- `determinism`: deterministic `did:peer` identities. `did_peer_from_seed(seed,
  keys, service)` and the `didcomm_identity_from_seed(seed, service)` convenience
  (Ed25519 verification + X25519 encryption) derive their keys from a caller seed
  so **same seed → same DID, keys, and key ids** across runs — reproducible CI
  failures and golden-file assertions. The assembled DID and default `dm` service
  match `DID::generate_did_peer` byte-for-byte. `seeded_secret(key_type, &seed)`
  exposes the underlying primitive (Ed25519 / X25519 / P256 / Secp256k1).
  TEST-ONLY (seeded keys are predictable; never a production key path).
- TI4's injectable clock follows separately as TI4b (a `Clock` trait threaded
  through the mediator + SDK).

## [0.5.0] - 2026-06-13

mdoc (COSE) + OID4VP present/verify flows (TI5b)

- `mdoc_scenario`: mdoc flows on `CredentialScenario` reusing the shared
  issuer/holder/verifier identities — `issue_mdoc` (MSO signed with the issuer's
  EdDSA COSE key, holder key bound into `deviceKeyInfo`), `present_mdoc` /
  `present_mdoc_with_binding` (selective disclosure, optional device-auth holder
  binding), and `verify_mdoc` / `verify_mdoc_with_alg` (`verify_issuer_auth` with
  an EdDSA algorithm allowlist + digest checks). `session_transcript()` yields a
  deterministic QR-engagement transcript for binding tests.
- `oid4vp`: OID4VP present/verify flows carrying both eIDAS mandatory formats
  through the authorization request/response envelope —
  `oid4vp_present_sd_jwt` / `oid4vp_verify_sd_jwt` (`vp_token` = SD-JWT compact
  serialization, KB-JWT bound to `client_id`/`nonce`) and `oid4vp_present_mdoc` /
  `oid4vp_verify_mdoc` (`vp_token` = base64url(CBOR) `DeviceResponse` transport).
  Envelope validation runs before the credential is cryptographically verified.
- `Party` gains the COSE accessors `cose_signer` / `cose_verifier` /
  `cose_signer_with_alg` / `device_cose_key`; `ScenarioError` gains `Mdoc` and
  `Oid4vp` variants. Closes the credentials/protocols e2e gap for both eIDAS
  formats (TI5 acceptance criteria).

## [0.4.0] - 2026-06-13

shared test-vector layout + loader (TI7)

- `vectors`: a documented `tests/vectors/<source>/…` convention plus a loader
  (`load_json`, `load_str`, `load_json_dir`, `vectors_root`) so interop vectors
  drop in without bespoke loader code. `affinidi-bbs` migrated onto it as the
  reference. Supports the BBS-signing KAT and JOSE-crypto vector work.

## [0.3.0] - 2026-06-13

CredentialScenario sd-jwt-vc fixture (TI5a)

- `credential_scenario`: `CredentialScenario` stands up deterministic
  issuer/holder/verifier `did:key` identities, an in-memory `BitstringStatusList`,
  and a `StaticResolver` pre-populated with their DID documents. Helpers cover the
  SD-JWT VC `issue → present → verify` round trip plus the W4/W5 negatives
  (status-list revocation, holder-binding failure, disallowed `alg`). Ships
  `Ed25519Signer` / `Ed25519Verifier` (the SD-JWT crate provides only an HMAC
  test signer); the verifier enforces an algorithm allowlist before the signature.

## [0.2.0] - 2026-06-13

did:web/webvh mock server + StaticResolver (TI2)

- `did_web::MockDidWebServer`: an in-process HTTP origin (ephemeral `127.0.0.1`
  port) serving `did.json` / `did.jsonl` (+ witness) with fault injection
  (`Delay`, `Hang`, `Status`, `Garbage`, `Oversize`) and per-path request
  counts. `webvh_authority()` yields `localhost%3A<port>` for minting
  `did:webvh` DIDs that resolve over HTTP.
- `resolver::StaticResolver`: a deterministic, fault-injecting `AsyncResolver`
  with per-DID outcomes (`Resolves`, `Fails`, `NotHandled`, `Delays`, `Hangs`)
  and a recorded call log for cache-stampede / dedup assertions.
- Unblocks the W1/W2/W3 cache-server/SDK hardening regression tests.

## [0.1.0] - 2026-06-13

scaffold (TI0)

- New `affinidi-tdk-test-support` crate: the shared home for cross-cutting,
  in-process integration-test fixtures across the TDK workspace, complementing
  the mediator-specific `affinidi-messaging-test-mediator`.
- Scaffold only — `publish = false`, no fixtures yet. Establishes the crate, its
  workspace membership, and CI coverage so each TI-series harness lands as a
  thin, self-contained PR. First fixture (the did:web mock server) arrives in
  TI2.
