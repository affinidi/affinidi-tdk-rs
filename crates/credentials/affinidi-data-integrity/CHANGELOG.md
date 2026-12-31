# Affinidi Data Integrity Changelog

## [0.11.2] - 2026-12-31

A maximum length for `proofValue` in base58

- **Changed: a `proofValue` in base58btc may have at most 16,384 characters.** A
  longer one is refused with `MalformedProof`, or `Conformance` from
  `verify_conformance`. The longest signature a suite makes, SLH-DSA-SHA2-128s, is
  about 10,730 characters. In base58flickr, base36 or base10, which no suite
  writes, at most 1,024. The other bases, base64url among them, have no limit.
- **Added: `document_proofs` and `MAX_DOCUMENT_PROOFS`.** The function reads the
  `proof` member of a document, one proof or an array, and refuses an array of
  more than 8. `verify_multi` takes any number, as before.

## [0.11.1] - 2026-12-14

`DidKeyResolver` checks the did:key fragment (w3c-ccg/did-key-spec#78)

- **Changed (behaviour): `resolve_did_key` / `DidKeyResolver` check the
  verification method's fragment** against the key type: the multibase value
  for a classical key, `vm` for ML-DSA and SLH-DSA. It used to drop the
  fragment unchecked, so a proof naming `did:key:z6Mk…#anything` verified here
  and failed at other verifiers. For ML-DSA and SLH-DSA the old
  `#<multibase>` fragment is still accepted as a deprecated alias, so proofs
  signed before this release keep verifying. A bare DID is still accepted.
- **Changed (behaviour): a base58btc (`z`) ML-DSA or SLH-DSA did:key is
  refused**; the spec requires the `u` header for those key types.
- Examples and tests sign ML-DSA with `did:key:u…#vm` via
  `affinidi_encoding::did_key::vm_id`.
- Requires affinidi-encoding 0.2.4.

## [0.11.0] - 2026-12-13

No `chrono` type in the public API (Part of the coordinated removal of `chrono` (unmaintained, RUSTSEC-2026-0543) from the Affinidi public APIs (#1176): instants are `std::time::SystemTime`, spans `std::time::Duration`, and RFC 3339 text goes through `affinidi-time`).

- **Breaking:** `SignOptions::created` / `expires` and `with_created` / `with_expires` take `std::time::SystemTime` (was `chrono::DateTime<Utc>`).
- **Breaking:** `VerifyOptions::clock_skew` / `expiry_clock_skew` and `with_clock_skew` / `with_expiry_clock_skew` are `std::time::Duration` (was `chrono::TimeDelta`); `VerifyOptions::verification_time` and `with_verification_time` are `SystemTime`. A `Duration` cannot be negative, so the "negative skew is treated as zero" rule is gone with the type.
- **Breaking:** `DEFAULT_CLOCK_SKEW` is a `Duration` (still 60 seconds); `verify_conformance_with_skew` takes a `Duration`.
- **Wire format unchanged.** `created` and `expires` are still written as RFC 3339 in whole seconds with `Z` (`2026-01-01T00:00:00Z`); the W3C and fixture vectors verify byte for byte. `created` / `expires` read from a proof are still checked with the same strict `xsd:dateTimeStamp` parser, now computing the instant without a date library.
- The current time comes from `affinidi_time::now()`, which also works on `wasm32-unknown-unknown`.
- `chrono` is no longer a dependency.

## [0.10.2] - 2026-12-11

`mldsa44-jcs-2024` and `mldsa44-rdfc-2024` sign `proofValue` as base64url (`u`), per W3C Quantum-Resistant Cryptosuites v1.0; `z` proofs already issued still verify

- **Behaviour change (interop fix): the ML-DSA-44 suites sign base64url-no-pad
  (`u…`) instead of base58btc (`z…`).** W3C Quantum-Resistant Cryptosuites
  v1.0 encodes every suite's `proofValue` "using the base-64-url-nopad header
  and alphabet" (§ DataIntegrityProof), and its
  `signed-mldsa44-jcs-2024.json` vector does. Verifiers that follow the
  specification and check the header refused this crate's ML-DSA-44 proofs;
  `trust-tasks-proof` accepted only `z` for them. The signature bytes are
  unchanged: only the multibase encoding of `proofValue` differs, and the
  proof is about 80 bytes shorter.
- **Verification still accepts both.** `proofValue` is decoded by its
  multibase header, whatever the suite, so a `z` `mldsa44-*` proof signed by
  0.10.1 or earlier keeps verifying (tested against fixtures 0.10.1 signed,
  kept in `tests/fixtures/legacy-base58btc/`).
- A verifier that pins `z` for `mldsa44-*` refuses proofs from this version:
  accept `u` there, as `trust-tasks-proof` is being changed to (it keeps
  accepting `z`).
- Unchanged: `mldsa65-*` (already `u`) and the TDK-defined
  `mldsa87-jcs-2024` (still `z`).

## [0.10.1] - 2026-12-11

`mldsa65-jcs-2024` and `mldsa65-rdfc-2024`, per W3C Quantum-Resistant Cryptosuites v1.0, and `mldsa87-jcs-2024`; the hash and `proofValue` encoding are per-suite properties

- **Added: `CryptoSuite::{MlDsa65Jcs2024, MlDsa65Rdfc2024}`** (feature
  `ml-dsa`). Both hash with SHA-384 (RDFC-1.0 too), encode `proofValue` as
  multibase base64url (`u…`), and take only ML-DSA-65 keys; the JCS suite
  carries the document's `@context` in the proof (the spec's `hoistContext`).
  Verified against the specification's test vectors.
- **Behaviour change: an ML-DSA-65 key now signs.** `default_for_key_type`
  gives it `mldsa65-jcs-2024`, where it used to be refused with
  `UnsupportedCryptoSuite`.
- **New: `CryptoSuite::MlDsa87Jcs2024`** (`"mldsa87-jcs-2024"`, `ml-dsa` feature):
  ML-DSA-87 over JCS, hashing with SHA-512 per W3C Quantum-Resistant
  Cryptosuites Table 3 (category 5). Experimental and **not defined by the W3C
  Quantum-Resistant Cryptosuites draft**, which defines ML-DSA-44 and ML-DSA-65
  suites and comments its ML-DSA-87 rows out; the name follows the draft's
  pattern but is not in it.
  `proofValue` is base58btc (`z`) like the other suites here.
- **Behaviour change:** an ML-DSA-87 key with no suite chosen now signs with
  `mldsa87-jcs-2024`; it used to be refused with `UnsupportedCryptoSuite`.
  `CryptoSuite::default_for_key_type(KeyType::MlDsa87)` returns it.
- **Fixed: an RDFC proof without its own `@context` is canonicalized under
  the document's**, as VC Data Integrity specifies, so such proofs from other
  implementations verify. Proofs this crate signs carry `@context` and are
  unaffected.
- **Added: `suite_ops::{HashAlgorithm, ProofValueEncoding}`**,
  `CryptoSuite::hash_algorithm` and the `CryptoSuiteOps` methods
  `hash_algorithm`, `proof_value_encoding` and `hoists_context`, with defaults
  (SHA-256, base58btc, no hoisting) that keep every existing suite's output
  byte-identical. Verification still accepts any multibase prefix.
- **Signer contract:** `Signer::sign` receives `H(proofConfig) || H(doc)` with
  the suite's hash — still 64 bytes for every existing suite, 96 for the
  `mldsa65-*` suites (SHA-384) and 128 for `mldsa87-jcs-2024` (SHA-512). A
  remote signer that assumed 64 bytes must accept the others;
  `prepare_sign_input` returns the right bytes.
- **Behaviour change:** `prepare_sign_input` returns
  `DataIntegrityError::MalformedProof` when its `cryptosuite` argument differs
  from `proof_config.cryptosuite`. It used to hash under the argument and
  return bytes whose signature would never verify.
- The "no cryptosuite for this key" error now names the suites compiled in
  for the key type, or says there are none.
- Requires affinidi-rdf-encoding 0.1.13.

## [0.10.0] - 2026-12-02

the legacy, non-interoperable `bbs_2023` module and the deprecated derived-proof verifiers are gone (#1201)

**Breaking (R3.6).** Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- **Removed: the `bbs_2023` module** (`sign_base`, `derive_proof`, `verify_proof`, `compute_bbs_header`,
  `sign_vc_base`, `derive_vc`, `verify_vc_derived`), deprecated since 0.7.3. Its statement encoding was
  affinidi-internal and not interoperable with other vc-di-bbs implementations. Use `bbs_2023_transform`
  (W3C vc-di-bbs, RDFC-1.0), which is unchanged behind the same `bbs-2023` feature.
- **Removed: `bbs_2023_transform::{verify_derived_proof, verify_pseudonym_derived_proof}`**, deprecated since
  0.8.5 because they cannot check the presentation header. Use `verify_derived_proof_with` /
  `verify_pseudonym_derived_proof_with` (`DerivedProofVerifyOptions::default()` is what the removed wrappers did).
- Removed the unused `affinidi-did-common` dependency (#1203).

- Moves to the new generation of its affinidi dependencies (affinidi-secrets-resolver's `Secret` and affinidi-crypto's `KeyType` are in this crate's public API).

## [0.9.2] - 2026-11-19

Takes affinidi-bbs 0.5 for the `bbs-2023` feature. No API or behaviour change.

- `affinidi-bbs` 0.4 -> 0.5 (bls12_381_plus 0.10, sha2 0.11, #1161). No
  affinidi-bbs type appears in this crate's public API, so this is a patch.

## [0.9.1] - 2026-11-18

serde_json_canonicalizer 0.3 -> 0.4 (#1160). No API change.

- The JCS canonicalizer now refuses a document that serialises an object with
  a duplicate key, returning `DataIntegrityError::Canonicalization` where 0.3
  silently kept one of the values. RFC 8785 requires I-JSON input, so such a
  document never had a well-defined signature. A `serde_json::Value` cannot
  hold a duplicate key; only a typed document whose `#[serde(flatten)]`
  fields collide can reach this. Canonical output for every other input is
  byte-identical.
- serde_json_canonicalizer 0.3.2 leaves Cargo.lock; the workspace now has one
  canonicalizer version.

## [0.9.0] - 2026-11-17

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-secrets-resolver's `Secret` and affinidi-crypto's `KeyType` appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

- No source change: the APIs `trust-tasks-proof` 0.40.2 uses
  (`DataIntegrityProof`, `signer::Signer`, `VerificationMethodResolver`,
  `DidKeyResolver`, `crypto_suites::CryptoSuite`, `DataIntegrityError`,
  `ResolvedKey`, `SignOptions`) are unchanged, and it accepts this version.

## [0.8.11] - 2026-11-15

verify through affinidi-crypto 0.3.4's uniform verify results (#1143)

- `ecdsa-jcs-2019` verifies with `affinidi_crypto::p256::verify_signature`
  instead of the deprecated `p256::verify`; results are unchanged.
- **Behaviour change (R3.6):** ML-DSA and SLH-DSA suites now tell a malformed
  signature or key (`SignatureFailure::Malformed`) from one that does not
  verify (`SignatureFailure::Invalid`); every failure used to be `Invalid`.
  The error is still `DataIntegrityError::InvalidSignature` for the same
  inputs.
- Requires affinidi-crypto 0.3.4.

## [0.8.10] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Now inherits the workspace lints (`[lints] workspace = true`, #1064):
  `unsafe_code` is denied and the workspace clippy lints apply.
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-crypto` 0.3
  -> 0.3.2, `affinidi-did-common` 0.4.7 -> 0.4.8.

## [0.8.9] - 2026-11-15

`verify_multi` hashes the document once

Performance only; results and errors are unchanged (#1055).

- `multi::verify_multi` canonicalizes and hashes the document once per
  canonicalization kind (JCS, RDFC) and reuses that hash for every proof; it
  used to re-serialize and re-hash it per proof — a full JSON-LD expansion
  and RDFC-1.0 run per proof for RDFC suites. Only each proof's own config is
  hashed per proof. A document that fails to canonicalize fails every proof
  with the same error as before.
- Picks up `affinidi-rdf-encoding` 0.1.10's context caching (RDFC sign and
  verify are faster; `verify/eddsa-rdfc-2022` ~213 → ~182 µs on the bench).

## [0.8.8] - 2026-11-15

did:key decoding goes through affinidi-encoding

- **Changed (#1056):** `resolve_did_key` / `DidKeyResolver` decode with
  `affinidi_encoding::did_key::decode` instead of their own codec/length
  table. Same key types and lengths, same error variants
  (`InvalidPublicKey` for a wrong length or unsupported codec, `Resolver`
  for bad framing). **Behaviour change (R3.6):** only base58btc (`z`)
  did:key identifiers are accepted, as the did:key method requires; another
  multibase used to be decoded.
- **Dependencies:** adds `affinidi-encoding` 0.1.7.


## [0.8.7] - 2026-11-13

affinidi-crypto 0.3

- **Changed:** requires `affinidi-crypto` 0.3. No code change. `KeyType`
  (in `ResolvedKey` and the errors) now refers to `affinidi-crypto` 0.3; a
  caller that builds a `ResolvedKey` from its own `affinidi-crypto` needs 0.3.
  Released as a patch, per ADR 0003, because `didwebvh-rs` and
  `trust-tasks-proof` pin this crate at `0.8`.
## [0.8.6] - 2026-11-13

errors name the right suite and key; no document contents in debug logs

**Behaviour change (R3.6)** in error values only; what signs and verifies is
unchanged:

- `eddsa-rdfc-2022` verification errors (`InvalidSignature`) now carry
  `suite: EddsaRdfc2022`. Both EdDSA suites reported `EddsaJcs2022`.
- Signing with a `Secret` whose Ed25519 private key is not 32 bytes returns
  `DataIntegrityError::Signing` (message: "Ed25519 private key must be
  exactly 32 bytes, got N"). It returned `InvalidPublicKey`.
- JCS signing logs the lengths of the canonical document and proof options
  at `debug`, not their contents, so credential claims do not reach logs.

Docs:

- `DidKeyResolver` lists the multicodecs it accepts; X25519, listed before,
  was always refused. `resolve_did_key` says that it reads the key from the
  DID and does not compare the `#fragment` with it.
- `DataIntegrityError::ProofExpired` names `expiry_clock_skew` (zero by
  default) as its tolerance, not `clock_skew`.
- The install snippet shows `0.8`, the crate docs no longer promise sibling
  `-jose` / `-cose` crates, and `Canonicalization::Rdfc` is called RDFC-1.0.

## [0.8.5] - 2026-11-13

`bbs-2023` verifiers take options: presentation header and proof shape checked

The `bbs-2023` derived-proof verifiers had no way to be told which
presentation header the verifier expects, and it could not be read back
from outside the crate either. A derived proof made for one verifier's
header therefore verified for any other. They also did not check the proof's
`type`, `cryptosuite`, `verificationMethod` or `proofPurpose`, and they took
no `VerifyOptions`.

- New `bbs_2023_transform::verify_derived_proof_with(reveal, pk, &options)`
  and `verify_pseudonym_derived_proof_with(reveal, pk, verifier_id, &options)`
  take a new `#[non_exhaustive]` `DerivedProofVerifyOptions`:
  - `expected_presentation_header`
    (`with_expected_presentation_header`): when set, the header in the
    derived proof must equal it, or the proof is refused with
    `Conformance` before any BBS work. The comparison time depends only on
    the lengths.
  - `verify: VerifyOptions` (`with_verify_options`): verification time and
    skews for `created` / `expires`, `expected_domain`,
    `expected_challenge`, `allowed_suites`, and `expected_context`, which is
    compared with the reveal document's `@context`. Same errors as
    `DataIntegrityProof::verify`.
- **Proof shape (both new and old entry points).** `type` must be
  `DataIntegrityProof` and `cryptosuite` `bbs-2023` (`Conformance`).
  `verificationMethod` and `proofPurpose` must be non-empty strings
  (`MalformedProof`).
- `verify_derived_proof` and `verify_pseudonym_derived_proof` are
  deprecated. They now call the `_with` forms with default options, so they
  still accept any presentation header.

**Behaviour change (R3.6).** Patch bump: the new items are additive and the
deprecated functions keep their signatures. A derived proof with a missing or
wrong `type` / `cryptosuite`, or with no `verificationMethod` or
`proofPurpose`, used to verify and is now refused. Proofs made by this crate
and the W3C vc-di-bbs vectors carry all four members and are not affected.
No in-workspace crate calls these verifiers.

## [0.8.3] - 2026-11-12

`expires`, `domain`, `challenge`, `id` and `previousProof` proof members

**Behaviour change (R3.6).** `DataIntegrityProof` had no field for the
optional proof members VC Data Integrity 1.0 §2.1 defines besides `nonce`,
so serde dropped them on parse. Every cryptosuite hashes the proof
configuration, so a proof whose producer signed any of them failed with
`InvalidSignature`, and a verifier could not enforce `expires`. They are now
modelled the same way `nonce` was (#802).

- New `DataIntegrityProof` fields `id`, `expires`, `domain`, `challenge`,
  `previous_proof`, omitted from JSON when `None`. `domain` and
  `previousProof` may be a string or a list of strings (new
  `#[non_exhaustive]` type `StringOrList`) and serialize in the shape they
  were given. They are kept through parse, JCS and RDFC canonicalization,
  and verify, for every suite.
- **Expiry.** Verification refuses a proof once its `expires` is reached
  with the new error `DataIntegrityError::ProofExpired`. The bound is
  inclusive (`now >= expires` is expired) and has its own tolerance,
  `VerifyOptions::expiry_clock_skew`, which defaults to **zero**; the 60s
  `clock_skew` still applies only to a future `created`.
- **Strict timestamps.** `created` and `expires` must be
  `xsd:dateTimeStamp`s (`YYYY-MM-DDThh:mm:ss[.f]` then `Z` or `±hh:mm`):
  uppercase `T`/`Z`, month, day-of-month, hour (0-23), minute and second
  (0-59) and offset (at most 14:00) range-checked. Anything else is refused
  with `MalformedProof` (a malformed `created` was `Conformance` before, and
  lenient parsing accepted forms such as a space separator or lowercase
  `t`). `expires` earlier than `created` is refused at sign and at verify.
- **Absolute IRIs.** `id` and each `previousProof` entry must be absolute
  IRIs, at sign and at verify (`MalformedProof`). JSON-LD processors
  disagree about relative IRIs there (some drop them, some refuse them,
  `affinidi-rdf-encoding` keeps them), so an RDFC hash over one could differ
  between implementations without an error.
- `previousProof` is signed and hashed only; this release does not check
  that the named proofs exist or verify (no proof-chain verification).
- These checks apply to `verify`, `verify_with_public_key`, `verify_multi`,
  `verify_conformance`, and the `bbs-2023` `verify_derived_proof` /
  `verify_pseudonym_derived_proof`. `verify_conformance` and the `bbs-2023`
  verifiers take no `VerifyOptions`: they use the current time and the
  default skews, and do not check `domain` / `challenge`.
- `VerifyOptions::with_verification_time` checks `created` and `expires`
  against a fixed instant instead of the current time;
  `with_expiry_clock_skew` sets the tolerance after `expires`.
- `VerifyOptions::with_expected_domain` / `with_expected_challenge`: when
  set, the proof's `domain` must be or include the value, and its
  `challenge` must equal it. Off by default.
- `SignOptions::with_expires`, `with_domain`, `with_challenge`,
  `with_nonce`, `with_id`, `with_previous_proof` set the members on signed
  proofs. Proofs signed without them are byte-for-byte unchanged.

All of the touched public types were already `#[non_exhaustive]`, so the new
fields and error variant are additive. What changes for callers:

- A proof whose `expires` has been reached, or is malformed or earlier than
  `created`, no longer verifies. Such proofs could only verify before if
  `expires` was added after signing.
- A proof whose `created` is not a strict `xsd:dateTimeStamp` no longer
  verifies, and the error is `MalformedProof` rather than `Conformance`.
- A proof that carries `id`, `domain`, `challenge` or `previousProof` now
  verifies if it is otherwise valid, where it was refused as
  `InvalidSignature`, unless `id` / `previousProof` is not an absolute IRI.
  `domain` and `challenge` are not checked unless the verifier asks for
  them.
- A proof whose `domain` or `previousProof` is neither a string nor a list
  of strings no longer parses.
- The `bbs-2023` derived-proof verifiers now also refuse a `created` more
  than 60s in the future.

## [0.8.2] - 2026-11-12

RDFC suites expand JSON-LD in safe mode

**Behaviour change (R3.6).** The RDFC cryptosuites (`eddsa-rdfc-2022`,
`mldsa44-rdfc-2024`, `slhdsa128-rdfc-2024`) now expand both the document and
the proof configuration in JSON-LD safe mode, in `DataIntegrityProof::sign`,
`verify`, `verify_with_public_key`, `verify_multi` and `prepare_sign_input`.
A property or `@type` that the active `@context` does not define now fails
with `DataIntegrityError::Canonicalization` instead of being left out of the
canonical dataset.

VC Data Integrity 1.0 §2.4.3 (Securing Data Losslessly) requires this:
implementations that use JSON-LD processing "MUST throw an error ... when data
is dropped by a JSON-LD processor, such as when an undefined term is detected
in an input document". Before this release such a term was dropped from the
hashed dataset but stayed in the JSON, so a signed document could carry it,
with any value, and still verify. `bbs-2023` has expanded documents in safe
mode since 0.7.5 (#381); this brings the generic RDFC path in line. JCS suites
are unaffected: they hash the whole JSON.

What now fails, on sign and on verify:

- A document with a property its `@context` does not define, for example
  `credentialSubject.memberLevel` under `https://www.w3.org/ns/credentials/v2`
  alone. Define the term in a context (or an `@vocab`) the document lists.
- A proof configuration whose terms the context does not define. Under
  `https://www.w3.org/2018/credentials/v1` alone, `created`, `cryptosuite` and
  `DataIntegrityProof` are undefined; add
  `https://w3id.org/security/data-integrity/v2` to the document's `@context`.
- An RDFC document with no `@context` at all.

Proofs over such documents that verified with 0.8.1 or earlier are now
rejected; the dropped content was never covered by their signature. Documents
whose terms are all defined hash to the same bytes as before, so their
existing proofs still verify (the W3C vc-di-eddsa B.1 vector is unchanged).

## [0.8.1] - 2026-11-09

`RequireThreshold` counts distinct signers (security

**Security fix; behaviour change.** `verify_multi` with
`VerifyPolicy::RequireThreshold(t)` counted valid proof *entries*, not
distinct signers. One signer could satisfy a t-of-N quorum alone by
repeating its proof `t` times, either as identical copies or as separate
signatures with the same key (for example with different `created`
values). No signature was forged and the signed content could not change,
but the independent approvals the threshold exists to require were not
enforced.

`RequireThreshold` now counts each distinct resolved public key once. It
compares the resolved key bytes rather than `verificationMethod` strings,
so one key named under two URIs also counts once. `RequireAll`,
`RequireAny` and `RequireThreshold(0)` are unchanged.

- New field `MultiVerifyResult::distinct_signers`: the count the
  threshold is compared against. `passed` still lists every passing
  proof, duplicates included, for the audit trail.
- A distinct key is not a distinct party. A controller holding several
  keys counts once per key. For a witness quorum, verify against a fixed
  list of the witnesses' keys and require each one at most once.

Documents previously accepted with fewer distinct signers than the
threshold are now rejected. That is the intended fix, but callers that
relied on the old counting should check their inputs.

**Workaround on 0.8.0 or earlier:** before trusting `policy_satisfied`,
count the distinct signing keys among `MultiVerifyResult::passed` and
compare that count with the threshold.

## [0.8.0] - 2026-10-01

`affinidi-bbs` 0.4, versioned correctly

**Breaking.** The same code as 0.7.14, released under the version it needed.
`affinidi-bbs` is a public dependency here. `bbs_2023_transform::{
create_base_proof_value, sign_base_document, create_pseudonym_base_proof_value,
create_derived_proof, create_pseudonym_derived_proof, verify_derived_proof,
verify_pseudonym_derived_proof}` and `bbs_2023::{sign_base, derive_proof,
verify_proof, sign_vc_base, derive_vc, verify_vc_derived}` take or return
`affinidi_bbs::{PublicKey, SecretKey, Signature, Proof}`, so moving
`affinidi-bbs` from 0.3 to 0.4 changes their types. Callers move to
`affinidi-bbs` 0.4 alongside this release. No behaviour change.

## [0.7.14] - 2026-10-01

`affinidi-bbs` 0.4 (**mis-versioned: breaking, use 0.8.0**

Moved to `affinidi-bbs` 0.4 (`bls12_381_plus` 0.9). Released as a patch on
the claim that no BBS type is in this crate's public API, and that claim was
wrong: see 0.8.0. Code using `affinidi-data-integrity ^0.7` with
`affinidi-bbs` 0.3 fails to compile against 0.7.14 (`expected
affinidi_bbs::types::PublicKey, found affinidi_bbs::PublicKey`). Pin
`=0.7.13` to stay on `affinidi-bbs` 0.3, or move to 0.8.0 and
`affinidi-bbs` 0.4.

## [0.7.13] - 2026-09-18

the post-quantum tests never ran

`cargo test -p affinidi-data-integrity` did not compile the ML-DSA tests, and
had not since they were written. `default = []`, so `ml-dsa` is off and
`Secret::generate_ml_dsa_44` does not exist.

Under a workspace-wide build it was worse than a compile error: something else in
the graph unified `affinidi-secrets-resolver/ml-dsa` on, so the key type existed
while **this** crate's `ml-dsa` — which gates `default_for_key_type`'s ML-DSA-44
arm — stayed off. `ml_dsa_44_still_signs` then failed against a library behaving
correctly for how it had been built.

Two things that hid inside it:

- `an_ml_dsa_65_key_is_refused_by_naming_the_missing_suite` **passed for the
  wrong reason**. With the -44 arm cfg'd out, ML-DSA-44 had no suite either, so
  the test proved nothing about the -44/-65 distinction it exists to draw.
- `--lib` ran **51** tests; it now runs **61**. Ten ML-DSA unit tests were never
  executing in the configuration everyone runs.

Fixed with a dev-dependency on this crate itself enabling `ml-dsa`, so
test/bench/example builds always have it. No change to what the crate ships —
dev-dependencies do not reach the published manifest, and the published source
is byte-identical to 0.7.12.

`required-features = ["ml-dsa"]` on the test target was the other candidate and
is not enough alone: CI runs the default feature set, so the test would *skip*,
turning a visible failure into a test nobody executes.

## [0.7.12] - 2026-09-17

a key with no cryptosuite is refused by name

**Fixes a refusal that named an algorithm the caller never chose.**

Signing with an ML-DSA-65 or ML-DSA-87 key reported:

    KeyTypeMismatch { expected: Ed25519, actual: MlDsa65, suite: EddsaJcs2022 }

The caller never asked for an Ed25519 suite. `Signer::cryptosuite()`'s default is
`default_for_key_type(..).unwrap_or(EddsaJcs2022)`, so a key type with no suite
compiled in arrives carrying an Ed25519 suite the library invented — and the
validation then blamed the caller for it, naming an algorithm that appears
nowhere in their configuration.

The real fact is that **no Data Integrity cryptosuite exists for ML-DSA-65 or
-87**: W3C Quantum-Resistant Cryptosuites v1.0 defines suites for ML-DSA-44 only.
That is a property of the standard, not a defect to work around, and the refusal
now says so — including that the key remains usable for other signing, just not
for a Data Integrity proof.

Worth noting this was never a *silent* fallback: no proof was ever emitted
claiming the wrong suite, because `validate_key_type` catches it. The defect was
entirely in what the error said.

A caller who explicitly passes a suite and hands it an incompatible key still
gets `KeyTypeMismatch` — that diagnosis is correct for that case, and a test
pins it so this fix cannot swallow it.

**Semver note.** A patch, deliberately. `didwebvh-rs` requires `^0.7.7` and
`vta-sdk` requires `^0.7`, both from the registry where they cannot be edited, so
a minor bump would stop those requirements resolving to this copy and put two
`affinidi-data-integrity` versions in the graph — the trap
`affinidi-messaging-core` 0.1.8 documents. The behaviour change is confined to
which error variant is returned in a case that previously produced a misleading
one.

### Verify proofs that carry a `nonce`

**Fixes rejection of valid proofs from any producer that sets `nonce`.**

`DataIntegrityProof` had no `nonce` field, so serde dropped a producer's `nonce`
on deserialize. `verify` then re-hashed the proof configuration without it — but
every cryptosuite hashes the proof configuration, and the producer signed one
that included it. The two sides hashed different bytes, and a valid proof failed
as `signature invalid`.

`nonce` is a proof property defined by VC Data Integrity §2.1, so this was not
one unusual producer: `affinidi-ssi-dart` sets it on every proof it emits, which
meant no Dart-signed proof could be verified here at all. It went unnoticed
because this crate's own signer never sets `nonce`, so every self-produced proof
round-tripped cleanly.

`nonce` is now preserved and, through the `..proof.clone()` that builds the
verification config, included in the hash — so it is bound by the signature, not
merely tolerated. `tests/interop_verify.rs` pins that against a proof signed by
`affinidi-ssi-dart`: it fails on the previous code with `signature invalid`, and
also asserts that an altered or stripped `nonce` is rejected.

No change to signed output: this crate's signer still sets `nonce: None`, and
`skip_serializing_if` keeps it absent, so `tests/fixtures.rs` passes byte for
byte. Not a breaking change — `DataIntegrityProof` is `#[non_exhaustive]`, so no
downstream crate can have been constructing it with a struct literal.

**Deliberately not added:** `expires`, `challenge` and `domain` are dropped the
same way, but unlike `nonce` each carries verification semantics — expiry, and a
match against an expected challenge or domain — and `VerifyOptions` has no way
to express the latter today. Proofs carrying them currently fail by accident.
Adding the fields without enforcing them would turn that accidental rejection
into acceptance: an expired proof would verify, and a proof bound to one
challenge or domain would verify against any. They need their semantics
implemented alongside, not before.

## [0.7.11] - 2026-09-07

`sha2` 0.11, `hmac` 0.13

No behaviour change and no public API change: these are private dependencies
here, which is what lets each crate move on its own schedule. Verified by
`cargo tree`/grep that no RustCrypto type appears in a public signature anywhere
in the workspace.

One-line change: `new_from_slice` moved from the `Mac` trait to `KeyInit`.
92 tests green.

## [0.7.10] - 2026-08-16

Adds the **`ecdsa-jcs-2019`** cryptosuite — ES256 (P-256) signatures over
JCS-canonicalized documents, per [W3C vc-di-ecdsa](https://www.w3.org/TR/vc-di-ecdsa/).

Until now every Data Integrity suite here was EdDSA, BBS or post-quantum, so a
P-256 key could not sign a proof at all. That blocks any holder binding that is
key-shaped rather than DID-shaped — an ISO 18013-5 mdoc binds to a P-256 device
key, so a consent receipt naming that key as its data subject was unsignable.

`KeyType::P256` now has a default suite, and the local `Signer for Secret` impl
gained a P-256 arm routing through `affinidi_crypto::p256::sign` — the same way
the ML-DSA and SLH-DSA suites route, so no new dependency.

**P-256 only, deliberately.** The spec also defines P-384, paired with SHA-384,
while this pipeline hashes with SHA-256 unconditionally (`prepare_sign_input`
concatenates two SHA-256 digests). Accepting a P-384 key would emit proofs no
conformant verifier reproduces, so `compatible_key_types` is narrower than the
spec's and a test pins that, to stop a later "completeness" patch widening it
back without moving the pipeline first.

Note that ECDSA hashes its input as part of signing, so ES256 applies SHA-256
over the pipeline's 64-byte `proof_hash || doc_hash` — where Ed25519 signs those
bytes directly. Both match their respective specs; the asymmetry is not a bug.

One existing test changed meaning rather than breaking: `test_sign_bad_key`
asserted that a particular key could not sign, but that key is **P-256** and the
failure was only ever "no suite compiled in for this key type". It is now
`test_sign_p256_key_now_produces_an_ecdsa_jcs_2019_proof`, and a new
`test_sign_rejects_a_key_type_with_no_suite` (secp256k1) covers the case the old
name was really standing in for.

Both negative behaviours were mutation-checked: making `verify` accept any
signature fails the tampered-document test, and widening the key list to P-384
fails the exclusion test.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md)
point 3 — additive (a new enum variant on a `#[non_exhaustive]` enum, a new ZST
impl, one signer arm), and a minor bump would break the `[patch.crates-io]`
redirects.

## [0.7.9] - 2026-07-31

The Ed25519 signing path takes the signature through the inherent
`Signature::to_bytes()` rather than the `SignatureEncoding` trait, which needs
`alloc` and does not resolve under every feature unification.

Moves to **curve25519-dalek 5** (`ed25519-dalek` 2 -> 3, `x25519-dalek` 2 -> 3),
which brings rand_core 0.10 and signature 3 with it. rand 0.10 renamed `OsRng`
to `SysRng` *and* made it fallible (`TryRng<Error = SysError>`), so it no longer
satisfies dalek's `CryptoRng` bound; key generation moves to `rand::rng()`.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk` pins this crate through
`[patch.crates-io]`, and a minor bump would break the redirect and pull a second
copy from crates.io.

## [0.7.8] - 2026-07-27

### Fixed

- **Verification no longer fails on ordinary clock skew.** A proof's
  `created` is stamped by the *signer's* clock and was compared strictly
  (`created > now`) against the *verifier's*, so a signer even
  milliseconds ahead made acceptance a race between clock skew and
  delivery latency: the same signed request was accepted or rejected
  depending on how quickly it arrived, with no way to configure a
  tolerance. Verification now allows a clock-skew window on a future
  `created`, defaulting to 60 seconds (`DEFAULT_CLOCK_SKEW`) — matching
  the leeway conventionally applied to JWT `iat`/`nbf`, past which a
  signer generally fails bearer-token validation anyway. This governs
  only how far *ahead* `created` may be; the library still does not
  reject old proofs, so replay protection remains the surrounding
  protocol's job.

### Added

- `VerifyOptions::with_clock_skew(TimeDelta)` and the `DEFAULT_CLOCK_SKEW`
  constant. Pass `TimeDelta::zero()` for the previous strict behaviour.
- `verify_conformance_with_skew(..)`, the explicit-tolerance form of
  `verify_conformance` (which had the same strict check and now applies
  `DEFAULT_CLOCK_SKEW`).

Note: `VerifyOptions` no longer `#[derive]`s `Default` — it has a manual
impl carrying the non-zero default. Behaviour of `VerifyOptions::new()` /
`::default()` is otherwise unchanged, and the struct remains
`#[non_exhaustive]`, so the added field is not a breaking change.

## [0.7.7] - 2026-07-19

### Changed

- Bumped the `affinidi-did-common` requirement from `"0.3"` to `"0.4"`.
  No functional change to this crate: `Document` gained a typed
  `also_known_as` field, which is additive.

## [0.7.6] - 2026-06-13

Semver wave (W10 — release W11). `DataIntegrityProof` is now `#[non_exhaustive]`
with a `DataIntegrityProof::new(..)` constructor for assembling a proof from
parts (`sign()` remains the primary path; fields stay public for reads). Patch
bump preserves the `didwebvh-rs` `[patch.crates-io]` coupling — see ADR 0003 and
the migration guide.

## [0.7.5] - 2026-06-08

### Fixed

- **`bbs-2023` soundness — forged undisclosed/undefined attribute values
  (issue #381).** A credential holder could change the value of an attribute
  that the credential's `@context` does **not** define (e.g. `memberLevel`
  under the bare `credentials/v2` context), re-derive a fresh disclosure proof,
  and have `verify_derived_proof` accept it. Root cause: JSON-LD expansion
  **silently dropped** unmapped terms, so such an attribute was never part of
  the signed RDF dataset — neither covered by the issuer's signature nor checked
  by the verifier — yet it remained in the JSON envelope that applications read.
  The underlying `affinidi-bbs` primitive was sound; the defect was in the
  document/cryptosuite layer. Fix: every sign / derive / verify path now
  canonicalizes via JSON-LD **safe-mode** expansion
  (`affinidi-rdf-encoding::jsonld::expand_and_to_rdf_safe`), which errors on any
  term not defined by the active `@context`. Consequences:
  - Issuers (`sign_base_document`) **refuse** to sign a credential with an
    undefined claim instead of emitting one with an unprotected attribute.
  - Verifiers (`verify_derived_proof` / `verify_pseudonym_derived_proof`)
    **reject** a reveal document carrying an undefined term.

  Applies to both the basic and pseudonym (`0xd95d08` / `0xd95d09`) suites.
  Credentials whose claims are all defined by their context (e.g. via `@vocab`)
  are unaffected — all W3C `vc-di-bbs` KAT vectors still pass byte-for-byte.

### Changed

- Bump `affinidi-rdf-encoding` to `0.1.5` (adds safe-mode expansion).

## [0.7.4] - 2026-06-07

### Changed

- Bump `affinidi-bbs` to `0.3` (BBS audit hardening: `SecretKey` zeroize-crate
  migration, on-curve non-subgroup G1 regression vector, and a hard error when
  the unimplemented SHAKE-256 ciphersuite is selected). No API change here; the
  `bbs-2023` cryptosuite output is unchanged (all KAT vectors still pass).

## [0.7.3] - 2026-06-07

### Deprecated

- The legacy `bbs_2023` module (an affinidi-internal `pointer`/JCS statement
  encoding) is **deprecated** — it is **not** interoperable with other vc-di-bbs
  implementations (no RDF Dataset Canonicalization). Its public functions now
  carry `#[deprecated]` attributes. Use `bbs_2023_transform` — the
  standards-track, RDF-canonical `bbs-2023` cryptosuite pinned byte-for-byte to
  the official `w3c/vc-di-bbs` vectors (issuer / holder / verifier + per-verifier
  pseudonym). No BBS credentials using the legacy encoding were issued in
  production. The module is retained this release for migration and will be
  removed in a future release.

## [0.7.2] - 2026-06-07

W3C vc-di-bbs **per-verifier pseudonym / holder binding** (`featureOption:
pseudonym`) — the document layer on top of the blind-BBS + pseudonym crypto in
`affinidi-bbs`. Closes the holder-binding work (#353).

### Added (under the `bbs-2023` feature)

- `create_pseudonym_base_proof_value` (issuer) — blind-signs the credential over
  the holder's commitment with `signer_nym_entropy`; serializes the `0xd95d08`
  base `proofValue`. Byte-exact to the W3C `Pseudonym/addSignedSDBase` vector.
- `create_pseudonym_derived_proof` (holder) — a selective-disclosure
  presentation bound to a per-verifier pseudonym derived from the verifier id;
  serializes the `0xd95d09` derived `proofValue`.
- `verify_pseudonym_derived_proof` (verifier) — accepts the W3C reference
  pseudonym derived proof **byte-for-byte**, and rejects a mismatched verifier.

Pseudonyms are stable per verifier (recognise repeat presentations) and
unlinkable across verifiers. Proof-bearing crypto over BLS12-381 — pending the
BBS security audit (#363) before backing real credentials.

## [0.7.1] - 2026-06-07

### Fixed

- Republish requiring `affinidi-crypto 0.2`. 0.7.0 shipped (in #358) before
  `affinidi-crypto 0.2.0` and so pinned `crypto ^0.1`; its requirement was
  later moved to `0.2` without a version bump, leaving the published 0.7.0
  stale. Any downstream on `crypto 0.2` (e.g. `affinidi-tdk`) then resolved
  two `affinidi-crypto` copies (0.1.x + 0.2.0) and failed to build. Patch
  bump to republish with the correct requirement. No code/API change.

## [0.7.0] - 2026-06-06

Standards-interoperable **W3C vc-di-bbs `bbs-2023`** selective disclosure
(behind the `bbs-2023` feature). The new `bbs_2023_transform` module
implements the full cryptosuite — issuer, holder, and verifier — RDF-canonical
and pinned byte-for-byte to the official `w3c/vc-di-bbs` test vectors. See
ADR 0002.

### Added

- `bbs_2023_transform`: `sign_base_document` / `create_base_proof_value`
  (issuer), `create_derived_proof` (holder), `verify_derived_proof` (verifier),
  plus the building blocks (`proof_hash`, `hmac_canonicalize`,
  `canonicalize_and_group`). The base `proofValue` matches the W3C vector
  exactly, and the verifier accepts the reference's derived proof.
- New optional deps `hmac` + `ciborium` under the `bbs-2023` feature.

### Changed / BREAKING

- **BREAKING:** bumped the `affinidi-bbs` dependency to `0.2` — its
  signature/proof wire format is now IETF-compliant (`draft-irtf-cfrg-bbs-signatures`)
  and is **not** compatible with the previous, self-consistent format. No BBS
  credentials had been issued in production.
- Bumped `affinidi-crypto` to `0.2` (P-384/P-521 key agreement +
  `#[non_exhaustive]` key-agreement enums, #357). No API change in this crate
  from that bump.

### Notes

- The earlier `bbs_2023` module (affinidi-internal statement encoding) is
  retained for now; new work should use `bbs_2023_transform`.
- Proof-bearing cryptography over BLS12-381 — pending the BBS security audit
  before backing real credentials. Per-verifier pseudonym / holder binding is
  in progress (the BBS pseudonym proof primitive lands in `affinidi-bbs 0.2`).

## [0.6.0] - 2026-04-18

Follow-up release to 0.5.4 that removes the deprecated 0.5.x migration
surface now that didwebvh-rs 0.5.0 and affinidi-tdk 0.6.x have migrated
to the unified `sign` / `verify_with_public_key` API. No wire-format
changes — existing proofs still verify.

### Breaking removals

- **BREAKING:** Removed deprecated sign methods
  `DataIntegrityProof::sign_jcs_data`, `sign_jcs_data_with_suite`,
  `sign_rdfc_data`, and `sign_rdfc_data_with_suite`. Use
  [`DataIntegrityProof::sign`] with [`SignOptions`] and
  `SignOptions::with_cryptosuite(...)` to select a non-default suite.
- **BREAKING:** Removed deprecated free function
  `verification_proof::verify_data_with_public_key`. Use
  [`DataIntegrityProof::verify_with_public_key`] with [`VerifyOptions`]
  — sync, returns `Result<(), DataIntegrityError>`.
- **BREAKING:** Removed deprecated `DataIntegrityError` variants
  `InputDataError`, `CryptoError`, `SecretsError`, `VerificationError`,
  and `RdfEncodingError`. Match on the structured variants
  (`UnsupportedCryptoSuite`, `InvalidSignature`, `InvalidPublicKey`,
  `Canonicalization`, `MalformedProof`, `Conformance`, `Signing`,
  `Resolver`) instead.

### Internal

- Internal `bbs_2023.rs` uses `DataIntegrityError::signing(e)` for BBS
  sign / proof-gen failures and `InvalidSignature { suite: Bbs2023, ..}`
  for proof-verify failures, clearing the 0.5.4 self-deprecation
  warnings.

## [0.5.4] - 2026-04-18

Large refactor for production-grade ergonomics. Contains multiple
**breaking** API changes that are acceptable under pre-1.0 minor-version
semantics. No wire-format changes, existing proofs still verify.
Version stays at 0.5.x in this release so downstream consumers
(didwebvh-rs 0.4.x, affinidi-tdk 0.6.x on crates.io) can continue to
resolve the workspace until they migrate; a 0.6.x bump is tracked for a
follow-up release once those consumers have updated.

### Post-quantum cryptography (experimental)

- **FEATURE:** `post-quantum` feature flag (off by default), umbrella for
  `ml-dsa` and `slh-dsa` sub-flags. Enables four new cryptosuites from
  W3C `di-quantum-safe` v0.3:
  - `mldsa44-jcs-2024`, `mldsa44-rdfc-2024` (ML-DSA-44 / FIPS 204)
  - `slhdsa128-jcs-2024`, `slhdsa128-rdfc-2024` (SLH-DSA-SHA2-128s / FIPS 205)
- **FEATURE:** NIST ACVP known-answer vectors pin full SHA-256 of expected
  public keys for ML-DSA-{44,65,87}; SLH-DSA-SHA2-128s full KAT.
- **FEATURE:** Official multicodec registry values used throughout
  (ML-DSA-44 priv-seed `0x131a`, etc.).

### Unified sign/verify API

- **BREAKING:** New `DataIntegrityProof::sign(doc, signer, SignOptions)`
  entry point replaces the four-way
  `sign_jcs_data` / `sign_jcs_data_with_suite` / `sign_rdfc_data` /
  `sign_rdfc_data_with_suite` matrix. Canonicalization is derived from
  the cryptosuite; the signer picks the default cryptosuite via the new
  `Signer::cryptosuite()` default method.
- **BREAKING:** New `DataIntegrityProof::verify_with_public_key(doc, pk, VerifyOptions)`
  method — sync, returns `Result<(), DataIntegrityError>`, replaces the
  top-level `verify_data_with_public_key` function.
- **FEATURE:** New `DataIntegrityProof::verify(doc, resolver, VerifyOptions)`
  async method — resolves the verification method via
  `VerificationMethodResolver`. Ships with a no-I/O `DidKeyResolver` for
  `did:key:` URIs.
- **DEPRECATED:** Old `sign_jcs_data*` / `sign_rdfc_data*` methods and
  `verify_data_with_public_key` function, kept as thin wrappers for one
  minor version.

### Options and error types

- **FEATURE:** `SignOptions` and `VerifyOptions` with hand-rolled `with_*`
  builders (no extra deps). Both are `#[non_exhaustive]` — new fields
  ship as additive minor releases.
- **BREAKING:** `DataIntegrityError` gained structured variants:
  `UnsupportedCryptoSuite`, `KeyTypeMismatch`, `InvalidSignature` (+
  `SignatureFailure::{Malformed, Invalid}`), `InvalidPublicKey`,
  `Canonicalization`, `MalformedProof`, `Conformance`, `Signing` (wraps
  arbitrary source errors), `Resolver`. The old string-payload variants
  (`InputDataError`, `CryptoError`, `SecretsError`, `VerificationError`,
  `RdfEncodingError`) are kept as `#[deprecated]`.
- **BREAKING:** `DataIntegrityError`, `CryptoSuite`, and `KeyType` are
  now `#[non_exhaustive]`.

### Extensibility

- **FEATURE:** `CryptoSuiteOps` trait with per-cryptosuite ZST impls in
  `suite_ops.rs`. Adding a new cryptosuite is now one trait impl + one
  enum variant + one match arm (down from ~5 scattered match arms in
  0.5). No runtime registry; static dispatch via `&'static dyn`.
- **FEATURE:** `Canonicalization` enum (`Jcs`, `Rdfc`, `Custom`) for
  future non-JCS/non-RDFC suites.
- **FEATURE:** `CryptoSuite::compatible_key_types()`,
  `CryptoSuite::default_for_key_type(key_type)`, and `Display` impl
  so downstream UI / key-generation flows don't re-match on suite names.

### Multi-proof / hybrid migration

- **FEATURE:** `DataIntegrityProof::sign_multi(doc, &[&dyn Signer], opts)`
  emits one proof per signer, fail-fast on any error. Intended for
  Ed25519 + ML-DSA hybrid signing during PQC migration.
- **FEATURE:** `verify_multi(proofs, doc, resolver, opts, policy)` with
  `VerifyPolicy::{RequireAll, RequireAny, RequireThreshold(n)}`. Returns
  a `MultiVerifyResult` with per-proof outcomes and the policy decision.

### Remote-signer support

- **FEATURE:** `prepare_sign_input(doc, proof_config, suite) -> Vec<u8>`
  returns the exact bytes a remote signer must sign — for KMS/HSM
  integrations that hash out-of-band.
- **FEATURE:** `examples/remote_signer_ed25519.rs` and
  `examples/remote_signer_ml_dsa.rs` — worked examples with a mock
  backend showing the Signer trait implementation pattern.

### Performance

- **FEATURE:** `CachingSigner<S: Signer>` wrapper caches the expanded
  ML-DSA signing key. Benchmarks show ~33% sign-latency reduction for
  ML-DSA-44 on cached paths (365 µs → 248 µs). No-op for Ed25519 and
  SLH-DSA.
- **FEATURE:** `MlDsaExpandedKey` in `affinidi-crypto` exposes the
  pre-expanded primitive for custom caching strategies.

### Spec conformance and regression testing

- **FEATURE:** `verify_conformance(proof, expected_suite)` checks proof
  shape against the spec (type, cryptosuite, proofPurpose,
  verificationMethod, proofValue decodability, `created` format and
  sanity) — independent of cryptographic verification. Catches
  malformed-but-cryptographically-valid cross-implementation bugs.
- **FEATURE:** `tests/fixtures/` with pinned deterministic proof outputs
  per supported suite. Regression test re-signs with stored inputs and
  asserts byte-for-byte equality. Regenerate with
  `AFFINIDI_DATA_INTEGRITY_REGEN_FIXTURES=1`.

### DID method helpers

- **FEATURE:** `did_vm` module with `VerificationMethodResolver` trait,
  `ResolvedKey` struct, and `DidKeyResolver` (handles `did:key:` with
  no I/O, supporting all enabled multicodec prefixes including ML-DSA
  and SLH-DSA).

### Security hardening

- **FEATURE:** `#[must_use = "ignoring a verification result is a security bug"]`
  on `Signer::sign`, `DataIntegrityProof::verify_with_public_key`, and
  `DataIntegrityProof::verify`.
- **FEATURE:** Zeroize coverage — `ml-dsa` and `slh-dsa` built with
  their `zeroize` features, `Zeroizing<>` wraps for intermediate stack
  copies of private key material.
- **FEATURE:** Panic audit — all `.unwrap()` / `.expect()` outside
  `#[cfg(test)]` are bounded-and-documented or removed.
- **FEATURE:** All signing deterministic across Ed25519, ML-DSA, SLH-DSA.
  Regression tests pin identical outputs for identical inputs.

### Deprecation schedule

Deprecated APIs (`sign_jcs_data`, `sign_jcs_data_with_suite`,
`sign_rdfc_data`, `sign_rdfc_data_with_suite`,
`verify_data_with_public_key`, plus the string-payload
`DataIntegrityError::{InputDataError, CryptoError, SecretsError,
VerificationError, RdfEncodingError}` variants) are kept as
`#[deprecated]` thin wrappers. **Planned removal in 0.6.0**.

### Migration guide

See the README for a 0.5 → 0.6 call-site migration table.

## [0.5.0] - 2026-03-12

- **BREAKING:** Signing methods (`sign_jcs_data`, `sign_rdfc_data`) are now `async`
  and accept `&dyn Signer` instead of `&Secret`
  - Enables pluggable signing backends (KMS, HSM, cloud key management)
  - Existing code using `Secret` continues to work without a wrapper — `Signer`
    is implemented directly for `Secret`
  - Call sites must add `.await` to signing calls
- **FEATURE:** New `signer` module with `Signer` trait for abstracting signing operations
  - Implement `Signer` for custom backends (e.g. AWS KMS, Azure Key Vault, HSM)
  - `key_type()`, `verification_method()`, and `async sign()` methods
- **DEPENDENCY:** Added `async-trait`

## [0.4.1] - 2026-03-02

- **PERFORMANCE:** ~40% faster RDFC sign/verify operations (~330 µs → ~199 µs sign,
  ~343 µs → ~212 µs verify) via optimizations in `affinidi-rdf-encoding`
- **IMPROVEMENT:** Derive `Copy` on `CryptoSuite` enum, eliminating unnecessary clones

## [0.4.0] - 2026-03-02

- **FEATURE:** Added `eddsa-rdfc-2022` cryptosuite support (RDF Dataset Canonicalization)
  - New `sign_rdfc_data()` method for signing JSON-LD documents using RDFC-1.0
  - Verification auto-dispatches based on `proof.cryptosuite` — no caller changes needed
  - Validated against W3C vc-di-eddsa B.1 test vectors
- **BREAKING:** Removed `TryFrom<KeyType> for CryptoSuite` (ambiguous: Ed25519 maps to both suites)
  - Use `CryptoSuite::validate_key_type()` instead
- **DEPENDENCY:** Added `affinidi-rdf-encoding` for JSON-LD expansion and RDFC-1.0 canonicalization

## [0.3.5] - 2026-02-01

- **CHORE:** Updated to latest dependencies

## [0.3.1] - 2025-12-03

- **FEATURE:** New function add `verify_data_with_public_key()` which allows for
  validating a proof where the public bytes are already known and thus a resolution
  of the DID verificationMethod is not required.
  - Use `verifiy_data_with_public_key()` when you already have the public key bytes
    available for verification
  - Use `verify_data()` when you need to resolve the DID Document to get the
    verificationMethod public key bytes

## [0.3.0] - 2025-11-29

- **BREAKING FEATURE:** `verify_data()` now requires the following changes:
  1. DID Resolver implementing `DIDResolver` trait to be passed in
     - This allows for greater flexibility in DID resolution strategies
  2. function is now async due to DID resolution

This change allows for determination of the proof Verification Method from the
DID Document itself.

## [0.2.4] - 2025-11-03

- **MAINTENANCE:** Updated to latest `affinidi-secrets-resolver`
- **CHORE:** Updated to latest dependencies

## [0.2.3] - 2025-10-03

- **MAINTENANCE:** Updated to latest `affinidi-secrets-resolver`

## [0.2.2] - 2025-09-30

- **MAINTENANCE:** Updating crate dependencies

## [0.2.1] - 2025-09-10

- **IMPROVEMENT:** Removed SSI crate to lessen upstream dependencies
- **MAINTENANCE:** Updating crate dependencies

## [0.2.0] - 2025-07-08

- **BREAKING:** API Changed to use generics that implement Serialize/Deserialize
  - Fixes a problem where the JCS library converts a JSON Number to a Fixed Floating
    point number causing it to be represented as `ff*`

## [0.1.4] - 2025-07-05

- **FEATURE:** `sign_jcs_data()` you can now specify a signature `created` attribute
- **TESTING:** Added DataIntegrity Reference Test
- **MAINTENANCE:** Addressing Rust lint warnings
- **MAINTENANCE:** Updating crate dependencies

## [0.1.3] - 2025-06-17

- **FEATURE:** **BREAKING** `GenericDocument` replaced with `SigningDocument` and
  `SignedDocument`
  - `SigningDocument`: Used when signing data
  - `SignedDocument`: Used when verifying data

## [0.1.2] - 2025-06-17

- **BREAKING:** `sign_data_jcs()` renamed to `sign_jcs_data()`
- **BREAKING:** `sign_jcs_data()` no longer requires the `vm_id` parameter
- **BREAKING:** `sign_jcs_data()` `data_doc` parameter is now mutable, allowing
  in place insertion of the `DataIntegrityProof`
  - Optimisation that stops an in-memory clone of the entire document
- **FEATURE:** `sign_jcs_proof_only()` Generate Proof only and get `DataIntegrityProof`
  return
  - Optimisation method for witness nodes that only require proof, not the full
    signed document

## [0.1.1] - 2025-06-06

- **FEATURE:** Can now verify a JSON Document
- **FEATURE:** Added example Verification tool for loading signed documents and
  verifying them
- **FIX:** Serialization of input documents was not correctly handling `@context`
  - It now correctly handles `@context` fields and places them in the proof

## [0.1.0] - 2025-05-29

- Initial release of crate
