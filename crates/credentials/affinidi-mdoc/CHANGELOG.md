# Affinidi mdoc Changelog

## [0.6.4] - 2026-12-02

unused dependencies removed

- Removed the unused `tracing` and `ciborium-io` dependencies (`cargo machete`; nothing referenced them) (#1203).

## [0.6.3] - 2026-11-15

Session keys are wiped with `zeroize` (AgenticSec #539)

- `SessionKeys` drops through `zeroize` instead of a hand-rolled volatile-write
  loop, and implements `Zeroize` and `ZeroizeOnDrop`. The crate no longer has
  any `#[allow(unsafe_code)]`.
- `SessionKeys::derive` derives both keys directly into the value it returns,
  so a failure deriving the second key wipes the first (on drop), and no
  unwiped temporary copy is left behind.
- New dependency: `zeroize` (workspace version, already in the tree).

## [0.6.2] - 2026-11-15

strict Ed25519 verification (#1143)

- **Behaviour change (R3.6):** `EdDsaCoseVerifier` verifies with
  `ed25519-dalek`'s `verify_strict`, the one Ed25519 policy across the
  workspace. It refuses small-order public keys and `R` points that plain
  `verify` accepted; signatures from any RFC 8032 signer verify as before.

## [0.6.1] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Now inherits the workspace lints (`[lints] workspace = true`, #1064):
  `unsafe_code` is denied and the workspace clippy lints apply.
- The volatile key wipe behind `SessionKeys`'s `Drop` carries a scoped
  `#[allow(unsafe_code)]` beside its SAFETY comment. No code change.
- Examples: format arguments inlined (clippy `uninlined_format_args`).

## [0.6.0] - 2026-11-12

ISO session keys; `MdocBuilder` needs a device key and validity

**Behaviour change (R3.6).** Proximity session keys derived by 0.6 differ
from those derived by 0.5 and earlier, and `MdocBuilder::build` refuses input
that 0.5 signed.

- **Fixed — session keys follow ISO/IEC 18013-5 §9.1.1.5.** `SKDevice` and
  `SKReader` were derived with the untagged `SessionTranscript` CBOR as the
  HKDF salt. The salt is now SHA-256(SessionTranscriptBytes), where
  `SessionTranscriptBytes = #6.24(bstr .cbor SessionTranscript)`, as the
  standard specifies and as `derive_emac_key` already did. Keys now match
  those of other conformant readers and devices; they no longer match a peer
  running 0.5 or earlier of this crate.
- **Breaking — `SessionKeys::derive` and `session::derive_session_key`** take
  a `&SessionTranscript` instead of salt bytes, so the salt cannot be passed
  in the wrong form. `SessionTranscript::derive_session_keys` is unchanged.
- **New — `SessionEncryption` and `SessionRole`.** One side of a session:
  encrypts with its own key (`SKReader` for the reader, `SKDevice` for the
  mdoc) and decrypts with the peer's, building each IV as the 8-byte sender
  identifier (0 reader, 1 mdoc) followed by a 4-byte big-endian message
  counter starting at 1. A repeated or out-of-order incoming message fails to
  decrypt; a failed decryption does not advance the counter; an exhausted
  counter is an error. New: `session::session_nonce` and
  `MdocError::Session`. `encrypt_aes256gcm` / `decrypt_aes256gcm` remain as
  low-level primitives.
- **New — `SessionTranscript::to_tagged_bytes`** (SessionTranscriptBytes) and
  **`SessionTranscript::hkdf_salt`**; `derive_emac_key` uses the latter, with
  the same output as before.
- **Changed — `SessionKeys` overwrites both keys with zeros on drop.**
- **Breaking — `MdocBuilder` has no default validity or device key.** It
  defaulted to a 2024-01-01..2025-01-01 window and an empty device key map,
  so a builder without `.validity(..)` or `.device_key(..)` signed an expired
  credential with no holder key. `build()` now returns
  `MdocError::MissingField` when either is unset, rejects a device key that
  is not a well-formed public COSE_Key, and rejects a validity window that
  `ValidityInfo::validate` refuses.
- **New — `ValidityInfo::validate`:** all three dates parse as RFC 3339,
  `signed` is not later than `validFrom`, and `validFrom` is earlier than
  `validUntil`. It does not look at the clock.
- **Fixed — `MobileSecurityObject::create`** returns an error instead of
  overflowing when a decoy digest ID would not fit in a `u32`.

## [0.5.0] - 2026-11-12

digests over received bytes; `DeviceResponse::verify`

**Behaviour change (R3.6).** Reader-side checks are stricter, and some
responses that 0.4 accepted are now rejected.

- **Fixed — digests are taken over the item bytes as received.**
  `IssuerSigned::verify_digests` and `DeviceResponse::verify_digests` hashed a
  re-encoding of each decoded `IssuerSignedItem`, so an item from an encoder
  with a different map key order or integer widths failed to verify. They now
  hash `Tag24::inner_bytes`, as the codec docs already stated. New:
  `Tag24::digest(alg)` and `MobileSecurityObject::verify_tagged_item_digest`;
  `verify_item_digest` is unchanged and documented as issuance-side.
- **New — `DeviceResponse::verify(&VerifyOptions) -> VerifiedMdoc`** runs the
  ISO 18013-5 §9.3 reader checks together: status OK; `issuerAuth` protected
  `alg` in an allowed list; issuer key from `IssuerKey::Trusted(verifier)` or
  `IssuerKey::Resolve(closure)`, which is handed the `x5chain` and `kid` and
  must validate the chain; signature; the MSO is taken from the verified
  payload, not the `mso` field; document docType = MSO docType = expected
  docType; `validityInfo` against a caller-supplied `now` and leeway; digests;
  and, unless `DeviceBinding::NotChecked` is passed, holder binding against
  `deviceKeyInfo.deviceKey`: a `deviceSignature` with a verifier built from
  that key, a `deviceMac` with an EMacKey derived inside `verify` from that
  key and the reader's ephemeral private key. New module `verify`.
- **New — `device_auth::derive_emac_key`** (ISO 18013-5 §9.1.3.5: ECDH with
  the MSO device key, HKDF-SHA-256 with salt SHA-256(SessionTranscriptBytes)
  and info `"EMacKey"`), for P-256 and P-384. Enables the `ecdh` feature of
  the existing `p256` / `p384` dependencies; no new crates.
- **New — `cose::x5chain`, `IssuerSigned::x5chain`, `DeviceResponse::x5chain`**
  return the (unverified) chain from label 33; a chain present in both the
  protected and unprotected headers is an error.
- **New — `CoseKey::to_verifier`** builds an ES256 / ES384 / EdDSA verifier
  from a COSE_Key, honouring its `alg` and `key_ops`.
- **New — `CoseVerifier::algorithm()`** (defaulted to `None`); the built-in
  verifiers return their algorithm.
- **New — `ValidityInfo::check_with_leeway`.**
- **Breaking — `alg` is checked everywhere.** `cose::verify_issuer_auth`,
  `DeviceSigned::verify` and `reader_auth::verify_reader_auth` reject a COSE
  structure with no protected `alg`, a non-registered one, or one that differs
  from `CoseVerifier::algorithm()` when the verifier names one.
- **Breaking — `DeviceResponse::from_cbor_bytes`** rejects a document whose
  own `docType` is missing or differs from the MSO `docType` (it was ignored).
- **Breaking — `ValidityInfo::check`** also requires `signed` to parse, not lie
  in the future, and not be later than `validFrom`. `check_with_leeway` uses
  checked arithmetic, so an extreme leeway cannot overflow.
- **Breaking — device-signed namespaces.** `DeviceSigned::verify` and
  `verify_mac` sign over the received `nameSpaces` bytes and require them to
  decode to the namespaces in the `DeviceAuthentication` passed in; malformed
  `DeviceNameSpaces` are an error instead of being skipped. New:
  `DeviceSigned::device_namespaces()`.

The piecemeal methods remain. `verify_digests` still trusts the `mso` field;
prefer `DeviceResponse::verify` on the reader side.

## [0.4.0] - 2026-10-21

OpenID4VP 1.0 Final handovers

Fixes [#960](https://github.com/affinidi/affinidi-tdk-rs/issues/960); the fix is
by [@razvp](https://github.com/razvp) ([#961](https://github.com/affinidi/affinidi-tdk-rs/pull/961)).

The OID4VP `SessionTranscript` used the pre-final draft handover
`[clientId, responseUri, nonce, mdocGeneratedNonce]`, which no OpenID4VP 1.0
Final verifier or wallet produces, so device authentication over an OID4VP
transcript could not interoperate. It now follows Appendix B.2.6.

- **Breaking — `Handover::Oid4vp`** is the `OpenID4VPHandover` (invocation via
  redirects): fields `client_id`, `nonce`, `jwk_thumbprint`, `response_uri`,
  encoded as `["OpenID4VPHandover", sha256(cbor([clientId, nonce,
  jwkThumbprint, responseUri]))]`. `mdoc_generated_nonce` is gone.
- **Breaking — `SessionTranscript::new_oid4vp(client_id, nonce,
  jwk_thumbprint, response_uri)`** — new argument order, and `jwk_thumbprint` is the RFC 7638 SHA-256 thumbprint of the Verifier's
  response-encryption key, or `None` when the response is not encrypted.
- **New — `Handover::Oid4vpDcapi` / `SessionTranscript::new_oid4vp_dcapi(origin,
  nonce, jwk_thumbprint)`** for the `OpenID4VPDCAPIHandover` (invocation via the
  Digital Credentials API). `origin` is the bare web origin, without an
  `origin:` prefix.
- **Wire change:** transcripts, and so `DeviceAuth` signatures/MACs over them,
  differ from 0.3.x. Both handovers are pinned by known-answer tests against the
  spec's example `SessionTranscript` bytes.

## [0.3.3] - 2026-10-14

`ValidityInfo` dates are CBOR Tag 0

Fixes [#950](https://github.com/affinidi/affinidi-tdk-rs/issues/950); the fix is
by [@razvp](https://github.com/razvp) ([#951](https://github.com/affinidi/affinidi-tdk-rs/pull/951)).

ISO 18013-5 types `signed`, `validFrom` and `validUntil` as `tdate`, which
RFC 8610 defines as `#6.0(tstr)`. They were encoded as bare text strings, so a
strict verifier could reject MSOs issued by this crate. They now carry Tag 0.

- **Wire change for new MSOs:** the encoded MSO, and so the signed payload,
  differs from 0.3.2 for the same input. Nothing re-encodes a received MSO
  (digests and signatures are checked over the bytes as received), so MSOs
  already issued keep verifying.
- **Decoding is unchanged:** tagged and untagged dates both parse.
- `ValidityInfo` now derives `PartialEq`.

## [0.3.2] - 2026-10-01

`rand` 0.10

No behaviour change and no public API change. `EdDsaCoseKey::generate` now
calls `SigningKey::generate` directly: ed25519-dalek 3 and `rand` 0.10 share
`rand_core` 0.10, so the detour through an intermediate byte array (which left
an unzeroized copy of the key on the stack) is gone.

## [0.3.1] - 2026-09-07

`sha2` 0.11, `hmac` 0.13, `hkdf` 0.13, `aes-gcm` 0.11

No behaviour change and no public API change: these are private dependencies
here, which is what lets each crate move on its own schedule. Verified by
`cargo tree`/grep that no RustCrypto type appears in a public signature anywhere
in the workspace.

One-line change: `new_from_slice` moved from the `Mac` trait to `KeyInit`.
144 tests green, including the device-MAC round-trips.

## [0.3.0] - 2026-09-01

Moves to **coset 0.4**.

No source change — the API this crate uses is identical across the bump, and
0.4.0's one breaking change (the `crit` field on `Header` gains support for
private-use labels, per [RFC 9052
§3.1](https://datatracker.ietf.org/doc/html/rfc9052#name-common-cose-header-paramete))
touches nothing here. All 126 tests pass unmodified.

**Minor rather than patch, because `coset` is in this crate's public API.**
`IssuerSigned::issuer_auth` and `Document::issuer_auth` are `pub` fields of type
`coset::CoseSign1`; `sign_mso` returns one; `extract_kid` takes one; and
`CoseKey::default_algorithm` returns `Option<coset::iana::Algorithm>`. A
consumer that names those types has to move in the same step, so the version
has to say so — a patch bump would let cargo resolve a consumer on `coset 0.3`
beside this crate on 0.4 and fail with duplicate-type errors rather than a
version conflict.

That is not hypothetical. It is what blocked
[OpenVTC/verifiable-trust-infrastructure#1225](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1225):
`vta-vault` compares an `alg` taken from `IssuerSigned` against one it builds
from its own `coset`, and moving only its side produced

```
error[E0308]: mismatched types
note: there are multiple different versions of crate `coset` in the dependency graph
```

This release is what lets that side move.

## [0.2.7] - 2026-08-16

Adds the CBOR wire codec for **`DeviceResponse`** — `to_cbor_bytes` /
`from_cbor_bytes` — completing the pair started in 0.2.6. This is the
presentation half: the bytes a holder returns to a reader, and
(base64url-encoded) the content of an OpenID4VP `vp_token` entry for an
`mso_mdoc` credential.

Unlike `IssuerSigned`, this is not a straight container mapping. `DeviceResponse`
models a **single** document while the wire form carries a `documents` array of
`Document` entries, each nesting `issuerSigned` and `deviceSigned`. Encoding
emits exactly one entry; decoding refuses anything other than one document
rather than silently dropping what a reader asked for.

The `issuerSigned` encode/decode is now shared with the 0.2.6 `IssuerSigned`
path (`issuer_signed_to_value` / `issuer_signed_from_value`) — a `Document`
embeds exactly that structure, and the two must not drift.

**`deviceSigned.nameSpaces` is Tag24-wrapped on the wire** even though
`DeviceSigned::namespaces_bytes` holds the untagged inner CBOR. The struct keeps
the inner form because that is what `DeviceAuthentication` embeds before signing;
the tag belongs to the wire. Getting this backwards yields a response whose
device signature no verifier can reproduce.

Two tests assert the **encoded byte shape** rather than a round trip
(`encoded_device_namespaces_are_tag24_wrapped_on_the_wire`,
`encoded_issuer_auth_is_an_untagged_cose_sign1`). This is deliberate: the decoder
tolerates a bare `bstr` for `nameSpaces` and a tag-18 `COSE_Sign1`, so an encoder
that omits the tag — or adds one — still round-trips cleanly through our own
code. It is self-consistent and wrong, and only a peer implementation would
notice. Both assertions were mutation-checked: breaking the encoder fails them,
while the round-trip tests stayed green.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md)
point 3 — purely additive, and a minor bump would break the `[patch.crates-io]`
redirects.

## [0.2.6] - 2026-08-16

Adds the CBOR **wire codec** for `IssuerSigned` — `to_cbor_bytes` /
`from_cbor_bytes` (ISO/IEC 18013-5 §8.3.2.1.2.2).

Until now this crate could build, sign and verify an mdoc entirely in memory,
but could not turn one into the bytes an issuer hands out, or read those bytes
back: `IssuerSigned` derived only `Debug, Clone`. Any consumer storing a
credential as opaque bytes — a wallet, a credential vault — therefore had no
supported way to decode what it held. Every constituent type already
serialised (`MobileSecurityObject`, `Tag24<T>`, `coset::CoseSign1`); only the
container was missing.

Deliberately **not** a `derive`. `mso` and `doc_type` are struct fields for
ergonomics but are not wire members — the MSO lives inside the `issuerAuth`
payload, and `docType` inside the MSO. A derive would emit both a second time
and let a decoder trust a `docType` the issuer never signed, so decoding reads
them out of the signed payload and the outer map is never consulted for them.
A test asserts an injected outer `docType` is ignored.

Other decisions:
- **Parsing is not verifying.** `from_cbor_bytes` checks structure only;
  callers must still run `verify_issuer_auth` and `verify_digests`. They stay
  separate because the issuer key is normally resolved *from* the decoded
  credential's `x5chain`.
- **Digest fidelity holds across a round trip**, because `Tag24`'s
  `Deserialize` preserves `inner_bytes` — digests are checked against the
  bytes as received, never a re-encode. Pinned by a test.
- A **tag-18 wrapped** `COSE_Sign1` is accepted on decode even though ISO
  specifies untagged, since generic COSE encoders emit it and the tag carries
  no meaning at that position. Encoding stays untagged, per spec.
- Absent `nameSpaces` decodes to an empty map rather than erroring — it is
  optional in the CDDL.

`DeviceResponse` encoding (the presentation path) is intentionally **not** in
this change: its in-memory shape is a flattened single-document convenience
model, while the wire form nests `Document` entries with `deviceSigned`, and
that conversion deserves its own review alongside the `DeviceAuth` /
`SessionTranscript` semantics.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md)
point 3: the change is purely additive (a new module plus two inherent
methods), and a minor bump would break the `[patch.crates-io]` redirects.

## [0.2.5] - 2026-08-02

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

## [0.2.4] - 2026-07-31

Moves to **curve25519-dalek 5** (`ed25519-dalek` 2 -> 3, `x25519-dalek` 2 -> 3),
which brings rand_core 0.10 and signature 3 with it. rand 0.10 renamed `OsRng`
to `SysRng` *and* made it fallible (`TryRng<Error = SysError>`), so it no longer
satisfies dalek's `CryptoRng` bound; key generation moves to `rand::rng()`.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk` pins this crate through
`[patch.crates-io]`, and a minor bump would break the redirect and pull a second
copy from crates.io.

## [0.2.3] - 2026-06-14

- **Fix (build):** `session.rs` no longer calls the now-deprecated
  `GenericArray::from_slice` for the AES-256-GCM key/nonce — the key is built via
  `KeyInit::new_from_slice` and the nonce via `Nonce::from([u8; 12])`. This keeps
  the crate compiling under `-D warnings` against `generic-array` 0.14.9+, which
  deprecated `from_slice`. Behaviour-identical (round-trip tests unchanged).
  Supersedes 0.2.2, which carried the same `MdocError` sealing below but failed
  to publish on the deprecation.

## [0.2.2] - 2026-06-14

- `MdocError` is now `#[non_exhaustive]` (ADR-0003) so new variants land
  additively. Patch bump keeps the `0.2` pin valid; consumers that `match` it
  must add a `_` wildcard arm. No behaviour change. (W7 sweep)

## [0.2.1] - 2026-06-01

### Security

- **Drops the unmaintained `serde_cbor` dependency (RUSTSEC-2021-0127).**
  `serde_cbor` was declared in `[dependencies]` but referenced nowhere
  in the crate — all CBOR encoding/decoding already goes through
  `ciborium`. Removing the unused dependency clears the advisory with
  no code or behaviour change.

## [0.2.0] - 2026-05-28

### Security

- **HIGH — MSO `ValidityInfo` was parsed but never enforced.**
  `verify_issuer_auth()` and `verify_digests()` accepted an mdoc whose
  `validUntil` was years in the past. ISO/IEC 18013-5 §9.3.1 requires
  the reader to reject documents outside their validity window, and
  `MdocError::Expired` already existed (unused) for exactly this. New
  `ValidityInfo::check(now)` and `ValidityInfo::check_now()` methods
  parse the RFC 3339 timestamps and return `Expired` when `now` falls
  outside `[validFrom, validUntil]`. Verifiers MUST call this on the
  MSO returned from `IssuerSigned::verify_issuer_auth` — signature and
  digest checks alone do not establish current validity.

### Breaking

- **`MdocError::Expired` is now `Expired(String)`** (was a unit variant).
  The variant existed but was unused, so no in-workspace consumer is
  affected; out-of-workspace callers pattern-matching on the unit form
  must update to the tuple form, e.g.
  `Err(MdocError::Expired) => …` becomes
  `Err(MdocError::Expired(_)) => …`. The carried string describes which
  bound was crossed (not-yet-valid vs. expired) and the offending
  timestamp.

### Dependencies

- Adds `time = "0.3"` (with `parsing` feature) — already in the workspace
  via `affinidi-messaging-sdk`.

### Tests

- `validity_info_check_within_window` — in-window passes.
- `validity_info_check_expired` — `now > validUntil` returns `Expired`.
- `validity_info_check_not_yet_valid` — `now < validFrom` returns `Expired`.
- `validity_info_check_malformed` — non-RFC-3339 timestamps return
  `InvalidMso`.
