# Affinidi Encoding Changelog

## [0.2.6] - 2026-12-31

A maximum length for base58btc strings

- **Changed: `decode_base58btc` and `validate_base58btc` accept at most
  `MAX_BASE58BTC_LEN` (16,384) bytes**, and refuse a longer string with
  `EncodingError::Base58TooLong`. The Multikey decoders keep their lower limit,
  `MAX_MULTIKEY_LEN`.
- **Added: `MAX_BASE58BTC_LEN` and `EncodingError::Base58TooLong`** (the enum is
  `#[non_exhaustive]`).
- **Changed: strings of more than 200 characters are decoded by code of this
  crate**, which works on 64 bits at a time where bs58 works on 8. The results are
  the same.

## [0.2.5] - 2026-12-20

Added the ML-KEM-512 public-key multicodec constant

- **Added: `ML_KEM_512_PUB` (`mlkem-512-pub`, 0x120b) and `ML_KEM_512_PUB_LEN`
  (800 bytes, FIPS 203)**, beside the ML-KEM-768 and ML-KEM-1024 constants. Like
  them it is a plain constant, not a `Codec` variant, so it decodes as
  `Codec::Unknown(0x120b)`; no existing behaviour changes.

## [0.2.4] - 2026-12-14

did:key per-key-type header and `#vm` fragment (w3c-ccg/did-key-spec#78)

The did:key spec now fixes, per key type, the multibase header and the
verification-method fragment: classical keys keep `did:key:z…#z…`; ML-DSA-44/65/87
and SLH-DSA-SHA2-128s are `did:key:u…#vm`, so a multi-kilobyte key is not
repeated in the fragment.

- **Added: `did_key::vm_id`, `did_key::vm_fragment`, `did_key::uses_vm_fragment`,
  `did_key::VM_FRAGMENT` and `did_key::decode_vm`.** `decode_vm` checks a
  verification-method id's fragment against the key type; it can accept the
  pre-#78 `#<multibase>` fragment of an ML-DSA/SLH-DSA key as a deprecated alias.
- **Changed: `did_key::encode` uses the key type's header** (`u` for ML-DSA and
  SLH-DSA). It produced `z` before.
- **Changed (behaviour): `did_key::decode` and `did_key::decode_expecting` refuse
  a base58btc (`z`) ML-DSA or SLH-DSA did:key** with `NonCanonicalMultibase`, as
  the spec requires `invalidDid`. Classical did:keys are unaffected.
- **Changed: `canonical_multikey_prefix` returns `u` for SLH-DSA-SHA2-128s**, so
  `encode_multikey_canonical` and `decode_multikey_canonical` treat it as they
  treat ML-DSA. `decode_multikey_checked` still accepts both encodings.

## [0.2.3] - 2026-12-13

Multicodec constants for ML-KEM-1024 keys

- **Added: `ML_KEM_1024_PUB` (`0x120d`), `ML_KEM_1024_PRIV` (`0x1315`) and
  `ML_KEM_1024_PUB_LEN` (1568)**, the registry's `mlkem-1024-pub` and
  `mlkem-1024-priv` (draft) code points. As for ML-KEM-768, `Codec` gains no
  variant and the private code is the expanded FIPS 203 decapsulation key.

## [0.2.2] - 2026-12-13

Base64url (`u`) Multikeys for ML-DSA public keys

The W3C Quantum-Resistant Cryptosuites draft requires an ML-DSA public key
Multikey to be base64url with the `u` header (`ukC...` for ML-DSA-44,
`ukS...` for ML-DSA-65), not base58btc. did:webvh v1.1 adopts that encoding.

- **Added: `encode_multikey_canonical`**, which encodes ML-DSA-44/65/87 public
  keys base64url (`u`) and every other codec base58btc (`z`), and
  **`canonical_multikey_prefix`**, which says which one a codec uses. ML-DSA-87
  is not in the W3C draft; it follows the rest of the family.
- **Added: `encode_base64url`, `decode_base64url` and `BASE64URL_PREFIX`.**
  Padding is refused.
- **Changed: `decode_multikey`, `decode_multikey_with_codec`,
  `decode_multikey_checked`, `decode_multikey_expecting` (and so
  `did_key::decode`) accept a base64url ML-DSA public key** as well as the
  base58btc form, which keeps decoding. A base64url Multikey for any other
  codec is refused with the new `EncodingError::NonCanonicalMultibase`, so a
  classical key still has a single Multikey string.
- **Added: `EncodingError::InvalidBase64Url` and
  `EncodingError::NonCanonicalMultibase`** (the enum is `#[non_exhaustive]`).
  The `InvalidMultibasePrefix` message now names both accepted prefixes.
- `encode_multikey` is unchanged: it still encodes base58btc for every codec.
- **Added: `decode_multikey_canonical`**, which accepts only a codec's
  canonical string and refuses the legacy base58btc form of an ML-DSA key, so
  a Multikey string used as an identifier or hashed has one accepted form.
  The other decoders still accept both forms; compare keys by their decoded
  bytes or by `encode_multikey_canonical`.
- **Changed: the Multikey decoders refuse a string longer than
  `MAX_MULTIKEY_LEN` (8,192 bytes)** with the new
  `EncodingError::MultikeyTooLong`, before any base58 or base64url decoding.
  base58 decoding takes time quadratic in its input, and the longest real
  Multikey (ML-DSA-87) is about 3,540 characters.

## [0.2.1] - 2026-12-07

Multicodec constants for ML-KEM-768 keys

- **Added: `ML_KEM_768_PUB` (`0x120c`), `ML_KEM_768_PRIV` (`0x1314`) and
  `ML_KEM_768_PUB_LEN` (1184)**, the registry's `mlkem-768-pub` and
  `mlkem-768-priv` (draft) code points, for the opt-in hybrid post-quantum
  DIDComm envelope. They are constants only: `Codec` gains no variant, so
  `Codec::from_u64(0x120c)` is still `Codec::Unknown(0x120c)`.

## [0.2.0] - 2026-11-17

`MultiEncoded` loses its no-op `Zeroize` / `ZeroizeOnDrop` impls (#1143)

**Breaking (R3.6).** Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

- **Removed: `impl Zeroize for MultiEncoded` and `impl ZeroizeOnDrop for
  MultiEncoded`.** `MultiEncoded` is an unsized borrowed view that is only
  ever held by reference, so neither ever ran on drop. Wipe the owning buffer
  instead (`MultiEncodedBuf` still zeroizes on drop). Code that named the
  traits for `MultiEncoded` no longer compiles; no behaviour changes.

## [0.1.8] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `zeroize` 1 -> 1.8.
- `MultiEncoded::new` and `MultiEncodedBuf::as_multi_encoded` (the two
  `#[repr(transparent)]` slice casts) carry a scoped `#[allow(unsafe_code)]`
  beside their existing SAFETY comments. No code change.

## [0.1.7] - 2026-11-15

one checked multikey / did:key decoder

Additive (#1056).

- **Added:** `decode_multikey_checked(key) -> Result<(Codec, Vec<u8>)>`
  decodes a base58btc multikey and enforces `Codec::expected_key_length`
  (EC keys in compressed SEC1 form); an unknown codec is returned as
  `Codec::Unknown` without a length check. `decode_multikey_expecting(key,
  codec)` also requires one codec. `decode_multikey` and
  `decode_multikey_with_codec` are unchanged and still do no length check.
- **Added:** `did_key` module: `did_key::decode`, `did_key::decode_expecting`,
  `did_key::encode` and `DID_KEY_PREFIX`. Bare DIDs only: strip a `#fragment`
  first.
- **Added:** `EncodingError::InvalidKeyLength`, `UnexpectedCodec` and
  `InvalidDidKey` (the enum is `#[non_exhaustive]`).
- **Added:** the post-quantum codec constants (`ML_DSA_*_PUB`,
  `ML_DSA_*_PRIV_SEED`, `SLH_DSA_SHA2_128S_PUB`) are re-exported from the
  crate root, like the classical ones.
- **Fixed:** `MultiEncodedBuf::into_bytes` moves the buffer out instead of
  cloning it.
- Docs: `MultiEncoded`'s `Zeroize`/`ZeroizeOnDrop` derives never run (it is
  only held by reference). They are kept, because removing a trait impl would
  be a breaking change.


## [0.1.6] - 2026-09-15

the post-quantum code points are now pinned, not trusted

No behaviour change: a test and a comment. Every value was already correct.

The seven PQC constants were carried with a comment saying they came from the
official table, and no record of when that was last true. All seven are `draft`
status upstream, which means they may legitimately move — and a moved code point
does not fail loudly. It produces `did:key`s and multikeys this workspace reads
back perfectly and nobody else can resolve, found by an interop partner months
later rather than by CI.

`pqc_code_points_match_the_multicodec_registry` now asserts each value, each
FIPS key length, and the `from_u64`/`to_u64` round trip, and names the revision
checked: `table.csv` at `38e3bf3e38f613679d76ef2041d73a8060f8622a`, verified
2026-09-15. All seven matched.

`slh_dsa_has_no_private_code_point_to_hold` records the other half — the
registry carries twelve `slhdsa-*-pub` rows and no `slhdsa-*-priv` of any
parameter set, so SLH-DSA secrets stay memory-only. It exists to stop that gap
being closed from this side by picking an unused number, which round-trips
in-workspace and is unreadable everywhere else.

## [0.1.5] - 2026-06-14

- **SEMVER:** `EncodingError` is now `#[non_exhaustive]` (ADR-0003), so new
  variants land additively. Patch bump keeps the `0.1` pin valid; consumers that
  `match` it must add a `_` wildcard arm. No behaviour change.

## [0.1.3] - 2026-04-18

- **FEATURE:** Added post-quantum multicodec constants aligned with the
  official multicodec registry (all currently `draft`):
  - `ML_DSA_44_PUB` (`0x1210`), `ML_DSA_65_PUB` (`0x1211`),
    `ML_DSA_87_PUB` (`0x1212`)
  - `ML_DSA_44_PRIV_SEED` (`0x131a`), `ML_DSA_65_PRIV_SEED` (`0x131b`),
    `ML_DSA_87_PRIV_SEED` (`0x131c`) — 32-byte seed representation
  - `SLH_DSA_SHA2_128S_PUB` (`0x1220`)

  SLH-DSA has no registered private-key multicodec, so we do not ship
  one. The matching `Codec` enum variants are gated on `ml-dsa` /
  `slh-dsa` feature availability in consumer crates.
- **SAFETY:** `MultiEncoded` is now `#[repr(transparent)]`. Unsafe
  transmutes in `MultiEncoded::new` and `MultiEncodedBuf::as_multi_encoded`
  carry `// SAFETY:` comments documenting the layout guarantee and
  varint-prefix validation invariant.
- **TESTS:** Existing round-trip test now covers all new codecs via
  byte-level varint-prefix assertions (in downstream
  `affinidi-secrets-resolver` tests).

## [0.1.1] - 2026-02-01

prior releases

(No CHANGELOG recorded for earlier 0.1.x releases.)
