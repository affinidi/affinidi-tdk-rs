# Affinidi Crypto Changelog

## [0.5.8] - 2026-12-30

ML-KEM: wipe intermediate copies of secrets

- Ordinary hardening: `to_expanded_bytes`, `decapsulate` and `encapsulate` of the ML-KEM keys now wipe the local copy they make their result from. The returned values were already wiped on drop. No API or behaviour change.

## [0.5.7] - 2026-12-21

JOSE `HPKE-10-KE` key encryption (MLKEM1024-P384, SHAKE256, AES-256-GCM), behind the new `hpke-10-ke` feature

- **Added: `hpke_10_ke` module and `KeyType::Hpke10Ke`** (`draft-ietf-jose-hpke-pq`, Table 3;
  `draft-ietf-jose-hpke-encrypt` §6). `seal_cek` and `unwrap_cek` seal and open a JWE content
  key to the recipient's public key (anonymous encryption only); `unwrap_cek` takes the
  `alg`, `enc`, `ek` and Encrypted Key of one recipient entry, so any holder of the private
  key can call it. Any failure is one generic error.
  - ML-KEM-1024 is the CNSA 2.0 parameter set; the P-384 half and the SHAKE256 KDF (fixed by the draft) are not, so the suite is not claimed CNSA 2.0 compliant.
  - The private key is the 32-byte seed, zeroized on drop. Keys are `{kty: AKP, alg:
    HPKE-10-KE, pub, priv}` JWKs (`public_jwk`, `private_jwk`, `decode_akp`,
    `decode_public_akp`).
  - Checked against the draft's Appendix A.6 vector: the seed derives its `pub` and the
    JWE opens.
  - `seal_cek` and `unwrap_cek` check the CEK length against `enc` (`A256CBC-HS512` 64 bytes,
    `A256GCM` and `XC20P` 32) and refuse any other `enc`, so a wrong-length key is never used.
  - Tests pin that a malformed P-384 part of `ek` (off-curve, point at infinity, compressed,
    unknown tag) is refused by `hpke` 0.15.3 before decapsulation, and that these and a tampered
    ML-KEM part (implicit rejection, then the AEAD fails) all return the same generic error.
    `seal_cek` and `unwrap_cek` state that HPKE base mode gives no sender authentication.
- **New feature `hpke-10-ke`**, included in `post-quantum`. `hpke/nistp` and `hpke/aes` are enabled
  only by it; no new crates.

## [0.5.6] - 2026-12-17

- **Changed: `hpke` 0.15** (from 0.14) under the `mlkem768-x25519` feature, the generation
  vta-sdk already uses, so a workspace that has both resolves one copy. No public API change.

## [0.5.5] - 2026-12-16

The `MLKEM768-X25519` hybrid KEM key of TSP, behind the new `mlkem768-x25519` feature

- **Added: `mlkem768_x25519` module and `KeyType::MlKem768X25519`** (`keys/_shared/0.5` §10).
  `generate(seed)` mints a key pair from a 32-byte seed (the whole private key) or a fresh
  random one; `public_key_from_seed` derives the 1216-byte public key;
  `check_public_key` applies §10.2's check (1216 bytes, the ML-KEM-768 half passes FIPS 203
  §7.2). `MULTICODEC_PUB` is the provisional `0x300000`.
  - A key for TSP only. The bytes have the same shape as sealed transfer's X-Wing key, but
    this key type is never an `XWingKeyAgreementKey2026`.
  - The seed has no registered multicodec, so it has no exported form (§10.4).
- **New feature `mlkem768-x25519`** (enables `ml-kem`), included in `post-quantum`. It uses
  the `hpke` crate the workspace already builds for `affinidi-tsp`'s `pq`, same version.

## [0.5.4] - 2026-12-13

ML-KEM-1024 key encapsulation and its hybrid JOSE key derivation, behind `ml-kem`

- **Added: `ml_kem::MlKem1024PublicKey` / `MlKem1024PrivateKey` and
  `generate_ml_kem_1024`**, the same API as the ML-KEM-768 types: keys from
  the 64-byte seed `d ‖ z`, load and export of the 3168-byte expanded
  decapsulation key (`mlkem-1024-priv`), 1568-byte public keys validated on
  decode, 1568-byte ciphertexts. A known-answer test pins the seed-to-key
  derivation against an independent FIPS 203 implementation.
- **Added: `ml_kem::ParameterSet`** (`#[non_exhaustive]`: `MlKem768`,
  `MlKem1024`; `ALL` lists 1024 first), mapping to `KeyType`, the multicodecs
  and the key and ciphertext lengths; the sealed `MlKemPublic` /
  `MlKemPrivate` traits; and the `MlKemPublicKey` / `MlKemPrivateKey` enums for
  a key whose set is known only at run time.
- **Hardening: every hybrid KEK derivation (`derive_*_pq` and `*_pq_for`)
  refuses an ML-KEM ciphertext whose length is wrong for the parameter set**,
  instead of relying on an earlier `decapsulate` to have checked it.
- **Added: `KeyType::MlKem1024`** (`"ML-KEM-1024"`), with
  `key_agreement_curve() == None`, as for ML-KEM-768.
- **Added: `jose::hybrid::ALG_ANONCRYPT_PQ_1024`
  (`ECDH-ES+MLKEM1024+A256KW`) and `ALG_AUTHCRYPT_PQ_1024`
  (`ECDH-1PU+MLKEM1024+A256KW`)**, `anoncrypt_alg` / `authcrypt_alg` /
  `parse_alg`, and `derive_*_pq_for` functions that take the parameter set.
  The `alg` is the Concat KDF AlgorithmID, so a 1024 KEK never equals a 768
  one. The existing ML-KEM-768 functions and constants are unchanged.
- Requires affinidi-encoding 0.2.3.

## [0.5.3] - 2026-12-12

Require p521 0.14.1 or later (RUSTSEC-2026-0662)

- **Security: the `p521` requirement is now `0.14.1`.** p521 0.14.0 can leak
  the private key (RUSTSEC-2026-0662) and has been yanked, but a project
  whose lockfile already held it kept it after an `affinidi-crypto` upgrade,
  because `0.14` still allowed it. Upgrading to this release now moves such a
  project to 0.14.1. No API or behaviour change.

## [0.5.2] - 2026-12-11

ML-DSA-44/65/87 as RFC 9964 AKP JWKs, and one ML-DSA API across the three parameter sets

- **Added: `ml_dsa::ParameterSet`** (`#[non_exhaustive]`: `MlDsa44`, `MlDsa65`,
  `MlDsa87`), mapping between the RFC 9964 JOSE `alg`, `KeyType` and the
  multicodecs, with the key and signature lengths and `generate` / `sign` /
  `verify` for the set. Signing is pure ML-DSA with the empty context, as
  RFC 9964 requires for JWS.
- **Added: `Params::AKP(AkpParams)`**, the RFC 9964 Algorithm Key Pair JWK
  (`kty: "AKP"`, `alg`, `pub`, optional `priv`). `priv` is the 32-byte seed
  only; the expanded private key is not accepted. `AkpParams` is zeroized on
  drop and its `Debug` redacts `priv`. `Params` was already
  `#[non_exhaustive]`.
- **Added: `ml_dsa::{public_jwk, private_jwk, decode_akp, decode_public_akp}`.**
  `decode_akp` refuses a non-ML-DSA `alg`, a `pub` of the wrong length for
  the set, a `priv` that is not 32 bytes, and a `pub` that is not the key of
  the `priv` seed. `decode_public_akp` also refuses any `priv` (a public JWK
  MUST NOT carry one). Errors never echo the seed.
- `JWK::key_type` reads an AKP key's set from its `alg`, and
  `JWK::from_multikey` turns an ML-DSA public multikey into a public AKP JWK.

## [0.5.1] - 2026-12-07

ML-KEM-768 and the hybrid post-quantum JOSE key derivation, behind a new `ml-kem` feature

- **Added: the `ml-kem` feature** (in `post-quantum`), on the `ml-kem` 0.3
  crate (FIPS 203).
- **Added: `ml_kem`**: `generate_ml_kem_768`, `MlKem768PublicKey`
  (`from_bytes` validates the key, `encapsulate`) and `MlKem768PrivateKey`
  (from the 64-byte seed or the 2400-byte expanded key; `decapsulate` checks
  the 1088-byte ciphertext length). Private keys are zeroized and their
  `Debug` output is redacted.
- **Added: `jose::hybrid`**, the KEK derivation of the
  `ECDH-ES+MLKEM768+A256KW` and `ECDH-1PU+MLKEM768+A256KW` envelopes: the
  ML-KEM shared secret is appended to the ECDH secret (`Z = Ze ‖ Zs ‖ K`,
  NIST SP 800-56C r2) and SHA-256 of the ML-KEM ciphertext is bound into the
  Concat KDF. Breaking either X25519 or ML-KEM alone does not recover the KEK.
- **Added: `KeyType::MlKem768`** (`"ML-KEM-768"`). It is not a key-agreement
  curve, so `key_agreement_curve()` is `None` and classical DIDComm never
  selects it. It is declared after `Unknown` so no discriminant moves.

## [0.5.0] - 2026-12-02

the pre-#322 ECDH-1PU KEK functions are gone (#1200)

**Breaking (R3.6).** Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- **Removed: `jose::ecdh::derive_key_1pu_recipient_legacy`** (no callers; it served the decrypt fallback
  removed in affinidi-messaging-didcomm 0.15.9) and **`jose::ecdh::derive_sender_key_1pu_legacy`**.
- **Removed from the public API: `jose::concat_kdf::concat_kdf_1pu_legacy`** (pre-#322, non-conformant). It is
  now `#[cfg(test)] pub(crate)`, so the known-answer tests that pin the length-prefix difference keep running.

## [0.4.0] - 2026-11-17

verify functions share one result shape; the deprecated `p256::verify` is gone (#1143)

**Breaking (R3.6).** Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

- **Removed: `p256::verify`** (`Result<bool>`, deprecated in 0.3.4). Use
  `p256::verify_signature`, which returns `Ok(())` for a signature that
  verifies and `CryptoError::Verification` for one that does not.
- **Changed: a malformed ML-DSA or SLH-DSA signature is `CryptoError::Decoding`**
  (it was `CryptoError::KeyError`), the classification P-256 already used: a
  wrong-length or undecodable signature is malformed input, not a key problem.
  An invalid public key is still `KeyError`, and a signature that does not
  verify is `Verification`. Callers that matched `KeyError` to detect a
  malformed signature must match `Decoding`.
- Every verify function in this crate now returns `Result<(), CryptoError>`
  with `CryptoError::Verification` for a signature that does not verify.
  The JOSE verifiers (`jose::signing::verify*`, `JwsVerifier`) keep reporting
  every failure, including a malformed key or signature, as `Verification`,
  which is what DIDComm maps to its own verification error.
- Ed25519 verification is strict everywhere (shipped in 0.3.4).
- Moves to affinidi-encoding 0.2 (its types are in this crate's public API).

## [0.3.4] - 2026-11-15

one verify-result shape and one Ed25519 policy (non-breaking part of #1143)

**Behaviour changes (R3.6).** Released as a patch: no signature changes and
nothing removed. Consumers should still read this list.

- **Changed: strict Ed25519 for JWS.** `jose::signing::verify` (and the
  `jose::traits::Ed25519` `JwsVerifier`, DIDComm's `jws::verify_ed25519` and
  everything else built on them) now uses `ed25519-dalek`'s
  `verify_strict`, the policy data-integrity, TSP and OpenID4VC already
  used. It refuses small-order public keys and small-order `R` points, which
  plain `verify` accepted. **A non-canonical or crafted signature that used to
  verify is now refused**; signatures from any RFC 8032 signer verify as
  before (the JOSE golden vectors are unchanged). No JWS interop test needed
  the lenient check, so there is no lenient exception.
- **Changed: ML-DSA and SLH-DSA report a failed verification as
  `CryptoError::Verification`.** `ml_dsa::verify_ml_dsa_44/65/87` and
  `slh_dsa::verify_slh_dsa_sha2_128s` returned `CryptoError::KeyError("…
  verification failed")` for a signature that does not verify. A malformed
  key or signature is still `KeyError`. Callers that matched on `KeyError` to
  detect a bad signature must match `Verification`.
- **Added:** `p256::verify_signature`, returning `Result<()>` with
  `CryptoError::Verification` for a signature that does not verify, the shape
  every other verify function here has. `p256::verify` (`Result<bool>`) is
  **deprecated** in its favour and otherwise unchanged.
- Changing the existing signatures (`p256::verify` to `Result<()>`) and the
  other breaking parts of #1143 wait for affinidi-crypto 0.4: the published
  `trust-tasks-proof` 0.39 requires affinidi-crypto 0.3 and
  affinidi-did-resolver-cache-sdk 0.8 and mixes their types, so a 0.4 cascade
  (which reaches did-common and cache-sdk) cannot build in this workspace
  until it moves.

## [0.3.3] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `zeroize` 1 -> 1.8.

## [0.3.2] - 2026-11-15

public JWKs drop `"d": null`; multikeys are length-checked

**Behaviour changes (R3.6).** Released as a patch: signatures are unchanged,
and every change makes output spec-conformant or refuses input that was
already unusable. Consumers should still read this list.

- **Wire format (#1054):** `ECParams.d` and `OctectParams.d` are
  `#[serde(default, skip_serializing_if = "Option::is_none")]`. A public JWK
  (from `public_jwk`, `JWK::from_multikey`, ...) now serializes with **no**
  `d` member; it used to carry `"d": null`, which RFC 7517/7518 parsers may
  reject. Deserializing is unchanged: a missing `d` and `"d": null` both give
  `None`. **Anything that hashes or signs a serialized public `JWK`** (a DID
  document with `publicKeyJwk`, a `did:jwk` built by serializing a `JWK`)
  produces different bytes from earlier versions for the same key.
- **Stricter (#1056):** `JWK::from_multikey` decodes through
  `affinidi_encoding::decode_multikey_checked`. It accepts only base58btc
  (`z`) multikeys (it used to take any multibase), and refuses a key whose
  length is not its codec's — EC keys must be compressed, as the Multikey
  format requires (an uncompressed P-256 multikey used to be accepted). A
  truncated Ed25519/X25519 multikey used to give a JWK with a short `x`.
- **Stricter:** `ed25519::public_jwk` and `ed25519::x25519_public_jwk` return
  `KeyError` unless given exactly 32 bytes.
- **Changed:** `did_key::did_key_to_ed25519_pub`, `bls12381::did_key_to_g2_pub`
  and `ed25519::ed25519_public_to_x25519` decode through `affinidi-encoding`
  instead of hand-rolled copies. Same results and error variants (framing
  errors are `Decoding`, a wrong codec or length is `KeyError`); messages
  differ slightly.
- **Dependencies:** drops `base58` and `multibase`; requires
  `affinidi-encoding` 0.1.7.


## [0.3.1] - 2026-11-13

`p256::verify` reports a malformed signature as `Decoding`

**Behaviour change (R3.6).** `p256::verify` returns `CryptoError::Decoding`
for a signature that is not a valid 64-byte `r || s` encoding. It returned
`CryptoError::KeyError`, the variant for an invalid public key, so callers
could not tell the two apart. A bad public key is still `KeyError`, and a
well-formed signature that does not verify is still `Ok(false)`.

- Docs: the crate docs list P-521 among the generated key types, and the
  `jose` feature comment no longer says key agreement is still to come.

## [0.3.0] - 2026-11-13

key pairs wipe themselves when dropped

### Breaking

- **Changed:** every `KeyPair` (`ed25519`, `p256`, `p384`, `p521`,
  `secp256k1`, `ml_dsa`, `slh_dsa`) is now `ZeroizeOnDrop`: dropping it wipes
  `private_bytes` and, where there is one, the JWK (`d` included). The fields
  stay public for reads and the types keep `Clone`, but because they now
  implement `Drop`, a field can no longer be moved out (`kp.private_bytes`,
  `kp.jwk` by value is error E0509).
- **Added:** `KeyPair::into_parts()` moves the fields out without copying the
  private key, into a new per-module `KeyPairParts` (`#[non_exhaustive]`,
  public fields, `Debug` redacts the private key) whose `private_bytes` is a
  `Zeroizing<Vec<u8>>`. `into_private_bytes()` and, for key pairs with a JWK,
  `into_jwk()` take one part.
- **Changed:** derived secrets are returned in `Zeroizing` buffers, so they
  are wiped when the caller drops them:
  - `PrivateKeyAgreement::diffie_hellman` → `Zeroizing<Vec<u8>>`
  - `ecdh::derive_key_es`, `derive_key_es_recipient`, `derive_key_1pu`,
    `derive_key_1pu_recipient`, `derive_key_1pu_recipient_legacy` →
    `Zeroizing<Vec<u8>>`
  - `ecdh::derive_sender_key`, `derive_sender_key_1pu`,
    `derive_sender_key_1pu_legacy` → `Zeroizing<[u8; 32]>`
  - `concat_kdf::concat_kdf`, `concat_kdf_1pu`, `concat_kdf_1pu_legacy` →
    `Zeroizing<Vec<u8>>`
  - `aes_kw::unwrap` → `Zeroizing<Vec<u8>>`
  - the `KeyWrap::unwrap` and `KeyDerivation::derive` trait methods (and the
    `A256Kw` / `ConcatKdf` implementations) → `Zeroizing<Vec<u8>>`

### Migration

- Taking the private key or JWK out of a key pair:

  ```rust
  // 0.2
  let kp = affinidi_crypto::p256::generate(None)?;
  let holder = Holder { private: kp.private_bytes, jwk: kp.jwk };

  // 0.3
  let mut parts = affinidi_crypto::p256::generate(None)?.into_parts();
  let holder = Holder {
      // moves the buffer out of the Zeroizing wrapper; nothing is copied
      private: std::mem::take(&mut *parts.private_bytes),
      jwk: parts.jwk,
  };
  ```

  Keep `parts.private_bytes` (or `kp.into_private_bytes()`) as a
  `Zeroizing<Vec<u8>>` where the holder can store it that way. Reading
  through a borrow (`&kp.private_bytes`, `kp.public_bytes.clone()`,
  `&kp.jwk`) is unchanged.
- The `Zeroizing` returns dereference to the old types, so code that passes
  them on by reference (`&kek`, `kek.as_slice()`, `cek.len()`) compiles as
  before. Drop any `Zeroizing::new(..)` wrapper the caller added around them,
  which would now nest. Code that needs the plain type writes `*kek` (or
  `kek.to_vec()` to copy deliberately); comparisons in tests compare
  `*value` with the expected `Vec`.
- No behaviour or output changes: key generation, the KDF, key wrap and ECDH
  produce the same bytes as 0.2.12.
- Released on its own: the other workspace crates still require
  `affinidi-crypto` 0.2 and build against the published 0.2.12 until they move
  to 0.3 in a following release.

## [0.2.12] - 2026-11-12

key pairs print without their private key; Concat KDF takes any whole-byte length

- **Changed:** every generated key pair (`ed25519`, `p256`, `p384`, `p521`,
  `secp256k1`, `ml_dsa`, `slh_dsa` `KeyPair`) derived `Debug`, so `{:?}`
  printed `private_bytes` in full. `Debug` is now hand-written: it prints
  `private_bytes: "<redacted>"` and every other field as before (the JWK
  already printed its `d` as `<redacted>`).
- **Added:** `Zeroize` for every `KeyPair`. `zeroize()` wipes `private_bytes`
  and, where there is one, the JWK. The types keep `Clone` and their public
  fields and gain no `Drop`, because callers in this workspace and downstream
  move `private_bytes` out into their own zeroizing containers, which a `Drop`
  impl would forbid. A holder that keeps the key pair calls `zeroize()`.
- **Changed:** key generation and conversion no longer leave copies of the
  private key behind: the generators move `private_bytes` instead of cloning
  it, `generate_x25519` wipes the Ed25519 key it derives from, and
  `ed25519_private_to_x25519` wipes the SHA-512 expansion. The ECDH-ES and
  ECDH-1PU KEK derivations wipe `Ze`, `Zs`, `Ze || Zs` and the KDF output they
  copy the KEK from; AES key wrap wipes its working registers;
  `A256CBC-HS512` builds its AES key straight from the CEK slice.
- **Changed:** the AES key-unwrap integrity check compares in constant time,
  like the `A256CBC-HS512` tag check.
- **Fixed:** `concat_kdf`, `concat_kdf_1pu` and `concat_kdf_1pu_legacy` ran a
  single SHA-256 round, so `key_len_bits` above 256 panicked on the slice, and
  a length that was not a whole number of bytes was rounded down while the
  unrounded value went into SuppPubInfo. They now run the SP 800-56A counter
  loop, so any whole-byte length up to the new `MAX_KEY_LEN_BITS` (16384)
  works, e.g. 512 bits for direct key agreement with `A256CBC-HS512`. Zero,
  a length that is not a multiple of 8, or one above the maximum returns
  `CryptoError::KeyDerivation`. Output for 1 to 256 bits is unchanged (the
  known-answer tests still hold). The ES and 1PU variants share one
  implementation.
- **Compatibility (R3.6):** no signature change. `Debug` text of the key
  pairs shows `<redacted>` where the private key was. `concat_kdf*` return an
  error where they panicked before. Return types of `diffie_hellman`, the
  `derive_*` functions and `aes_kw::unwrap` stay plain `Vec<u8>` / `[u8; 32]`;
  callers that hold them should wrap them in `Zeroizing`.

## [0.2.11] - 2026-10-11

A128GCM / A256GCM content encryption

`jose` gains AES-GCM content encryption: `jose::gcm` (free functions) and the
`A128Gcm` / `A256Gcm` implementations of `ContentEncryption`. These are the JWE
`enc` values OpenID4VP 1.0 and HAIP use for an encrypted authorization response
(`direct_post.jwt`), where `ECDH-ES` direct key agreement derives the CEK —
`jose::ecdh::derive_key_es_recipient` with the `enc` value as the AlgorithmID,
which RFC 7518 Appendix C's vector now pins. 96-bit IV, 128-bit detached tag.

Additive: no existing API changes. `aes-gcm` 0.11 joins the `jose` feature, on
the same `aes` 0.9 as the CBC and key-wrap code. Tests: RFC 7516 Appendix A.1
(A256GCM), the GCM specification's test case 4 (A128GCM), RFC 7518 Appendix C
(the ECDH-ES direct CEK), tamper and length refusals.

## [0.2.10] - 2026-10-01

drop `rand_core` 0.6, `getrandom` 0.4 on wasm

No behaviour change and no public API change. `rand_core` 0.6 was declared but
no longer imported — every RNG call already goes through `rand` 0.10 — so it is
removed. The wasm32 `getrandom` pin moves from 0.2 (`js`) to 0.4 (`wasm_js`),
the version `rand` 0.10 actually uses.

## [0.2.9] - 2026-09-07

RustCrypto digest 0.11 generation

`sha2` 0.11, `hmac` 0.13, `aes` 0.9, `cbc` 0.2.

No behaviour change and no public API change: these are private dependencies
here, which is what lets each crate move on its own schedule. Verified by
`cargo tree`/grep that no RustCrypto type appears in a public signature anywhere
in the workspace.

The API changes were renames, all in JOSE:

- `cipher` 0.5 renamed the block traits: `BlockEncrypt`/`BlockDecrypt` →
  `BlockCipherEncrypt`/`BlockCipherDecrypt` (AES-KW), and
  `BlockEncryptMut`/`BlockDecryptMut` → `BlockModeEncrypt`/`BlockModeDecrypt`
  (CBC content encryption). The `encrypt_block`/`decrypt_block` methods
  themselves are unchanged.
- The padded-vec helpers lost their `_mut` suffix: `encrypt_padded_vec_mut` →
  `encrypt_padded_vec`.
- `new_from_slice` moved from the `Mac` trait to `KeyInit`.
- hybrid-array deprecated `Array::from_mut_slice` in favour of `TryFrom`. AES-KW
  operates on a fixed `[u8; 16]`, so this now uses the infallible array
  conversion and the length is checked at compile time rather than panicking at
  runtime on a mismatch.

76 tests green, including the AES-KW and CBC-HMAC round-trips that exercise
every one of the above.

## [0.2.8] - 2026-08-23

dependency refresh

- Bumps `base64` 0.22 → 0.23.
- No source or API change; the bumps are declaration-only and the crate
  compiles unmodified against them. Bumped workspace-wide in the same
  change so no two versions of these crates are compiled side by side.

## [0.2.7] - 2026-08-02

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

## [0.2.6] - 2026-07-31

**`PrivateKeyAgreement::X25519` now holds `[u8; 32]` instead of an
`x25519_dalek::StaticSecret`.** Holding the dalek type put the x25519-dalek
major version in this crate's *public API*, so every dalek bump was a breaking
change for every consumer — the reason this upgrade needed cross-repo
coordination at all. Raw bytes make the API dalek-agnostic, and unlike the
`#[zeroize(skip)]` `StaticSecret` it replaces, the scalar is now actually
zeroized on drop. The `StaticSecret` is rebuilt at the point of use, so ECDH is
bit-identical — locked by the existing `ecdh_1pu_x25519_kek_golden` KAT.

`PublicKeyAgreement::X25519` already held raw bytes and is unchanged.

Moves to **curve25519-dalek 5** (`ed25519-dalek` 2 -> 3, `x25519-dalek` 2 -> 3),
which brings rand_core 0.10 and signature 3 with it. rand 0.10 renamed `OsRng`
to `SysRng` *and* made it fallible (`TryRng<Error = SysError>`), so it no longer
satisfies dalek's `CryptoRng` bound; key generation moves to `rand::rng()`.

Patch bump, per [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md) point 3: `vta-sdk` pins this crate through
`[patch.crates-io]`, and a minor bump would break the redirect and pull a second
copy from crates.io.

## [0.2.5] - 2026-07-16

Adds `jose::signing::verify_secp256k1` — ECDSA secp256k1 signature verification
(JWS `alg: ES256K`), accepting compressed or uncompressed SEC1 public points —
and enables the k256 `ecdsa` feature. Additive (verify-only); locked by a
deterministic RFC 6979 golden vector plus roundtrip KATs. Patch bump keeps the
`[patch.crates-io]` redirect valid — see
[ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md).

## [0.2.4] - 2026-07-04

Adds `KeyType::key_agreement_curve() -> Option<Curve>` (gated on the `jose`
feature) — the single source of truth for the secrets-resolver `KeyType` →
JOSE `Curve` mapping. Every DIDComm pack/unpack path in the workspace now
routes its sender/recipient key-agreement curve selection through this one
method instead of re-implementing the match, so the paths can never diverge.
The mapping is exhaustive with no wildcard arm, so a future `KeyType` variant
is a compile error until it is explicitly classified as key-agreement-capable
or not. Additive (verify-only new method); patch bump keeps the
`[patch.crates-io]` redirect valid — see
[ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md).

## [0.2.3] - 2026-06-30

Adds `jose::signing::verify_p256` — ECDSA P-256 signature verification over
SHA-256 (JWS `alg: ES256`), accepting compressed or uncompressed SEC1 public
points. Additive (verify-only); locked by a deterministic RFC 6979 golden
vector in `jose::kat`. Patch bump (additive) keeps the `[patch.crates-io]`
redirect valid — see [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md).

## [0.2.2] - 2026-06-13

Semver wave (W7/W8 — release W11). `CryptoError` and `Params` are now
`#[non_exhaustive]`, and `JWK` / `ECParams` / `OctectParams` / `KeyPair` are
`#[non_exhaustive]` with `new(..)` constructors (fields stay public for reads).
Patch bump (not minor) so the `[patch.crates-io]` redirect keeps resolving for
external consumers — see [ADR 0003](../../../docs/adr/0003-public-api-semver-policy.md)
and [the migration guide](../../../docs/migration/2026-06-semver-wave.md).

## [0.2.1] - 2026-06-13

RNG hygiene (W4): the PQC key generators (ML-DSA, SLH-DSA) now seed a CSPRNG
directly from the OS (`StdRng::try_from_rng(&mut SysRng)`) instead of the
thread-local RNG. The `thread_rng` feature is dropped from the `rand` (0.10)
dependency in favour of `sys_rng` + `std_rng`. No public API change.

## [0.2.0] - 2026-06-06

**Breaking release.** Adds P-384/P-521 key agreement and makes the
key-agreement enums `#[non_exhaustive]` — the major-version bump is taken
once, now, so that every *future* curve or key addition is a non-breaking
patch.

> **Coordination note (vta-sdk):** the `0.1 → 0.2` bump un-unifies any
> external crate that pins `affinidi-crypto = "0.1"` from the workspace
> `[patch.crates-io]` redirect. `vta-sdk` (used by the mediator and
> mediator-setup) does this, so those two crates will not build until a
> `vta-sdk` release that depends on `affinidi-crypto 0.2` is published and
> their `vta-sdk` pin is bumped. All other crates are unaffected.

- **Added P-384 and P-521 key agreement (#357).** `jose::key_agreement`
  now supports ECDH on the NIST P-384 and P-521 curves alongside X25519,
  P-256 and secp256k1: new `Curve::P384`/`Curve::P521` variants, matching
  `PublicKeyAgreement`/`PrivateKeyAgreement` variants, and full
  `generate`/`from_raw_bytes`/`from_jwk`/`to_jwk`/`diffie_hellman` support.
  The ConcatKDF/key-wrap/content-encryption stack is curve-agnostic, so
  ECDH-1PU (authcrypt) and ECDH-ES (anoncrypt) work on the new curves
  unchanged (uniform `A256KW` + `A256CBC-HS512`); KAT roundtrips added for
  both. New `p521` key-generation module (`affinidi_crypto::p521`) mirroring
  `p384`, plus JWK `crv: "P-521"` parsing. New `p521` feature (on by
  default); the `p384`/`p521` features now also enable the `ecdh`
  capability, and the `jose` feature now pulls `p384` + `p521`. Added
  `PublicKeyAgreement::to_public_bytes()` (raw/compressed-SEC1 bytes) so
  callers no longer match on the curve enum themselves.
- **BREAKING:** `Curve`, `PublicKeyAgreement` and `PrivateKeyAgreement` are
  now `#[non_exhaustive]`. External code matching them must add a wildcard
  arm; in return, future variant additions are non-breaking. (`KeyType` is
  deliberately left exhaustive so the secrets-resolver encode/decode paths
  still fail to compile if a new key type is unhandled.)

## [0.1.12] - 2026-06-04

- **FIX (#348):** Tightened the `affinidi-encoding` dependency from the
  loose `"0.1"` to `"0.1.4"`. The `bls12381` module (added in 0.1.11)
  imports `affinidi_encoding::BLS12381_G2_PUB`, which only exists from
  `affinidi-encoding 0.1.4`. The loose requirement let a fresh resolve
  against an existing lock keep `affinidi-encoding` at a `0.1.x < 0.1.4`,
  breaking the build with `unresolved import ...::BLS12381_G2_PUB` for
  external consumers. The workspace `[patch.crates-io]` redirect masked
  this in-tree. No API change.

## [0.1.11] - 2026-06-01

- **FEATURE (#346):** BLS12-381 G2 `did:key` support for BBS+ issuer
  keys. Adds `KeyType::Bls12381G2` and a new `bls12381` module that
  encodes a G2 public key as a `did:key` (multicodec `0xeb`). Requires
  `affinidi-encoding >= 0.1.4` for the `BLS12381_G2_PUB` codec constant.

## [0.1.10] - 2026-06-01

- **FEATURE (#327, `jose`):** Added
  `jose::ecdh::derive_sender_key_1pu_legacy`, the sender-side counterpart
  to `derive_key_1pu_recipient_legacy`. Interop/testing only — reproduces
  the pre-#322 unprefixed-tag KEK so a node can synthesise legacy JWEs to
  exercise its decrypt fallback. Completes the surface didcomm needs to
  drop its bespoke crypto (PR 5d).

## [0.1.9] - 2026-06-01

- **FEATURE — `jose` key agreement + ECDH derivation (#327, off by
  default).** Builds on 0.1.8, completing the curve-bearing half of the
  JOSE port from `affinidi-messaging-didcomm`.
  - `jose::key_agreement` — `Curve` (X25519 / P-256 / secp256k1) plus
    `PublicKeyAgreement` / `PrivateKeyAgreement` / `EphemeralKeyPair`,
    with `from_raw_bytes`, `public_key`, `diffie_hellman`, and JWK
    `to_jwk` / `from_jwk`. Curves are runtime-dispatched (a message picks
    its curve at runtime); adding one is a localized change here — all
    derivation/KDF/wrap/AEAD code stays curve-agnostic over the raw
    shared secret.
  - `jose::ecdh` — `derive_key_es` / `derive_key_1pu` (+ recipient and
    `_legacy` variants and the `derive_sender_key*` helpers) combining
    key agreement with the Concat KDF from 0.1.8.
  - KATs now include the ECDH-1PU KEK over X25519, asserting the **same**
    golden as the didcomm harness (PR #336) — proving key agreement +
    Concat-KDF-1PU port byte-identically end to end — plus ECDH-ES and
    JWK round-trips across all three curves.
  - New `CryptoError::KeyAgreement` variant. The `jose` feature now also
    enables the `p256` / `k256` features, and those crates gain the
    `ecdh` cargo feature. Still **off by default**.

## [0.1.8] - 2026-06-01

- **FEATURE — `jose` module (#327, off by default).** Adds the JOSE
  crypto primitives previously hand-rolled in
  `affinidi-messaging-didcomm`, as the first code-bearing step of the
  centralization in `docs/adr/0001`. This release lands the **stateless**
  primitives plus an extensible trait layer; ECDH key agreement / curve
  types follow in a later PR.
  - `jose::aes_kw` — AES-256 Key Wrap (RFC 3394).
  - `jose::content_encryption` — A256CBC-HS512.
  - `jose::concat_kdf` — JOSE Concat KDF for ECDH-ES and ECDH-1PU
    (including the #322-correct length-prefixed `cc_tag`, plus a
    `_legacy` variant for the decrypt-fallback migration path).
  - `jose::signing` — Ed25519 (EdDSA).
  - `jose::traits` — one trait per JOSE role (`KeyWrap`,
    `ContentEncryption`, `KeyDerivation`, `JwsSigner`/`JwsVerifier`) with
    concrete impls (`A256Kw`, `A256CbcHs512`, `ConcatKdf`, `Ed25519`)
    carrying their JOSE `alg`/`enc` identifiers — the open-for-extension
    seam for new curves/AEADs/sig-algs and future PQC.
  - Known-answer tests assert the **same** vectors as the didcomm harness
    (PR #336) plus the RFC 3394 §4.6 spec vector, proving the port is
    byte-identical.
  - New `CryptoError` variants: `KeyDerivation`, `KeyWrap`,
    `ContentEncryption`, `Signing`, `Verification`.
  - Gated behind the new `jose` feature (pulls `aes` / `cbc` / `hmac` /
    `subtle` and enables `ed25519`); **off by default**, so existing
    dependents are unaffected.

## [0.1.7] - 2026-05-28

- **SECURITY (HIGH):** Redact the private `d` scalar in `Debug` output for
  `ECParams` (P-256 / P-384 / secp256k1) and `OctectParams` (Ed25519 /
  X25519). Both structs derived `Debug`, so any `{:?}` format of a JWK
  that carried a private key would print the base64url private scalar
  verbatim — `ZeroizeOnDrop` covered heap lifetime but not the print-side
  leak. Manual `Debug` impls now print the public coordinates and render
  `d` as `<redacted>` when present. Regression test asserts the private
  scalar never appears in formatted output.

## [0.1.6] - 2026-05-24

- **FIX:** Build against stable `ml-dsa 0.1.0`. The `KeyGen` trait was
  removed from `ml-dsa`'s root module between `0.1.0-rc.8` and the
  `0.1.0` stable release; switched the six callsites to
  `SigningKey::<P>::from_seed()` and pinned the dependency to
  `0.1.0`. No public-API change — `generate_ml_dsa_{44,65,87}`,
  `sign_ml_dsa_{44,65,87}`, `verify_ml_dsa_{44,65,87}`, and
  `MlDsaExpandedKey::from_seed` keep the same signatures and produce
  the same bytes (NIST ACVP keygen KATs unchanged).
- **HARDENING:** Locked `slh-dsa` to exactly `=0.2.0-rc.5`. The crate
  is still pre-release upstream; an exact pin prevents the same kind
  of rc-to-rc API drift that just bit `ml-dsa`. To be relaxed when
  `slh-dsa 0.2.0` ships stable.

## [0.1.5] - 2026-04-20

- **FEATURE:** `did_key` module (behind the `ed25519` feature) adds a
  raw-bytes API for apps doing HPKE, sealed transfer, or other non-
  DIDComm key agreement:
  - `ed25519_pub_to_did_key(&[u8; 32]) -> String` encodes an Ed25519
    public key as a `did:key:z6Mk…` identifier.
  - `did_key_to_ed25519_pub(&str) -> Result<[u8; 32], CryptoError>`
    decodes a `did:key:z6Mk…` string, validating the `did:key:`
    prefix, multibase `z`, Ed25519-pub multicodec, and 32-byte length.
  - `ed25519_pub_to_x25519_bytes(&[u8; 32]) -> Result<[u8; 32],
    CryptoError>` derives the X25519 public key from an Ed25519 public
    key without round-tripping through a multikey string.
  The existing multikey-string helpers in `ed25519.rs` are retained
  for multikey-native callers such as `affinidi-secrets-resolver`.
- **TESTS:** Backfilled `ed25519_public_to_x25519` coverage — parity
  check vs. the new `did_key::ed25519_pub_to_x25519_bytes`, plus the
  three error paths (missing `z` multibase prefix, wrong multicodec,
  wrong payload length).
- **DOCS:** Crate-level docs and README now advertise the post-quantum
  features (ML-DSA / SLH-DSA) and the new `did:key` raw-bytes helpers.
- **HYGIENE:** Dropped the unused direct `rand_core` 0.10 dep —
  transitively pulled in via `ml-dsa` / `slh-dsa`'s own `rand_core`
  feature, never imported here.

## [0.1.4] - 2026-04-18

- **FEATURE:** `post-quantum` Cargo feature (off by default) with
  `ml-dsa` and `slh-dsa` sub-flags. Adds:
  - `ml_dsa` module (FIPS 204): `generate_ml_dsa_{44,65,87}`,
    `sign_ml_dsa_{44,65,87}`, `verify_ml_dsa_{44,65,87}`. Private-key
    representation is the 32-byte seed `xi`.
  - `slh_dsa` module (FIPS 205 SHA2-128s):
    `generate_slh_dsa_sha2_128s`, `sign_slh_dsa_sha2_128s`,
    `verify_slh_dsa_sha2_128s`.
  - `MlDsaExpandedKey` enum exposes the pre-expanded primitive for
    caching (amortises the ~80–100 µs expansion cost over many signs).
- **FEATURE:** `KeyType` gains `MlDsa44`, `MlDsa65`, `MlDsa87`, and
  `SlhDsaSha2_128s` variants under the respective features. Enum is
  `#[non_exhaustive]`.
- **TESTS:** NIST ACVP known-answer vectors pinned for ML-DSA-44/65/87
  keygen via SHA-256 of the full expected public key, plus a full KAT
  for SLH-DSA-SHA2-128s keygen (`slh_keygen_internal` validated
  against the FIPS 205 reference).
- **SECURITY:** ml-dsa and slh-dsa built with their upstream `zeroize`
  features; internal ExpandedSigningKey wipes matrix on drop.
  Intermediate B32 seed buffers wrapped in `zeroize::Zeroizing`.

## [0.1.2] - 2026-04-17

prior releases

(No CHANGELOG recorded for earlier 0.1.x releases.)
