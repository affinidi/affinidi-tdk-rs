//! Per-cryptosuite operations.
//!
//! Each cryptosuite gets its own ZST impl of [`CryptoSuiteOps`]. The
//! [`CryptoSuite`] enum in [`crate::crypto_suites`] delegates to these
//! impls via a single `match` in its method bodies — so adding a new
//! suite is:
//!
//! 1. Add an enum variant in `crypto_suites.rs`.
//! 2. Add a new impl of `CryptoSuiteOps` here.
//! 3. Add one arm to [`CryptoSuite::ops`] that routes to the new impl,
//!    and list the variant in `CryptoSuite::COMPILED`.
//!
//! No registry and no dynamic dispatch in the hot path — the enum
//! delegates to a static `&'static dyn CryptoSuiteOps` and the compiler
//! can devirtualise where profitable.

use affinidi_secrets_resolver::secrets::KeyType;

use crate::DataIntegrityError;
use crate::crypto_suites::CryptoSuite;

/// The hash a cryptosuite applies to the canonical proof configuration and
/// the canonical document (and, for RDFC suites, the hash RDFC-1.0 labels
/// blank nodes with).
pub use affinidi_rdf_encoding::rdfc1::HashAlgorithm;

/// How a cryptosuite encodes its `proofValue`, as a multibase string.
///
/// The cryptosuite's specification fixes it: the EdDSA, ECDSA and earlier
/// suites use base58btc (`z`); W3C Quantum-Resistant Cryptosuites v1.0 says
/// its `proofValue` MUST be "encoded using the base-64-url-nopad header and
/// alphabet" (`u`), for its `mldsa44-*` and `mldsa65-*` suites alike.
///
/// This governs signing only. Verification decodes `proofValue` by its
/// multibase header, whatever the suite, so a `u` proof from another
/// implementation and a `z` `mldsa44-*` proof signed by 0.10.1 or earlier
/// (before those suites moved to `u`) both verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProofValueEncoding {
    /// Multibase base58btc, header `z`.
    Base58Btc,
    /// Multibase base64url without padding, header `u`.
    Base64UrlNoPad,
}

impl ProofValueEncoding {
    /// Encodes signature bytes as a multibase string.
    pub fn encode(self, signature: &[u8]) -> String {
        let base = match self {
            Self::Base58Btc => multibase::Base::Base58Btc,
            Self::Base64UrlNoPad => multibase::Base::Base64Url,
        };
        multibase::encode(base, signature)
    }
}

/// Canonicalization algorithm used by a cryptosuite.
///
/// `Custom` is a marker variant: cryptosuites that do canonicalization
/// out-of-band (BBS-2023's selective-disclosure pipeline is the only
/// current example) use it to signal "don't route through the standard
/// JCS/RDFC hash-then-sign path." The per-suite [`CryptoSuiteOps`]
/// implementation is expected to handle verification itself.
///
/// Future non-JCS/non-RDFC suites (COSE, CBOR-based schemes) may
/// warrant a callback-based variant; at that point this enum will gain
/// a `Callback(...)` arm. The `#[non_exhaustive]` attribute makes that
/// additive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Canonicalization {
    /// RFC 8785 JSON Canonicalization Scheme.
    Jcs,
    /// W3C RDF Dataset Canonicalization (RDFC-1.0).
    Rdfc,
    /// Cryptosuite-specific canonicalization handled out-of-band
    /// (e.g. BBS-2023's selective-disclosure pipeline).
    Custom,
}

/// Behaviour shared by every Data Integrity cryptosuite.
///
/// Implementors are typically ZSTs (`struct Foo;`) registered in the
/// match at [`CryptoSuite::ops`]. The trait is intentionally small —
/// signing is always driven by [`crate::signer::Signer`], so only the
/// verify + metadata surface lives here.
pub trait CryptoSuiteOps: Send + Sync + 'static {
    /// The canonical string identifier used on the wire
    /// (e.g. `"eddsa-jcs-2022"`, `"mldsa44-jcs-2024"`).
    fn name(&self) -> &'static str;

    /// Which canonicalization algorithm this suite uses.
    fn canonicalization(&self) -> Canonicalization;

    /// Key types accepted by this suite. Always non-empty except for
    /// BBS-2023 (which uses BLS12-381 keys not modelled by [`KeyType`]).
    fn compatible_key_types(&self) -> &'static [KeyType];

    /// Verifies a signature.
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError>;

    /// The hash over the canonical proof configuration and document, whose
    /// two digests are concatenated (proof configuration first) and signed.
    /// SHA-256 unless the suite's specification names another.
    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha256
    }

    /// How the suite encodes `proofValue`. Base58btc unless the suite's
    /// specification names another.
    fn proof_value_encoding(&self) -> ProofValueEncoding {
        ProofValueEncoding::Base58Btc
    }

    /// Whether a JCS proof configuration with no `@context` of its own takes
    /// the document's (VC Data Integrity 1.1 `hoistContext`). RDFC suites
    /// always take the document's context when none is given, whatever this
    /// says, because the proof configuration cannot be expanded without one.
    fn hoists_context(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------
// Ed25519 / EdDSA-2022
// ---------------------------------------------------------------------

/// `eddsa-jcs-2022` — EdDSA signatures over JCS-canonicalized documents.
pub struct EddsaJcs2022;
/// `eddsa-rdfc-2022` — EdDSA signatures over RDFC-canonicalized documents.
pub struct EddsaRdfc2022;

/// Maps an `affinidi-crypto` verify error onto the suite's signature failure:
/// a signature that does not verify is `CryptoError::Verification`
/// (`Invalid`); anything else (bad key, malformed or wrong-length signature)
/// is `Malformed`.
fn crypto_verify_error(
    suite: CryptoSuite,
    error: &affinidi_crypto::CryptoError,
) -> DataIntegrityError {
    use crate::SignatureFailure;
    let reason = match error {
        affinidi_crypto::CryptoError::Verification(_) => SignatureFailure::Invalid,
        _ => SignatureFailure::Malformed,
    };
    DataIntegrityError::InvalidSignature { suite, reason }
}

fn eddsa_verify(
    suite: CryptoSuite,
    key: &[u8],
    data: &[u8],
    sig: &[u8],
) -> Result<(), DataIntegrityError> {
    use crate::SignatureFailure;
    use ed25519_dalek::{Signature, VerifyingKey};

    let verifying_key =
        VerifyingKey::try_from(key).map_err(|_| DataIntegrityError::InvalidPublicKey {
            codec: None,
            len: key.len(),
            reason: "invalid Ed25519 public key bytes".to_string(),
        })?;
    let signature =
        Signature::from_slice(sig).map_err(|_| DataIntegrityError::InvalidSignature {
            suite,
            reason: SignatureFailure::Malformed,
        })?;
    verifying_key.verify_strict(data, &signature).map_err(|_| {
        DataIntegrityError::InvalidSignature {
            suite,
            reason: SignatureFailure::Invalid,
        }
    })
}

impl CryptoSuiteOps for EddsaJcs2022 {
    fn name(&self) -> &'static str {
        "eddsa-jcs-2022"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Jcs
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::Ed25519]
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        eddsa_verify(CryptoSuite::EddsaJcs2022, key, data, sig)
    }
}

impl CryptoSuiteOps for EddsaRdfc2022 {
    fn name(&self) -> &'static str {
        "eddsa-rdfc-2022"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Rdfc
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::Ed25519]
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        eddsa_verify(CryptoSuite::EddsaRdfc2022, key, data, sig)
    }
}

// ---------------------------------------------------------------------
// ECDSA / P-256 — ecdsa-jcs-2019
// ---------------------------------------------------------------------

/// `ecdsa-jcs-2019` — ES256 signatures over JCS-canonicalized documents.
///
/// P-256 only; see [`CryptoSuite::EcdsaJcs2019`] for why P-384 is excluded
/// rather than merely unimplemented.
pub struct EcdsaJcs2019;

impl CryptoSuiteOps for EcdsaJcs2019 {
    fn name(&self) -> &'static str {
        "ecdsa-jcs-2019"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Jcs
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::P256]
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        // `data` is the pipeline's `proof_hash || doc_hash`. ECDSA hashes its
        // input as part of signing, so ES256 applies SHA-256 over those 64
        // bytes — unlike Ed25519, which signs them directly. Both match their
        // respective specs; the difference is not a bug to be normalised away.
        affinidi_crypto::p256::verify_signature(key, data, sig)
            .map_err(|e| crypto_verify_error(CryptoSuite::EcdsaJcs2019, &e))
    }
}

// ---------------------------------------------------------------------
// BBS-2023 (selective disclosure)
// ---------------------------------------------------------------------

#[cfg(feature = "bbs-2023")]
/// `bbs-2023` — BBS+ signatures with selective disclosure.
pub struct Bbs2023;

#[cfg(feature = "bbs-2023")]
impl CryptoSuiteOps for Bbs2023 {
    fn name(&self) -> &'static str {
        "bbs-2023"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Custom
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[]
    }
    fn verify(&self, _key: &[u8], _data: &[u8], _sig: &[u8]) -> Result<(), DataIntegrityError> {
        Err(DataIntegrityError::UnsupportedCryptoSuite {
            name: "bbs-2023 verification uses \
                   bbs_2023_transform::verify_derived_proof_with, not CryptoSuiteOps::verify"
                .to_string(),
        })
    }
}

// ---------------------------------------------------------------------
// ML-DSA-44 (FIPS 204) — W3C Quantum-Resistant Cryptosuites v1.0
// ---------------------------------------------------------------------
//
// The spec's `proofValue` is multibase base64url-no-pad (`u`) for every
// suite it defines, ML-DSA-44's included (§ "DataIntegrityProof"; the
// `signed-mldsa44-jcs-2024.json` vector's `proofValue` starts with `u`).
// 0.10.1 and earlier signed these suites base58btc (`z`). Verification
// decodes `proofValue` by its multibase header, so those proofs still
// verify, and must keep verifying: they are already in circulation.

#[cfg(feature = "ml-dsa")]
/// `mldsa44-jcs-2024` — ML-DSA-44 signatures over JCS-canonicalized documents.
pub struct MlDsa44Jcs2024;
#[cfg(feature = "ml-dsa")]
/// `mldsa44-rdfc-2024` — ML-DSA-44 signatures over RDFC-canonicalized documents.
pub struct MlDsa44Rdfc2024;

#[cfg(feature = "ml-dsa")]
fn ml_dsa_44_verify(
    suite: CryptoSuite,
    key: &[u8],
    data: &[u8],
    sig: &[u8],
) -> Result<(), DataIntegrityError> {
    affinidi_crypto::ml_dsa::verify_ml_dsa_44(key, data, sig)
        .map_err(|e| crypto_verify_error(suite, &e))
}

#[cfg(feature = "ml-dsa")]
impl CryptoSuiteOps for MlDsa44Jcs2024 {
    fn name(&self) -> &'static str {
        "mldsa44-jcs-2024"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Jcs
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::MlDsa44]
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        ml_dsa_44_verify(CryptoSuite::MlDsa44Jcs2024, key, data, sig)
    }
    fn proof_value_encoding(&self) -> ProofValueEncoding {
        ProofValueEncoding::Base64UrlNoPad
    }
}

#[cfg(feature = "ml-dsa")]
impl CryptoSuiteOps for MlDsa44Rdfc2024 {
    fn name(&self) -> &'static str {
        "mldsa44-rdfc-2024"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Rdfc
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::MlDsa44]
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        ml_dsa_44_verify(CryptoSuite::MlDsa44Rdfc2024, key, data, sig)
    }
    fn proof_value_encoding(&self) -> ProofValueEncoding {
        ProofValueEncoding::Base64UrlNoPad
    }
}

// ---------------------------------------------------------------------
// ML-DSA-65 (FIPS 204) — W3C Quantum-Resistant Cryptosuites v1.0
// ---------------------------------------------------------------------
//
// The spec's #MLSuitesTable pairs ML-DSA-65 (security category 3) with
// SHA-384, for both halves of the hash and, for rdfc, for RDFC-1.0 itself.
// Its `proofValue` is multibase base64url (`u`), and every `jcs` suite sets
// `hoistContext`.

#[cfg(feature = "ml-dsa")]
/// `mldsa65-jcs-2024` — ML-DSA-65 signatures over JCS-canonicalized
/// documents, hashed with SHA-384.
pub struct MlDsa65Jcs2024;
#[cfg(feature = "ml-dsa")]
/// `mldsa65-rdfc-2024` — ML-DSA-65 signatures over RDFC-canonicalized
/// documents (RDFC-1.0 with SHA-384), hashed with SHA-384.
pub struct MlDsa65Rdfc2024;

#[cfg(feature = "ml-dsa")]
fn ml_dsa_65_verify(
    suite: CryptoSuite,
    key: &[u8],
    data: &[u8],
    sig: &[u8],
) -> Result<(), DataIntegrityError> {
    affinidi_crypto::ml_dsa::verify_ml_dsa_65(key, data, sig)
        .map_err(|e| crypto_verify_error(suite, &e))
}

#[cfg(feature = "ml-dsa")]
impl CryptoSuiteOps for MlDsa65Jcs2024 {
    fn name(&self) -> &'static str {
        "mldsa65-jcs-2024"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Jcs
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::MlDsa65]
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        ml_dsa_65_verify(CryptoSuite::MlDsa65Jcs2024, key, data, sig)
    }
    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha384
    }
    fn proof_value_encoding(&self) -> ProofValueEncoding {
        ProofValueEncoding::Base64UrlNoPad
    }
    fn hoists_context(&self) -> bool {
        true
    }
}

#[cfg(feature = "ml-dsa")]
impl CryptoSuiteOps for MlDsa65Rdfc2024 {
    fn name(&self) -> &'static str {
        "mldsa65-rdfc-2024"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Rdfc
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::MlDsa65]
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        ml_dsa_65_verify(CryptoSuite::MlDsa65Rdfc2024, key, data, sig)
    }
    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha384
    }
    fn proof_value_encoding(&self) -> ProofValueEncoding {
        ProofValueEncoding::Base64UrlNoPad
    }
}

// ---------------------------------------------------------------------
// ML-DSA-87 (FIPS 204)
// ---------------------------------------------------------------------

#[cfg(feature = "ml-dsa")]
/// `mldsa87-jcs-2024` — ML-DSA-87 signatures over JCS-canonicalized documents,
/// hashed with SHA-512.
///
/// Experimental and not defined by W3C Quantum-Resistant Cryptosuites v1.0,
/// whose ML-DSA-87 rows are commented out of the draft: the name follows that
/// spec's pattern and the hash its Table 3 (category 5 → SHA-512).
/// `proofValue` is base58btc (`z`), as this suite has signed since it was
/// added, not the draft's base64url (`u`): the suite is TDK-defined, so
/// changing its encoding would gain no interoperability.
pub struct MlDsa87Jcs2024;

#[cfg(feature = "ml-dsa")]
impl CryptoSuiteOps for MlDsa87Jcs2024 {
    fn name(&self) -> &'static str {
        "mldsa87-jcs-2024"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Jcs
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::MlDsa87]
    }
    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha512
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        affinidi_crypto::ml_dsa::verify_ml_dsa_87(key, data, sig)
            .map_err(|e| crypto_verify_error(CryptoSuite::MlDsa87Jcs2024, &e))
    }
}

// ---------------------------------------------------------------------
// SLH-DSA-SHA2-128s (FIPS 205)
// ---------------------------------------------------------------------

#[cfg(feature = "slh-dsa")]
/// `slhdsa128-jcs-2024` — SLH-DSA-SHA2-128s over JCS-canonicalized documents.
pub struct SlhDsa128Jcs2024;
#[cfg(feature = "slh-dsa")]
/// `slhdsa128-rdfc-2024` — SLH-DSA-SHA2-128s over RDFC-canonicalized documents.
pub struct SlhDsa128Rdfc2024;

#[cfg(feature = "slh-dsa")]
fn slh_dsa_verify(
    suite: CryptoSuite,
    key: &[u8],
    data: &[u8],
    sig: &[u8],
) -> Result<(), DataIntegrityError> {
    affinidi_crypto::slh_dsa::verify_slh_dsa_sha2_128s(key, data, sig)
        .map_err(|e| crypto_verify_error(suite, &e))
}

#[cfg(feature = "slh-dsa")]
impl CryptoSuiteOps for SlhDsa128Jcs2024 {
    fn name(&self) -> &'static str {
        "slhdsa128-jcs-2024"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Jcs
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::SlhDsaSha2_128s]
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        slh_dsa_verify(CryptoSuite::SlhDsa128Jcs2024, key, data, sig)
    }
}

#[cfg(feature = "slh-dsa")]
impl CryptoSuiteOps for SlhDsa128Rdfc2024 {
    fn name(&self) -> &'static str {
        "slhdsa128-rdfc-2024"
    }
    fn canonicalization(&self) -> Canonicalization {
        Canonicalization::Rdfc
    }
    fn compatible_key_types(&self) -> &'static [KeyType] {
        &[KeyType::SlhDsaSha2_128s]
    }
    fn verify(&self, key: &[u8], data: &[u8], sig: &[u8]) -> Result<(), DataIntegrityError> {
        slh_dsa_verify(CryptoSuite::SlhDsa128Rdfc2024, key, data, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SignatureFailure;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn ed25519_key_and_signature() -> (Vec<u8>, Vec<u8>) {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let signature = signing_key.sign(b"data").to_bytes().to_vec();
        (signing_key.verifying_key().to_bytes().to_vec(), signature)
    }

    #[test]
    fn eddsa_errors_name_the_suite_that_verified() {
        let (key, signature) = ed25519_key_and_signature();
        for (ops, suite) in [
            (
                &EddsaJcs2022 as &dyn CryptoSuiteOps,
                CryptoSuite::EddsaJcs2022,
            ),
            (&EddsaRdfc2022, CryptoSuite::EddsaRdfc2022),
        ] {
            ops.verify(&key, b"data", &signature).unwrap();
            match ops.verify(&key, b"other", &signature) {
                Err(DataIntegrityError::InvalidSignature {
                    suite: reported,
                    reason: SignatureFailure::Invalid,
                }) => assert_eq!(reported, suite),
                other => panic!("expected an invalid signature, got {other:?}"),
            }
            match ops.verify(&key, b"data", &signature[..10]) {
                Err(DataIntegrityError::InvalidSignature {
                    suite: reported,
                    reason: SignatureFailure::Malformed,
                }) => assert_eq!(reported, suite),
                other => panic!("expected a malformed signature, got {other:?}"),
            }
        }
    }

    #[test]
    fn ecdsa_p256_tells_invalid_from_malformed() {
        let key_pair = affinidi_crypto::p256::generate(None).unwrap();
        let signature = affinidi_crypto::p256::sign(&key_pair.private_bytes, b"data").unwrap();
        let ops = EcdsaJcs2019;
        ops.verify(&key_pair.public_bytes, b"data", &signature)
            .unwrap();
        assert!(matches!(
            ops.verify(&key_pair.public_bytes, b"other", &signature),
            Err(DataIntegrityError::InvalidSignature {
                suite: CryptoSuite::EcdsaJcs2019,
                reason: SignatureFailure::Invalid,
            })
        ));
        assert!(matches!(
            ops.verify(&key_pair.public_bytes, b"data", &signature[..10]),
            Err(DataIntegrityError::InvalidSignature {
                suite: CryptoSuite::EcdsaJcs2019,
                reason: SignatureFailure::Malformed,
            })
        ));
    }
}
