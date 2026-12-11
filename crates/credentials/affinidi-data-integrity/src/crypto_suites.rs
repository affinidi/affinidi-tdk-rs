/*!
*   Recognized crypto suites
*/

use affinidi_secrets_resolver::secrets::KeyType;
use serde::{Deserialize, Serialize};

use crate::DataIntegrityError;
use crate::suite_ops::{self, Canonicalization, CryptoSuiteOps, HashAlgorithm};

/// Supported Data Integrity cryptosuites.
///
/// This enum is `#[non_exhaustive]`: new cryptosuites (future W3C specs,
/// vendor extensions) are added in minor releases without breaking
/// downstream match-all arms. Always include a wildcard arm when matching.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[non_exhaustive]
pub enum CryptoSuite {
    /// EDDSA JCS 2022 spec
    ///
    /// <https://www.w3.org/TR/vc-di-eddsa/>
    #[serde(rename = "eddsa-jcs-2022")]
    EddsaJcs2022,
    /// EDDSA RDFC 2022 spec
    ///
    /// <https://www.w3.org/TR/vc-di-eddsa/>
    #[serde(rename = "eddsa-rdfc-2022")]
    EddsaRdfc2022,
    /// ECDSA JCS 2019 spec — ES256 over JCS-canonicalized documents.
    ///
    /// **P-256 only.** The spec also defines P-384, but pairs it with
    /// SHA-384, and this suite hashes with SHA-256
    /// ([`CryptoSuiteOps::hash`]). Accepting a P-384 key here would emit
    /// proofs that no conformant verifier reproduces, so the key-type
    /// list is deliberately narrower than the spec's.
    ///
    /// <https://www.w3.org/TR/vc-di-ecdsa/>
    #[serde(rename = "ecdsa-jcs-2019")]
    EcdsaJcs2019,
    /// BBS 2023 spec — BBS signatures with zero-knowledge selective disclosure.
    ///
    /// <https://www.w3.org/TR/vc-di-bbs/>
    #[cfg(feature = "bbs-2023")]
    #[serde(rename = "bbs-2023")]
    Bbs2023,
    /// ML-DSA-44 with JCS canonicalization — W3C `di-quantum-safe` v0.3 (experimental).
    #[cfg(feature = "ml-dsa")]
    #[serde(rename = "mldsa44-jcs-2024")]
    MlDsa44Jcs2024,
    /// ML-DSA-44 with RDFC canonicalization — W3C `di-quantum-safe` v0.3 (experimental).
    #[cfg(feature = "ml-dsa")]
    #[serde(rename = "mldsa44-rdfc-2024")]
    MlDsa44Rdfc2024,
    /// ML-DSA-65 with JCS canonicalization and SHA-384 — W3C Quantum-Resistant
    /// Cryptosuites v1.0 (experimental). `proofValue` is base64url (`u`).
    ///
    /// <https://w3c.github.io/vc-di-quantum-resistant/>
    #[cfg(feature = "ml-dsa")]
    #[serde(rename = "mldsa65-jcs-2024")]
    MlDsa65Jcs2024,
    /// ML-DSA-65 with RDFC-1.0 canonicalization and SHA-384 (for RDFC-1.0 too)
    /// — W3C Quantum-Resistant Cryptosuites v1.0 (experimental). `proofValue`
    /// is base64url (`u`).
    ///
    /// <https://w3c.github.io/vc-di-quantum-resistant/>
    #[cfg(feature = "ml-dsa")]
    #[serde(rename = "mldsa65-rdfc-2024")]
    MlDsa65Rdfc2024,
    /// ML-DSA-87 with JCS canonicalization and SHA-512 (experimental).
    ///
    /// Not defined by W3C Quantum-Resistant Cryptosuites v1.0, whose ML-DSA
    /// suites stop at ML-DSA-65 (its ML-DSA-87 rows are commented out); the
    /// name follows its pattern and the hash its Table 3 (category 5 →
    /// SHA-512). `proofValue` is base58btc (`z`), not the draft's base64url.
    #[cfg(feature = "ml-dsa")]
    #[serde(rename = "mldsa87-jcs-2024")]
    MlDsa87Jcs2024,
    /// SLH-DSA-SHA2-128s with JCS canonicalization — W3C `di-quantum-safe` v0.3 (experimental).
    #[cfg(feature = "slh-dsa")]
    #[serde(rename = "slhdsa128-jcs-2024")]
    SlhDsa128Jcs2024,
    /// SLH-DSA-SHA2-128s with RDFC canonicalization — W3C `di-quantum-safe` v0.3 (experimental).
    #[cfg(feature = "slh-dsa")]
    #[serde(rename = "slhdsa128-rdfc-2024")]
    SlhDsa128Rdfc2024,
}

impl TryFrom<&str> for CryptoSuite {
    type Error = DataIntegrityError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "eddsa-jcs-2022" => Ok(CryptoSuite::EddsaJcs2022),
            "eddsa-rdfc-2022" => Ok(CryptoSuite::EddsaRdfc2022),
            "ecdsa-jcs-2019" => Ok(CryptoSuite::EcdsaJcs2019),
            #[cfg(feature = "bbs-2023")]
            "bbs-2023" => Ok(CryptoSuite::Bbs2023),
            #[cfg(feature = "ml-dsa")]
            "mldsa44-jcs-2024" => Ok(CryptoSuite::MlDsa44Jcs2024),
            #[cfg(feature = "ml-dsa")]
            "mldsa44-rdfc-2024" => Ok(CryptoSuite::MlDsa44Rdfc2024),
            #[cfg(feature = "ml-dsa")]
            "mldsa65-jcs-2024" => Ok(CryptoSuite::MlDsa65Jcs2024),
            #[cfg(feature = "ml-dsa")]
            "mldsa65-rdfc-2024" => Ok(CryptoSuite::MlDsa65Rdfc2024),
            #[cfg(feature = "ml-dsa")]
            "mldsa87-jcs-2024" => Ok(CryptoSuite::MlDsa87Jcs2024),
            #[cfg(feature = "slh-dsa")]
            "slhdsa128-jcs-2024" => Ok(CryptoSuite::SlhDsa128Jcs2024),
            #[cfg(feature = "slh-dsa")]
            "slhdsa128-rdfc-2024" => Ok(CryptoSuite::SlhDsa128Rdfc2024),
            _ => Err(DataIntegrityError::UnsupportedCryptoSuite {
                name: value.to_string(),
            }),
        }
    }
}

impl TryFrom<String> for CryptoSuite {
    type Error = DataIntegrityError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.as_str().try_into()
    }
}

impl TryFrom<CryptoSuite> for String {
    type Error = DataIntegrityError;

    fn try_from(value: CryptoSuite) -> Result<Self, Self::Error> {
        Ok(value.ops().name().to_string())
    }
}

impl std::fmt::Display for CryptoSuite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.ops().name())
    }
}

impl CryptoSuite {
    /// Every cryptosuite compiled into this build. Keep in step with the enum.
    pub(crate) const COMPILED: &'static [CryptoSuite] = &[
        CryptoSuite::EddsaJcs2022,
        CryptoSuite::EddsaRdfc2022,
        CryptoSuite::EcdsaJcs2019,
        #[cfg(feature = "bbs-2023")]
        CryptoSuite::Bbs2023,
        #[cfg(feature = "ml-dsa")]
        CryptoSuite::MlDsa44Jcs2024,
        #[cfg(feature = "ml-dsa")]
        CryptoSuite::MlDsa44Rdfc2024,
        #[cfg(feature = "ml-dsa")]
        CryptoSuite::MlDsa65Jcs2024,
        #[cfg(feature = "ml-dsa")]
        CryptoSuite::MlDsa65Rdfc2024,
        #[cfg(feature = "ml-dsa")]
        CryptoSuite::MlDsa87Jcs2024,
        #[cfg(feature = "slh-dsa")]
        CryptoSuite::SlhDsa128Jcs2024,
        #[cfg(feature = "slh-dsa")]
        CryptoSuite::SlhDsa128Rdfc2024,
    ];

    /// Returns the `CryptoSuiteOps` implementation for this variant.
    /// All enum methods delegate through this — adding a new cryptosuite
    /// is one impl in [`crate::suite_ops`] + one new arm here.
    pub fn ops(&self) -> &'static dyn CryptoSuiteOps {
        match self {
            CryptoSuite::EddsaJcs2022 => &suite_ops::EddsaJcs2022,
            CryptoSuite::EddsaRdfc2022 => &suite_ops::EddsaRdfc2022,
            CryptoSuite::EcdsaJcs2019 => &suite_ops::EcdsaJcs2019,
            #[cfg(feature = "bbs-2023")]
            CryptoSuite::Bbs2023 => &suite_ops::Bbs2023,
            #[cfg(feature = "ml-dsa")]
            CryptoSuite::MlDsa44Jcs2024 => &suite_ops::MlDsa44Jcs2024,
            #[cfg(feature = "ml-dsa")]
            CryptoSuite::MlDsa44Rdfc2024 => &suite_ops::MlDsa44Rdfc2024,
            #[cfg(feature = "ml-dsa")]
            CryptoSuite::MlDsa65Jcs2024 => &suite_ops::MlDsa65Jcs2024,
            #[cfg(feature = "ml-dsa")]
            CryptoSuite::MlDsa65Rdfc2024 => &suite_ops::MlDsa65Rdfc2024,
            #[cfg(feature = "ml-dsa")]
            CryptoSuite::MlDsa87Jcs2024 => &suite_ops::MlDsa87Jcs2024,
            #[cfg(feature = "slh-dsa")]
            CryptoSuite::SlhDsa128Jcs2024 => &suite_ops::SlhDsa128Jcs2024,
            #[cfg(feature = "slh-dsa")]
            CryptoSuite::SlhDsa128Rdfc2024 => &suite_ops::SlhDsa128Rdfc2024,
        }
    }

    /// Validates that the given key type is compatible with this cryptosuite.
    pub fn validate_key_type(&self, key_type: KeyType) -> Result<(), DataIntegrityError> {
        let compatible = self.ops().compatible_key_types();
        // Empty list = "any key type" (BBS-2023). Otherwise must match.
        if compatible.is_empty() || compatible.contains(&key_type) {
            Ok(())
        } else {
            Err(DataIntegrityError::KeyTypeMismatch {
                expected: compatible.first().copied().unwrap_or(KeyType::Unknown),
                actual: key_type,
                suite: *self,
            })
        }
    }

    /// Returns the set of [`KeyType`] values compatible with this
    /// cryptosuite. Always non-empty except for BBS-2023, which uses
    /// BLS12-381 keys not modelled by [`KeyType`].
    ///
    /// Downstream code building key-generation flows or verification-method
    /// compatibility UI should use this instead of re-matching on the
    /// cryptosuite name.
    pub fn compatible_key_types(&self) -> &'static [KeyType] {
        self.ops().compatible_key_types()
    }

    /// Returns the recommended default cryptosuite for a given key type.
    ///
    /// Policy: prefer the **JCS** canonicalization variant where a choice
    /// exists — JCS produces smaller proofs, has no RDF canonicalization
    /// dependency, and is the W3C-recommended default for interop.
    /// Returns `None` if the key type has no compatible suite compiled in.
    /// An ML-DSA-87 key gets `mldsa87-jcs-2024`, which follows the W3C
    /// naming pattern but is not defined by the W3C draft.
    pub fn default_for_key_type(key_type: KeyType) -> Option<Self> {
        match key_type {
            KeyType::Ed25519 => Some(CryptoSuite::EddsaJcs2022),
            KeyType::P256 => Some(CryptoSuite::EcdsaJcs2019),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa44 => Some(CryptoSuite::MlDsa44Jcs2024),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa65 => Some(CryptoSuite::MlDsa65Jcs2024),
            #[cfg(feature = "ml-dsa")]
            KeyType::MlDsa87 => Some(CryptoSuite::MlDsa87Jcs2024),
            #[cfg(feature = "slh-dsa")]
            KeyType::SlhDsaSha2_128s => Some(CryptoSuite::SlhDsa128Jcs2024),
            _ => None,
        }
    }

    /// Returns `true` if this cryptosuite uses RDFC canonicalization,
    /// `false` for JCS or a custom scheme.
    pub fn is_rdfc(&self) -> bool {
        matches!(self.ops().canonicalization(), Canonicalization::Rdfc)
    }

    /// The hash this suite applies to the canonical proof config and
    /// document. A [`crate::signer::Signer`] receives
    /// `H(proofConfig) || H(doc)`, so `2 * hash_algorithm().output_len()`
    /// bytes: 64 for SHA-256 suites, 96 for the `mldsa65-*` suites
    /// (SHA-384), 128 for `mldsa87-jcs-2024` (SHA-512).
    pub fn hash_algorithm(&self) -> HashAlgorithm {
        self.ops().hash_algorithm()
    }

    /// Verifies a signature against the data using this cryptosuite.
    pub fn verify(
        &self,
        key: &[u8],
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), DataIntegrityError> {
        self.ops().verify(key, data, signature)
    }
}

#[cfg(test)]
mod tests {
    use affinidi_crypto::KeyType;

    use super::CryptoSuite;

    #[test]
    fn try_from_str_bad() {
        assert!(CryptoSuite::try_from("bad-suite").is_err());
    }

    #[test]
    fn try_from_string_bad() {
        assert!(CryptoSuite::try_from("bad-suite".to_string()).is_err());
    }

    #[test]
    fn try_from_str_good_jcs() {
        assert!(CryptoSuite::try_from("eddsa-jcs-2022").is_ok());
    }

    #[test]
    fn try_from_str_good_rdfc() {
        assert!(CryptoSuite::try_from("eddsa-rdfc-2022").is_ok());
    }

    #[test]
    fn try_from_string_good_jcs() {
        assert!(CryptoSuite::try_from("eddsa-jcs-2022".to_string()).is_ok());
    }

    #[test]
    fn try_from_string_good_rdfc() {
        assert!(CryptoSuite::try_from("eddsa-rdfc-2022".to_string()).is_ok());
    }

    #[test]
    fn try_from_cryptosuite_good_jcs() {
        assert!(String::try_from(CryptoSuite::EddsaJcs2022).is_ok());
    }

    #[test]
    fn try_from_cryptosuite_good_rdfc() {
        assert_eq!(
            String::try_from(CryptoSuite::EddsaRdfc2022).unwrap(),
            "eddsa-rdfc-2022"
        );
    }

    #[test]
    fn validate_key_type_ed25519_jcs() {
        assert!(
            CryptoSuite::EddsaJcs2022
                .validate_key_type(KeyType::Ed25519)
                .is_ok()
        );
    }

    #[test]
    fn validate_key_type_ed25519_rdfc() {
        assert!(
            CryptoSuite::EddsaRdfc2022
                .validate_key_type(KeyType::Ed25519)
                .is_ok()
        );
    }

    #[test]
    fn validate_key_type_bad() {
        assert!(
            CryptoSuite::EddsaJcs2022
                .validate_key_type(KeyType::P521)
                .is_err()
        );
        assert!(
            CryptoSuite::EddsaRdfc2022
                .validate_key_type(KeyType::P521)
                .is_err()
        );
    }
    // ── ecdsa-jcs-2019 ────────────────────────────────────────────────

    #[test]
    fn ecdsa_jcs_2019_round_trips_through_its_wire_name() {
        let suite = CryptoSuite::try_from("ecdsa-jcs-2019").expect("known suite");
        assert_eq!(suite, CryptoSuite::EcdsaJcs2019);
        assert_eq!(suite.ops().name(), "ecdsa-jcs-2019");
        // The serde rename is what lands in a proof; pin the exact bytes,
        // because a proof naming an unknown suite fails verification with a
        // message that points nowhere near the typo.
        assert_eq!(
            serde_json::to_string(&CryptoSuite::EcdsaJcs2019).unwrap(),
            "\"ecdsa-jcs-2019\""
        );
    }

    #[test]
    fn p256_defaults_to_ecdsa_jcs_2019() {
        assert_eq!(
            CryptoSuite::default_for_key_type(KeyType::P256),
            Some(CryptoSuite::EcdsaJcs2019)
        );
    }

    /// The spec defines P-384 for this suite, but pairs it with SHA-384, and
    /// this suite's hash is SHA-256. Accepting a P-384 key
    /// would emit proofs no conformant verifier reproduces, so the narrowing is
    /// deliberate — assert it rather than let a later "completeness" patch
    /// widen it back.
    #[test]
    fn p384_is_refused_because_the_pipeline_hashes_sha256() {
        assert!(
            CryptoSuite::EcdsaJcs2019
                .validate_key_type(KeyType::P384)
                .is_err()
        );
        assert!(CryptoSuite::default_for_key_type(KeyType::P384).is_none());
    }

    #[test]
    fn ecdsa_jcs_2019_rejects_an_ed25519_key() {
        assert!(
            CryptoSuite::EcdsaJcs2019
                .validate_key_type(KeyType::Ed25519)
                .is_err()
        );
        // ...and the converse, so the two suites cannot be silently swapped.
        assert!(
            CryptoSuite::EddsaJcs2022
                .validate_key_type(KeyType::P256)
                .is_err()
        );
    }

    #[test]
    fn ecdsa_jcs_2019_uses_jcs_not_rdfc() {
        assert!(!CryptoSuite::EcdsaJcs2019.is_rdfc());
    }

    /// The ML-DSA-65 suites parse, take only ML-DSA-65 keys, hash with
    /// SHA-384, and ML-DSA-65 defaults to the JCS one.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_65_suites_are_sha384_and_take_only_ml_dsa_65() {
        use crate::suite_ops::{HashAlgorithm, ProofValueEncoding};
        for (name, suite, rdfc) in [
            ("mldsa65-jcs-2024", CryptoSuite::MlDsa65Jcs2024, false),
            ("mldsa65-rdfc-2024", CryptoSuite::MlDsa65Rdfc2024, true),
        ] {
            assert_eq!(CryptoSuite::try_from(name).unwrap(), suite);
            assert_eq!(suite.to_string(), name);
            assert_eq!(suite.is_rdfc(), rdfc);
            assert_eq!(suite.ops().hash_algorithm(), HashAlgorithm::Sha384);
            assert_eq!(
                suite.ops().proof_value_encoding(),
                ProofValueEncoding::Base64UrlNoPad
            );
            assert!(suite.validate_key_type(KeyType::MlDsa65).is_ok());
            assert!(suite.validate_key_type(KeyType::MlDsa44).is_err());
            assert!(suite.validate_key_type(KeyType::MlDsa87).is_err());
        }
        assert_eq!(
            CryptoSuite::default_for_key_type(KeyType::MlDsa65),
            Some(CryptoSuite::MlDsa65Jcs2024)
        );
        // The ML-DSA-44 suites keep SHA-256.
        assert_eq!(
            CryptoSuite::MlDsa44Jcs2024.ops().hash_algorithm(),
            HashAlgorithm::Sha256
        );
    }

    /// Both ML-DSA-44 suites sign `proofValue` base64url-no-pad (`u`), as W3C
    /// Quantum-Resistant Cryptosuites v1.0 specifies for every suite it
    /// defines; 0.10.1 and earlier signed them base58btc.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_44_suites_encode_proof_value_base64url() {
        use crate::suite_ops::ProofValueEncoding;
        for suite in [CryptoSuite::MlDsa44Jcs2024, CryptoSuite::MlDsa44Rdfc2024] {
            assert_eq!(
                suite.ops().proof_value_encoding(),
                ProofValueEncoding::Base64UrlNoPad,
                "{suite}"
            );
        }
    }

    /// `COMPILED` lists every suite this build parses, so the "no suite for
    /// this key" message cannot leave one out.
    #[test]
    fn compiled_lists_every_parseable_suite() {
        for name in [
            "eddsa-jcs-2022",
            "eddsa-rdfc-2022",
            "ecdsa-jcs-2019",
            "bbs-2023",
            "mldsa44-jcs-2024",
            "mldsa44-rdfc-2024",
            "mldsa65-jcs-2024",
            "mldsa65-rdfc-2024",
            "mldsa87-jcs-2024",
            "slhdsa128-jcs-2024",
            "slhdsa128-rdfc-2024",
        ] {
            if let Ok(suite) = CryptoSuite::try_from(name) {
                assert!(CryptoSuite::COMPILED.contains(&suite), "{name}");
            }
        }
        for suite in CryptoSuite::COMPILED {
            assert_eq!(
                CryptoSuite::try_from(suite.to_string().as_str()).ok(),
                Some(*suite)
            );
        }
    }

    /// ML-DSA-87 has `mldsa87-jcs-2024` (SHA-512, base58btc) and no RDFC
    /// suite: `mldsa87-rdfc-2024` stays an unknown cryptosuite.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_87_has_the_jcs_suite_only() {
        use crate::suite_ops::{HashAlgorithm, ProofValueEncoding};
        let suite = CryptoSuite::try_from("mldsa87-jcs-2024").unwrap();
        assert_eq!(suite, CryptoSuite::MlDsa87Jcs2024);
        assert_eq!(suite.hash_algorithm(), HashAlgorithm::Sha512);
        assert_eq!(
            suite.ops().proof_value_encoding(),
            ProofValueEncoding::Base58Btc
        );
        assert!(suite.validate_key_type(KeyType::MlDsa87).is_ok());
        assert!(suite.validate_key_type(KeyType::MlDsa65).is_err());
        assert!(matches!(
            CryptoSuite::try_from("mldsa87-rdfc-2024"),
            Err(crate::DataIntegrityError::UnsupportedCryptoSuite { .. })
        ));
    }
}
