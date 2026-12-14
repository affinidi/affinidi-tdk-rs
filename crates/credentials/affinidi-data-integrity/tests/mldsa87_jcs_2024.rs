//! `mldsa87-jcs-2024`: ML-DSA-87 over JCS, hashed with SHA-512.

use std::sync::Mutex;

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::signer::Signer;
use affinidi_data_integrity::suite_ops::HashAlgorithm;
use affinidi_data_integrity::{
    DataIntegrityError, DataIntegrityProof, DidKeyResolver, SignOptions, VerifyOptions,
    prepare_sign_input,
};
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use async_trait::async_trait;
use serde_json::json;
use sha2::{Digest, Sha512};

fn did_key_secret(seed: u8) -> Secret {
    let mut secret = Secret::generate_ml_dsa_87(None, Some(&[seed; 32]));
    let pk_mb = secret.get_public_multikey().unwrap();
    secret.id = affinidi_encoding::did_key::vm_id(&format!("did:key:{pk_mb}")).unwrap();
    secret
}

/// Names the suite explicitly, as a caller pinning it would. An ML-DSA-87 key
/// also gets it by default (`test_sign_without_suite_selects_mldsa87_and_verifies`).
fn opts() -> SignOptions {
    SignOptions::new().with_cryptosuite(CryptoSuite::MlDsa87Jcs2024)
}

fn doc() -> serde_json::Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:mldsa87-probe",
        "amount": 10,
    })
}

#[test]
fn test_wire_name_round_trips() {
    let suite = CryptoSuite::try_from("mldsa87-jcs-2024").expect("known suite");
    assert_eq!(suite, CryptoSuite::MlDsa87Jcs2024);
    assert_eq!(suite.to_string(), "mldsa87-jcs-2024");
    assert_eq!(
        serde_json::to_string(&suite).unwrap(),
        "\"mldsa87-jcs-2024\""
    );
    assert!(!suite.is_rdfc());
    assert_eq!(suite.compatible_key_types(), &[KeyType::MlDsa87]);
}

/// The hash is per suite: SHA-512 for category 5, SHA-256 for every other.
#[test]
fn test_hash_algorithm_is_per_suite() {
    assert_eq!(
        CryptoSuite::MlDsa87Jcs2024.hash_algorithm(),
        HashAlgorithm::Sha512
    );
    for suite in [
        CryptoSuite::EddsaJcs2022,
        CryptoSuite::EddsaRdfc2022,
        CryptoSuite::EcdsaJcs2019,
        CryptoSuite::MlDsa44Jcs2024,
        CryptoSuite::MlDsa44Rdfc2024,
    ] {
        assert_eq!(suite.hash_algorithm(), HashAlgorithm::Sha256, "{suite}");
    }
}

/// An ML-DSA-87 key defaults to this suite.
#[test]
fn test_default_for_ml_dsa_87_is_mldsa87_jcs_2024() {
    assert_eq!(
        CryptoSuite::default_for_key_type(KeyType::MlDsa87),
        Some(CryptoSuite::MlDsa87Jcs2024)
    );
    // ML-DSA-65 (category 3, SHA-384) defaults to the W3C mldsa65-jcs-2024.
    assert_eq!(
        CryptoSuite::default_for_key_type(KeyType::MlDsa65),
        Some(CryptoSuite::MlDsa65Jcs2024)
    );
}

/// No suite named anywhere: the key type picks mldsa87-jcs-2024, and the proof
/// verifies through the ordinary did:key path.
#[tokio::test]
async fn test_sign_without_suite_selects_mldsa87_and_verifies() {
    let secret = did_key_secret(30);
    let proof = DataIntegrityProof::sign(&doc(), &secret, SignOptions::new())
        .await
        .expect("sign");
    assert_eq!(proof.cryptosuite, CryptoSuite::MlDsa87Jcs2024);
    assert!(
        proof
            .proof_value
            .as_deref()
            .unwrap_or_default()
            .starts_with('z'),
        "base58btc"
    );
    proof
        .verify(&doc(), &DidKeyResolver, VerifyOptions::new())
        .await
        .expect("verify via did:key");
}

/// Named explicitly, the suite signs base58btc (`z`) and verifies through the
/// ordinary did:key path.
#[tokio::test]
async fn test_sign_with_suite_writes_base58btc_and_verifies() {
    let secret = did_key_secret(31);
    let proof = DataIntegrityProof::sign(&doc(), &secret, opts())
        .await
        .expect("sign");
    assert_eq!(proof.cryptosuite, CryptoSuite::MlDsa87Jcs2024);
    let proof_value = proof.proof_value.as_deref().expect("proofValue");
    assert!(
        proof_value.starts_with('z'),
        "base58btc, like the other suites: {proof_value}"
    );

    proof
        .verify(&doc(), &DidKeyResolver, VerifyOptions::new())
        .await
        .expect("verify via did:key");
}

#[tokio::test]
async fn test_tampered_document_fails() {
    let secret = did_key_secret(32);
    let proof = DataIntegrityProof::sign(&doc(), &secret, opts())
        .await
        .expect("sign");

    let mut tampered = doc();
    tampered["amount"] = json!(1000);
    match proof
        .verify(&tampered, &DidKeyResolver, VerifyOptions::new())
        .await
    {
        Err(DataIntegrityError::InvalidSignature {
            suite: CryptoSuite::MlDsa87Jcs2024,
            ..
        }) => {}
        other => panic!("expected InvalidSignature, got {other:?}"),
    }
}

#[tokio::test]
async fn test_proof_under_another_key_fails() {
    let signer = did_key_secret(33);
    let other = did_key_secret(34);
    let proof = DataIntegrityProof::sign(&doc(), &signer, opts())
        .await
        .expect("sign");

    match proof.verify_with_public_key(&doc(), other.get_public_bytes(), VerifyOptions::new()) {
        Err(DataIntegrityError::InvalidSignature {
            suite: CryptoSuite::MlDsa87Jcs2024,
            ..
        }) => {}
        other => panic!("expected InvalidSignature, got {other:?}"),
    }
}

/// An ML-DSA-44 key cannot be used with the ML-DSA-87 suite.
#[tokio::test]
async fn test_ml_dsa_44_key_with_mldsa87_suite_is_mismatch() {
    let secret = Secret::generate_ml_dsa_44(Some("did:key:k#k"), Some(&[35u8; 32]));
    let err = DataIntegrityProof::sign(
        &doc(),
        &secret,
        SignOptions::new().with_cryptosuite(CryptoSuite::MlDsa87Jcs2024),
    )
    .await
    .expect_err("wrong key type");
    assert!(
        matches!(err, DataIntegrityError::KeyTypeMismatch { .. }),
        "{err:?}"
    );
}

/// Records what the pipeline hands a signer.
struct RecordingSigner {
    inner: Secret,
    seen: Mutex<Vec<Vec<u8>>>,
}

#[async_trait]
impl Signer for RecordingSigner {
    fn key_type(&self) -> KeyType {
        self.inner.key_type()
    }
    fn verification_method(&self) -> &str {
        self.inner.verification_method()
    }
    async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, DataIntegrityError> {
        self.seen.lock().unwrap().push(data.to_vec());
        self.inner.sign(data).await
    }
}

/// The remote-signer contract for this suite: 128 bytes,
/// `SHA-512(JCS(proofConfig)) || SHA-512(JCS(doc))`, equal to
/// `prepare_sign_input`. ML-DSA-44 still receives 64.
#[tokio::test]
async fn test_signer_receives_sha512_hash_data() {
    let signer = RecordingSigner {
        inner: did_key_secret(36),
        seen: Mutex::new(Vec::new()),
    };
    let proof = DataIntegrityProof::sign(&doc(), &signer, opts())
        .await
        .expect("sign");
    let seen = signer.seen.lock().unwrap().pop().expect("signer called");
    assert_eq!(seen.len(), 128);

    let mut config = proof;
    config.proof_value = None;
    let expected = [
        Sha512::digest(serde_json_canonicalizer::to_string(&config).unwrap()).to_vec(),
        Sha512::digest(serde_json_canonicalizer::to_string(&doc()).unwrap()).to_vec(),
    ]
    .concat();
    assert_eq!(seen, expected);
    assert_eq!(
        prepare_sign_input(&doc(), &config, CryptoSuite::MlDsa87Jcs2024).unwrap(),
        expected
    );

    let mut config_44 = config;
    config_44.cryptosuite = CryptoSuite::MlDsa44Jcs2024;
    assert_eq!(
        prepare_sign_input(&doc(), &config_44, CryptoSuite::MlDsa44Jcs2024)
            .unwrap()
            .len(),
        64
    );
}

#[test]
fn test_prepare_sign_input_refuses_mismatched_suite() {
    let mut config = DataIntegrityProof::new(
        CryptoSuite::MlDsa87Jcs2024,
        "did:key:k#k".to_string(),
        "assertionMethod".to_string(),
        None,
        Some("2026-01-01T00:00:00Z".to_string()),
        None,
    );
    for (in_config, requested) in [
        (CryptoSuite::MlDsa87Jcs2024, CryptoSuite::MlDsa44Jcs2024),
        (CryptoSuite::MlDsa44Jcs2024, CryptoSuite::MlDsa87Jcs2024),
        (CryptoSuite::EddsaJcs2022, CryptoSuite::EddsaRdfc2022),
    ] {
        config.cryptosuite = in_config;
        match prepare_sign_input(&doc(), &config, requested) {
            Err(DataIntegrityError::MalformedProof(_)) => {}
            other => panic!("{in_config} vs {requested}: expected MalformedProof, got {other:?}"),
        }
    }
}

/// Relabelling a proof's suite between ML-DSA-87 and ML-DSA-44 must not verify
/// under either key: the suite is bound to the key type and to the signed
/// proof config.
#[tokio::test]
async fn test_suite_relabel_between_mldsa87_and_mldsa44_fails() {
    let key_87 = did_key_secret(37);
    let mut key_44 = Secret::generate_ml_dsa_44(None, Some(&[37u8; 32]));
    let pk_mb = key_44.get_public_multikey().unwrap();
    key_44.id = affinidi_encoding::did_key::vm_id(&format!("did:key:{pk_mb}")).unwrap();

    for (secret, suite, relabel) in [
        (
            &key_87,
            CryptoSuite::MlDsa87Jcs2024,
            CryptoSuite::MlDsa44Jcs2024,
        ),
        (
            &key_44,
            CryptoSuite::MlDsa44Jcs2024,
            CryptoSuite::MlDsa87Jcs2024,
        ),
    ] {
        let options = SignOptions::new().with_cryptosuite(suite);
        let mut proof = DataIntegrityProof::sign(&doc(), secret, options)
            .await
            .expect("sign");
        assert_ne!(proof.cryptosuite, relabel);
        proof.cryptosuite = relabel;

        assert!(
            proof
                .verify(&doc(), &DidKeyResolver, VerifyOptions::new())
                .await
                .is_err(),
            "relabelled to {relabel} must not verify via did:key"
        );
        assert!(
            proof
                .verify_with_public_key(&doc(), secret.get_public_bytes(), VerifyOptions::new())
                .is_err(),
            "relabelled to {relabel} must not verify with the raw key"
        );
    }
}

fn did_key_secret_65(seed: u8) -> Secret {
    let mut secret = Secret::generate_ml_dsa_65(None, Some(&[seed; 32]));
    let pk_mb = secret.get_public_multikey().unwrap();
    secret.id = affinidi_encoding::did_key::vm_id(&format!("did:key:{pk_mb}")).unwrap();
    secret
}

/// ML-DSA-65 and ML-DSA-87 suites never cross: neither signs with the other's
/// key, neither proof verifies under the other's key, and relabelling a proof
/// to the other suite verifies under neither.
#[tokio::test]
async fn test_mldsa87_and_mldsa65_suites_do_not_cross() {
    let key_87 = did_key_secret(40);
    let key_65 = did_key_secret_65(40);

    // An ML-DSA-65 key with the ML-DSA-87 suite, and the reverse.
    for (secret, suite) in [
        (&key_65, CryptoSuite::MlDsa87Jcs2024),
        (&key_87, CryptoSuite::MlDsa65Jcs2024),
        (&key_87, CryptoSuite::MlDsa65Rdfc2024),
    ] {
        let err =
            DataIntegrityProof::sign(&doc(), secret, SignOptions::new().with_cryptosuite(suite))
                .await
                .expect_err("wrong parameter set");
        assert!(
            matches!(err, DataIntegrityError::KeyTypeMismatch { .. }),
            "{suite} with a {:?} key: {err:?}",
            secret.key_type()
        );
    }

    // Each key's own default proof, checked with the other key, then
    // relabelled to the other suite.
    for (signer, other, own_suite, relabel) in [
        (
            &key_87,
            &key_65,
            CryptoSuite::MlDsa87Jcs2024,
            CryptoSuite::MlDsa65Jcs2024,
        ),
        (
            &key_65,
            &key_87,
            CryptoSuite::MlDsa65Jcs2024,
            CryptoSuite::MlDsa87Jcs2024,
        ),
    ] {
        let mut proof = DataIntegrityProof::sign(&doc(), signer, SignOptions::new())
            .await
            .expect("sign with the key's default suite");
        assert_eq!(proof.cryptosuite, own_suite);
        assert!(
            proof
                .verify_with_public_key(&doc(), other.get_public_bytes(), VerifyOptions::new())
                .is_err(),
            "a {own_suite} proof must not verify under the other parameter set's key"
        );

        proof.cryptosuite = relabel;
        assert!(
            proof
                .verify(&doc(), &DidKeyResolver, VerifyOptions::new())
                .await
                .is_err(),
            "relabelled to {relabel} must not verify via did:key"
        );
        for key in [signer, other] {
            assert!(
                proof
                    .verify_with_public_key(&doc(), key.get_public_bytes(), VerifyOptions::new())
                    .is_err(),
                "relabelled to {relabel} must not verify with either raw key"
            );
        }
    }
}
