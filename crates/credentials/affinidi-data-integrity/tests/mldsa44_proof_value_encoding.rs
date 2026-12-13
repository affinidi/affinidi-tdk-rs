//! `mldsa44-jcs-2024` / `mldsa44-rdfc-2024` `proofValue` encoding.
//!
//! W3C Quantum-Resistant Cryptosuites v1.0 ("DataIntegrityProof") encodes
//! `proofValue` "using the base-64-url-nopad header and alphabet" (`u`), and
//! its `signed-mldsa44-jcs-2024.json` vector does. 0.10.1 and earlier signed
//! the ML-DSA-44 suites base58btc (`z`). These suites now sign `u`, and
//! verification still accepts the `z` proofs already issued.
#![cfg(feature = "ml-dsa")]

use affinidi_data_integrity::{
    DataIntegrityProof, SignOptions, VerifyOptions, crypto_suites::CryptoSuite,
};
use affinidi_secrets_resolver::secrets::Secret;
use serde_json::{Value, json};

fn fixture(path: &str) -> Value {
    let raw = std::fs::read_to_string(format!(
        "{}/tests/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn seed(hex: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn doc() -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:mldsa44-encoding-probe",
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "credentialSubject": { "id": "did:example:subject" }
    })
}

/// Both ML-DSA-44 suites sign a base64url-no-pad (`u`) `proofValue`, which
/// verifies.
#[tokio::test]
async fn mldsa44_suites_sign_base64url() {
    let secret = Secret::generate_ml_dsa_44(Some("did:key:k#k"), Some(&[44u8; 32]));
    for suite in [CryptoSuite::MlDsa44Jcs2024, CryptoSuite::MlDsa44Rdfc2024] {
        let proof =
            DataIntegrityProof::sign(&doc(), &secret, SignOptions::new().with_cryptosuite(suite))
                .await
                .unwrap();
        let value = proof.proof_value.as_deref().unwrap();
        assert!(value.starts_with('u'), "{suite}: {value}");
        let (base, bytes) = multibase::decode(value).unwrap();
        assert_eq!(base, multibase::Base::Base64Url, "{suite}: no padding");
        assert_eq!(bytes.len(), 2420, "{suite}: an ML-DSA-44 signature");
        proof
            .verify_with_public_key(&doc(), secret.get_public_bytes(), VerifyOptions::new())
            .unwrap();
    }
}

/// A proof 0.10.1 signed, base58btc (`z`), still verifies, for both suites.
/// Signing is deterministic, so re-signing the same input today gives the
/// same signature bytes, now in `u`, and that verifies too.
#[tokio::test]
async fn mldsa44_legacy_base58btc_proofs_still_verify() {
    for name in [
        "legacy-base58btc/mldsa44-jcs-2024-0.10.1.json",
        "legacy-base58btc/mldsa44-rdfc-2024-0.10.1.json",
    ] {
        let f = fixture(name);
        let document = f["document"].clone();
        let legacy: DataIntegrityProof =
            serde_json::from_value(f["expected_proof"].clone()).unwrap();
        let legacy_value = legacy.proof_value.as_deref().unwrap();
        assert!(legacy_value.starts_with('z'), "{name}: {legacy_value}");

        let secret = Secret::generate_ml_dsa_44(
            Some(f["kid"].as_str().unwrap()),
            Some(&seed(f["seed_hex"].as_str().unwrap())),
        );
        legacy
            .verify_with_public_key(&document, secret.get_public_bytes(), VerifyOptions::new())
            .unwrap_or_else(|e| panic!("{name}: the legacy z proof verifies: {e:?}"));

        // The same proof re-encoded as `u` verifies too, and so does a fresh
        // signature, which is those same bytes.
        let bytes = multibase::decode(legacy_value).unwrap().1;
        let mut as_u = legacy.clone();
        as_u.proof_value = Some(multibase::encode(multibase::Base::Base64Url, &bytes));
        as_u.verify_with_public_key(&document, secret.get_public_bytes(), VerifyOptions::new())
            .unwrap();

        let mut opts = SignOptions::new()
            .with_cryptosuite(legacy.cryptosuite)
            .with_created(affinidi_time::parse_rfc3339(f["created"].as_str().unwrap()).unwrap());
        if let Some(purpose) = f["proof_purpose"].as_str() {
            opts = opts.with_proof_purpose(purpose.to_string());
        }
        let fresh = DataIntegrityProof::sign(&document, &secret, opts)
            .await
            .unwrap();
        assert_eq!(fresh.proof_value, as_u.proof_value, "{name}");

        // A legacy proof is not a pass for a tampered document.
        let mut tampered = document.clone();
        tampered["tampered"] = json!(true);
        assert!(
            legacy
                .verify_with_public_key(&tampered, secret.get_public_bytes(), VerifyOptions::new())
                .is_err(),
            "{name}"
        );
    }
}

/// The ML-DSA-65 suites stay base64url and `mldsa87-jcs-2024` stays
/// base58btc: only the ML-DSA-44 suites moved.
#[tokio::test]
async fn other_ml_dsa_suites_keep_their_encoding() {
    let k65 = Secret::generate_ml_dsa_65(Some("did:key:k#k"), Some(&[65u8; 32]));
    let k87 = Secret::generate_ml_dsa_87(Some("did:key:k#k"), Some(&[87u8; 32]));
    for (secret, suite, header) in [
        (&k65, CryptoSuite::MlDsa65Jcs2024, 'u'),
        (&k65, CryptoSuite::MlDsa65Rdfc2024, 'u'),
        (&k87, CryptoSuite::MlDsa87Jcs2024, 'z'),
    ] {
        let proof =
            DataIntegrityProof::sign(&doc(), secret, SignOptions::new().with_cryptosuite(suite))
                .await
                .unwrap();
        let value = proof.proof_value.as_deref().unwrap();
        assert!(value.starts_with(header), "{suite}: {value}");
        proof
            .verify_with_public_key(&doc(), secret.get_public_bytes(), VerifyOptions::new())
            .unwrap();
    }
}
