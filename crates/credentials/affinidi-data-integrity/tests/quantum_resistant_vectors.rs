//! W3C Quantum-Resistant Cryptosuites v1.0 test vectors for the ML-DSA
//! suites, and sign/verify round trips for `mldsa65-jcs-2024` and
//! `mldsa65-rdfc-2024`.
//!
//! The vectors are the specification's own, vendored unchanged from
//! `w3c/vc-di-quantum-resistant` `testVectors/` (commit 464de00, 2026-12-08)
//! into `tests/fixtures/vc-di-quantum-resistant/`: the ML-DSA key pairs, the
//! combined hashes, the signed credentials, and for `mldsa65-rdfc-2024` the
//! canonical proof configuration and document. The signed credential uses the
//! `https://w3id.org/citizenship/v4rc1` context, which is not bundled for
//! JSON-LD expansion, so the rdfc vector is checked from its canonical forms
//! (whose SHA-384 relabelling `affinidi-rdf-encoding` checks) rather than
//! through expansion.

use affinidi_data_integrity::{
    DataIntegrityError, DataIntegrityProof, SignOptions, VerifyOptions, crypto_suites::CryptoSuite,
    prepare_sign_input,
};
use affinidi_secrets_resolver::secrets::Secret;
use serde_json::{Value, json};
use sha2::{Digest, Sha384};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/vc-di-quantum-resistant/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn json_fixture(name: &str) -> Value {
    serde_json::from_str(&fixture(name)).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `(public key, seed)` of the specification's key pair for `set`
/// (`mldsa44` / `mldsa65`).
fn spec_key(set: &str) -> (Vec<u8>, [u8; 32]) {
    let keys = json_fixture("KeysMLDSA.json");
    let public = unhex(keys[set]["publicKeyHex"].as_str().unwrap());
    let seed: [u8; 32] = unhex(keys[set]["secretSeedHex"].as_str().unwrap())
        .try_into()
        .unwrap();
    (public, seed)
}

/// The signed credential split into the unsigned document and its proof.
fn signed(name: &str) -> (Value, DataIntegrityProof) {
    let mut doc = json_fixture(name);
    let proof = doc.as_object_mut().unwrap().remove("proof").unwrap();
    (doc, serde_json::from_value(proof).unwrap())
}

fn proof_config(proof: &DataIntegrityProof) -> DataIntegrityProof {
    let mut value = serde_json::to_value(proof).unwrap();
    value.as_object_mut().unwrap().remove("proofValue");
    serde_json::from_value(value).unwrap()
}

fn proof_value_bytes(proof: &DataIntegrityProof) -> Vec<u8> {
    let value = proof.proof_value.as_deref().unwrap();
    // The specification encodes `proofValue` as multibase base64url.
    assert!(value.starts_with('u'), "{value}");
    multibase::decode(value).unwrap().1
}

/// The seed reproduces the specification's public key, so the keys and
/// the parameter-set routing agree with the reference implementation.
#[test]
fn spec_seeds_derive_the_spec_public_keys() {
    let (public, seed) = spec_key("mldsa65");
    let secret = Secret::generate_ml_dsa_65(None, Some(&seed));
    assert_eq!(secret.get_public_bytes(), public.as_slice());
    let (public, seed) = spec_key("mldsa44");
    let secret = Secret::generate_ml_dsa_44(None, Some(&seed));
    assert_eq!(secret.get_public_bytes(), public.as_slice());
}

/// `mldsa65-jcs-2024`: the bytes this crate signs are the specification's
/// SHA-384 hash, and the specification's signed credential verifies.
#[test]
fn mldsa65_jcs_2024_spec_vector() {
    let (doc, proof) = signed("signed-mldsa65-jcs-2024.json");
    assert_eq!(proof.cryptosuite, CryptoSuite::MlDsa65Jcs2024);
    let expected = json_fixture("hashing-combined.json")["mldsa65-jcs-2024"]
        .as_str()
        .unwrap()
        .to_string();

    let input =
        prepare_sign_input(&doc, &proof_config(&proof), CryptoSuite::MlDsa65Jcs2024).unwrap();
    assert_eq!(input.len(), 96, "two SHA-384 digests");
    assert_eq!(hex(&input), expected);

    let (public, _) = spec_key("mldsa65");
    proof
        .verify_with_public_key(&doc, &public, VerifyOptions::new())
        .expect("the specification's mldsa65-jcs-2024 credential verifies");

    // Changing the document breaks it.
    let mut tampered = doc.clone();
    tampered["name"] = json!("Forged");
    assert!(
        proof
            .verify_with_public_key(&tampered, &public, VerifyOptions::new())
            .is_err()
    );
}

/// The `mldsa44-jcs-2024` vector still verifies under SHA-256: adding
/// SHA-384 for ML-DSA-65 did not move the ML-DSA-44 suites.
#[test]
fn mldsa44_jcs_2024_spec_vector() {
    let (doc, proof) = signed("signed-mldsa44-jcs-2024.json");
    // The specification's ML-DSA-44 `proofValue` is base64url (`u`), the
    // encoding this crate's ML-DSA-44 suites sign since 0.10.2.
    proof_value_bytes(&proof);
    let expected = json_fixture("hashing-combined.json")["mldsa44-jcs-2024"]
        .as_str()
        .unwrap()
        .to_string();
    let input =
        prepare_sign_input(&doc, &proof_config(&proof), CryptoSuite::MlDsa44Jcs2024).unwrap();
    assert_eq!(hex(&input), expected);
    let (public, _) = spec_key("mldsa44");
    proof
        .verify_with_public_key(&doc, &public, VerifyOptions::new())
        .expect("the specification's mldsa44-jcs-2024 credential verifies");
}

/// `mldsa65-rdfc-2024`: SHA-384 over the canonical proof configuration and
/// the canonical (SHA-384-labelled) document is the specification's hash,
/// proof configuration first, and the specification's signature verifies
/// over it under ML-DSA-65.
#[test]
fn mldsa65_rdfc_2024_spec_vector() {
    let (_, proof) = signed("signed-mldsa65-rdfc-2024.json");
    assert_eq!(proof.cryptosuite, CryptoSuite::MlDsa65Rdfc2024);
    assert!(
        proof.context.is_none(),
        "the rdfc vector's proof has no @context"
    );
    let expected = json_fixture("hashing-combined.json")["mldsa65-rdfc-2024"]
        .as_str()
        .unwrap()
        .to_string();

    let input = [
        Sha384::digest(fixture("proofConfig-mldsa65-rdfc-2024.txt")).to_vec(),
        Sha384::digest(fixture("transform-rdfc-sha384.txt")).to_vec(),
    ]
    .concat();
    assert_eq!(hex(&input), expected);

    let (public, _) = spec_key("mldsa65");
    let signature = proof_value_bytes(&proof);
    CryptoSuite::MlDsa65Rdfc2024
        .verify(&public, &input, &signature)
        .expect("the specification's mldsa65-rdfc-2024 signature verifies");
    // Not under ML-DSA-44's suite, nor over SHA-256's half-length input.
    assert!(
        CryptoSuite::MlDsa44Rdfc2024
            .verify(&public, &input, &signature)
            .is_err()
    );
}

fn credential() -> Value {
    json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2"
        ],
        "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
        "type": ["VerifiableCredential", "AlumniCredential"],
        "name": "Alumni Credential",
        "issuer": "https://vc.example/issuers/5678",
        "validFrom": "2023-01-01T00:00:00Z",
        "credentialSubject": {
            "alumniOf": "The School of Examples"
        }
    })
}

fn ml_dsa_65_secret() -> Secret {
    let (_, seed) = spec_key("mldsa65");
    let secret = Secret::generate_ml_dsa_65(None, Some(&seed));
    let multikey = secret.get_public_keymultibase().unwrap();
    let mut secret = secret;
    secret.id = format!("did:key:{multikey}#{multikey}");
    secret
}

/// An ML-DSA-65 key signs `mldsa65-jcs-2024` by default: base64url
/// `proofValue`, the document's `@context` hoisted into the proof, and the
/// proof verifies under the key and no other.
#[tokio::test]
async fn mldsa65_jcs_2024_sign_and_verify() {
    let secret = ml_dsa_65_secret();
    let doc = credential();
    let proof = DataIntegrityProof::sign(&doc, &secret, SignOptions::new())
        .await
        .unwrap();
    assert_eq!(proof.cryptosuite, CryptoSuite::MlDsa65Jcs2024);
    assert_eq!(proof_value_bytes(&proof).len(), 3309);
    assert_eq!(
        proof.context.as_ref().map(|c| c.len()),
        Some(2),
        "hoistContext: the proof carries the document's @context"
    );
    proof
        .verify_with_public_key(&doc, secret.get_public_bytes(), VerifyOptions::new())
        .unwrap();

    let other = Secret::generate_ml_dsa_65(None, Some(&[1u8; 32]));
    assert!(matches!(
        proof.verify_with_public_key(&doc, other.get_public_bytes(), VerifyOptions::new()),
        Err(DataIntegrityError::InvalidSignature { .. })
    ));
}

/// `mldsa65-rdfc-2024` round trip, including a proof whose `@context` was
/// left out (as the specification's rdfc vectors leave it): the verifier
/// canonicalizes the proof configuration under the document's context.
#[tokio::test]
async fn mldsa65_rdfc_2024_sign_and_verify() {
    let secret = ml_dsa_65_secret();
    let doc = credential();
    let proof = DataIntegrityProof::sign(
        &doc,
        &secret,
        SignOptions::new().with_cryptosuite(CryptoSuite::MlDsa65Rdfc2024),
    )
    .await
    .unwrap();
    assert_eq!(proof.cryptosuite, CryptoSuite::MlDsa65Rdfc2024);
    assert_eq!(proof_value_bytes(&proof).len(), 3309);
    proof
        .verify_with_public_key(&doc, secret.get_public_bytes(), VerifyOptions::new())
        .unwrap();

    let mut without_context = proof.clone();
    without_context.context = None;
    without_context
        .verify_with_public_key(&doc, secret.get_public_bytes(), VerifyOptions::new())
        .expect("the proof configuration takes the document's @context");
}

/// A key of another ML-DSA parameter set cannot sign or verify an
/// ML-DSA-65 suite.
#[tokio::test]
async fn mldsa65_suites_refuse_other_parameter_sets() {
    let doc = credential();
    for suite in [CryptoSuite::MlDsa65Jcs2024, CryptoSuite::MlDsa65Rdfc2024] {
        for secret in [
            Secret::generate_ml_dsa_44(None, Some(&[2u8; 32])),
            Secret::generate_ml_dsa_87(None, Some(&[2u8; 32])),
        ] {
            let err =
                DataIntegrityProof::sign(&doc, &secret, SignOptions::new().with_cryptosuite(suite))
                    .await
                    .expect_err("wrong parameter set");
            assert!(
                matches!(err, DataIntegrityError::KeyTypeMismatch { .. }),
                "{err:?}"
            );
        }
    }

    // An ML-DSA-65 proof checked with an ML-DSA-87 key is refused, never
    // routed to another parameter set by the key's length.
    let proof = DataIntegrityProof::sign(&doc, &ml_dsa_65_secret(), SignOptions::new())
        .await
        .unwrap();
    let k87 = Secret::generate_ml_dsa_87(None, Some(&[2u8; 32]));
    assert!(
        proof
            .verify_with_public_key(&doc, k87.get_public_bytes(), VerifyOptions::new())
            .is_err()
    );
}
