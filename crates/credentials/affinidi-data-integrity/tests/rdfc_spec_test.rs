use affinidi_data_integrity::{
    DataIntegrityError, DataIntegrityProof, SignOptions, VerifyOptions, crypto_suites::CryptoSuite,
};
use affinidi_secrets_resolver::secrets::Secret;
use serde_json::json;
use tracing_subscriber::filter;

/// W3C vc-di-eddsa B.1 test vectors for eddsa-rdfc-2022
/// Uses the same Alumni Credential and key pair as the JCS reference test.
#[tokio::test]
async fn eddsa_rdfc_2022_reference() {
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter::EnvFilter::from_default_env())
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);

    let input_doc = json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2"
        ],
        "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
        "type": ["VerifiableCredential", "AlumniCredential"],
        "name": "Alumni Credential",
        "description": "A minimum viable example of an Alumni Credential.",
        "issuer": "https://vc.example/issuers/5678",
        "validFrom": "2023-01-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:example:abcdefgh",
            "alumniOf": "The School of Examples"
        }
    });

    let context: Vec<String> = input_doc
        .get("@context")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap().to_string())
        .collect();

    let pub_key = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
    let pri_key = "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq";

    let secret = Secret::from_multibase(pri_key, Some(&format!("did:key:{pub_key}#{pub_key}")))
        .expect("Couldn't create Secret");

    let created = affinidi_time::parse_rfc3339("2023-02-24T23:36:38Z").unwrap();
    let proof = DataIntegrityProof::sign(
        &input_doc,
        &secret,
        SignOptions::new()
            .with_cryptosuite(CryptoSuite::EddsaRdfc2022)
            .with_context(context.clone())
            .with_created(created),
    )
    .await
    .expect("Couldn't sign Document");

    // Verify the proof value matches the W3C spec expected output
    let Some(proof_value) = &proof.proof_value else {
        panic!("Proof value should not be None");
    };

    assert_eq!(
        proof_value.as_str(),
        "z2YwC8z3ap7yx1nZYCg4L3j3ApHsF8kgPdSb5xoS1VR7vPG3F561B52hYnQF9iseabecm3ijx4K1FBTQsCZahKZme",
        "Proof value does not match W3C vc-di-eddsa B.1 expected output"
    );

    proof
        .verify_with_public_key(
            &input_doc,
            secret.get_public_bytes(),
            VerifyOptions::new().with_expected_context(context),
        )
        .expect("Couldn't validate doc");
}

/// Verify that a JCS-signed document cannot be verified through the RDFC path
#[tokio::test]
async fn jcs_proof_cannot_verify_as_rdfc() {
    let input_doc = json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2"
        ],
        "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
        "type": ["VerifiableCredential", "AlumniCredential"],
        "name": "Alumni Credential",
        "description": "A minimum viable example of an Alumni Credential.",
        "issuer": "https://vc.example/issuers/5678",
        "validFrom": "2023-01-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:example:abcdefgh",
            "alumniOf": "The School of Examples"
        }
    });

    let context: Vec<String> = input_doc
        .get("@context")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap().to_string())
        .collect();

    let pub_key = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
    let pri_key = "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq";

    let secret = Secret::from_multibase(pri_key, Some(&format!("did:key:{pub_key}#{pub_key}")))
        .expect("Couldn't create Secret");

    let created = affinidi_time::parse_rfc3339("2023-02-24T23:36:38Z").unwrap();
    // Sign with JCS (default for Ed25519)
    let mut jcs_proof = DataIntegrityProof::sign(
        &input_doc,
        &secret,
        SignOptions::new()
            .with_context(context.clone())
            .with_created(created),
    )
    .await
    .expect("Couldn't sign Document with JCS");

    // Tamper with the cryptosuite to pretend it's RDFC
    jcs_proof.cryptosuite = CryptoSuite::EddsaRdfc2022;

    let result = jcs_proof.verify_with_public_key(
        &input_doc,
        secret.get_public_bytes(),
        VerifyOptions::new().with_expected_context(context),
    );

    assert!(
        result.is_err(),
        "JCS-signed document should not verify through RDFC path"
    );
}

/// Verify that an RDFC-signed document cannot be verified through the JCS path
#[tokio::test]
async fn rdfc_proof_cannot_verify_as_jcs() {
    let input_doc = json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://www.w3.org/ns/credentials/examples/v2"
        ],
        "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
        "type": ["VerifiableCredential", "AlumniCredential"],
        "name": "Alumni Credential",
        "description": "A minimum viable example of an Alumni Credential.",
        "issuer": "https://vc.example/issuers/5678",
        "validFrom": "2023-01-01T00:00:00Z",
        "credentialSubject": {
            "id": "did:example:abcdefgh",
            "alumniOf": "The School of Examples"
        }
    });

    let context: Vec<String> = input_doc
        .get("@context")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap().to_string())
        .collect();

    let pub_key = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
    let pri_key = "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq";

    let secret = Secret::from_multibase(pri_key, Some(&format!("did:key:{pub_key}#{pub_key}")))
        .expect("Couldn't create Secret");

    let created = affinidi_time::parse_rfc3339("2023-02-24T23:36:38Z").unwrap();
    // Sign with RDFC
    let mut rdfc_proof = DataIntegrityProof::sign(
        &input_doc,
        &secret,
        SignOptions::new()
            .with_cryptosuite(CryptoSuite::EddsaRdfc2022)
            .with_context(context.clone())
            .with_created(created),
    )
    .await
    .expect("Couldn't sign Document with RDFC");

    // Tamper with the cryptosuite to pretend it's JCS
    rdfc_proof.cryptosuite = CryptoSuite::EddsaJcs2022;

    let result = rdfc_proof.verify_with_public_key(
        &input_doc,
        secret.get_public_bytes(),
        VerifyOptions::new().with_expected_context(context),
    );

    assert!(
        result.is_err(),
        "RDFC-signed document should not verify through JCS path"
    );
}

fn reference_secret() -> Secret {
    let pub_key = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
    let pri_key = "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq";
    Secret::from_multibase(pri_key, Some(&format!("did:key:{pub_key}#{pub_key}")))
        .expect("Couldn't create Secret")
}

fn context_of(doc: &serde_json::Value) -> Vec<String> {
    doc["@context"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap().to_string())
        .collect()
}

async fn sign_rdfc(
    doc: &serde_json::Value,
    secret: &Secret,
) -> Result<DataIntegrityProof, DataIntegrityError> {
    DataIntegrityProof::sign(
        doc,
        secret,
        SignOptions::new()
            .with_cryptosuite(CryptoSuite::EddsaRdfc2022)
            .with_context(context_of(doc))
            .with_created(affinidi_time::parse_rfc3339("2023-02-24T23:36:38Z").unwrap()),
    )
    .await
}

fn membership_credential() -> serde_json::Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "validFrom": "2023-01-01T00:00:00Z",
        "credentialSubject": { "id": "did:example:abcdefgh" }
    })
}

/// VC Data Integrity 1.0 §2.4.3: a property the active `@context` does not
/// define must raise an error rather than be left out of the canonical
/// dataset. Adding one to a signed document must not leave it verifying.
#[tokio::test]
async fn rdfc_verify_rejects_undefined_term_added_after_signing() {
    let secret = reference_secret();
    let doc = membership_credential();
    let proof = sign_rdfc(&doc, &secret).await.expect("sign");
    proof
        .verify_with_public_key(&doc, secret.get_public_bytes(), VerifyOptions::new())
        .expect("unchanged document verifies");

    let mut extended = doc.clone();
    extended["credentialSubject"]["memberLevel"] = json!("gold");
    let result =
        proof.verify_with_public_key(&extended, secret.get_public_bytes(), VerifyOptions::new());
    assert!(
        matches!(result, Err(DataIntegrityError::Canonicalization(_))),
        "an undefined term must fail canonicalization, got {result:?}"
    );
}

/// Signing applies the same rule, so a signed document always verifies.
#[tokio::test]
async fn rdfc_sign_rejects_undefined_term() {
    let mut doc = membership_credential();
    doc["credentialSubject"]["memberLevel"] = json!("gold");
    let result = sign_rdfc(&doc, &reference_secret()).await;
    assert!(
        matches!(result, Err(DataIntegrityError::Canonicalization(_))),
        "an undefined term must fail canonicalization, got {result:?}"
    );
}

/// The proof configuration is expanded in safe mode too: under the VC 1.1
/// context alone, the Data Integrity proof terms (`created`, `cryptosuite`)
/// are undefined. Adding the Data Integrity context defines them.
#[tokio::test]
async fn rdfc_proof_config_terms_must_be_defined() {
    let secret = reference_secret();
    let mut doc = json!({
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "issuanceDate": "2023-01-01T00:00:00Z",
        "credentialSubject": { "id": "did:example:abcdefgh" }
    });
    let result = sign_rdfc(&doc, &secret).await;
    assert!(
        matches!(result, Err(DataIntegrityError::Canonicalization(_))),
        "undefined proof configuration terms must fail canonicalization, got {result:?}"
    );

    doc["@context"] = json!([
        "https://www.w3.org/2018/credentials/v1",
        "https://w3id.org/security/data-integrity/v2"
    ]);
    let proof = sign_rdfc(&doc, &secret).await.expect("sign");
    proof
        .verify_with_public_key(&doc, secret.get_public_bytes(), VerifyOptions::new())
        .expect("verify");
}
