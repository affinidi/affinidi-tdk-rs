//! Additional Key Binding JWT claims: the holder signs them, the verifier gets
//! them back, and they never replace the claims that bind the presentation.

use affinidi_sd_jwt::error::SdJwtError;
use affinidi_sd_jwt::hasher::Sha256Hasher;
use affinidi_sd_jwt::holder::{KbJwtInput, present, present_with_kb_claims};
use affinidi_sd_jwt::issuer::issue;
use affinidi_sd_jwt::signer::test_utils::{
    HmacSha256Signer, HmacSha256Verifier, hmac_test_jwk, hmac_verifier_from_jwk,
};
use affinidi_sd_jwt::verifier::{KeyBoundResult, verify_key_bound};
use affinidi_sd_jwt::{KbFreshness, KeyBindingCheck, SdJwt, VerificationOptions, verifier};
use serde_json::{Map, Value, json};

const ISSUER: &[u8] = b"issuer-key-for-hmac-256-signing!";
const HOLDER: &[u8] = b"holder-key-for-hmac-256-signing!";
const AUD: &str = "https://verifier.example";
const NONCE: &str = "nonce-1";
const NOW: i64 = 1_700_000_000;

fn credential() -> SdJwt {
    issue(
        &json!({ "iss": "https://issuer.example", "name": "Wei" }),
        &json!({ "_sd": ["name"] }),
        &HmacSha256Signer::new(ISSUER),
        &Sha256Hasher,
        Some(&hmac_test_jwk(HOLDER)),
    )
    .unwrap()
}

fn transaction() -> Map<String, Value> {
    let claims =
        json!({ "transaction_data_hashes": ["fOBUSQvo46yQO-wRwXBcGqvnbKIueISEL961_Sjd4do"] });
    claims.as_object().unwrap().clone()
}

fn presented(key: &[u8], kb_claims: &Map<String, Value>) -> Result<SdJwt, SdJwtError> {
    let sd_jwt = credential();
    let revealed: Vec<_> = sd_jwt.disclosures.iter().collect();
    let kb = KbJwtInput {
        audience: AUD,
        nonce: NONCE,
        signer: &HmacSha256Signer::new(key),
        iat: NOW as u64,
    };
    present_with_kb_claims(&sd_jwt, &revealed, &kb, kb_claims, &Sha256Hasher)
}

fn check(nonce: &str) -> KeyBindingCheck<'_> {
    KeyBindingCheck::new(
        AUD,
        nonce,
        KbFreshness::new(NOW, 300),
        &hmac_verifier_from_jwk,
    )
}

fn verified(sd_jwt: &SdJwt, nonce: &str) -> Result<KeyBoundResult, SdJwtError> {
    let issuer = HmacSha256Verifier::new(ISSUER);
    verify_key_bound(sd_jwt, &issuer, &Sha256Hasher, &check(nonce))
}

#[test]
fn additional_claims_reach_the_verifier() {
    let sent = presented(HOLDER, &transaction()).unwrap();
    let received = SdJwt::parse(&sent.serialize(), &Sha256Hasher).unwrap();
    let result = verified(&received, NONCE).unwrap();
    assert_eq!(result.claims["name"], "Wei");
    assert_eq!(
        result.kb_claims["transaction_data_hashes"],
        transaction()["transaction_data_hashes"]
    );
    assert_eq!(result.kb_claims["aud"], AUD);
    assert_eq!(result.kb_claims["nonce"], NONCE);
    assert_eq!(result.kb_claims["iat"], NOW);
}

#[test]
fn claims_that_bind_the_presentation_are_refused() {
    for name in ["iat", "aud", "nonce", "sd_hash"] {
        let mut claims = transaction();
        claims.insert(name.into(), json!("mine"));
        let result = presented(HOLDER, &claims);
        assert!(
            matches!(result, Err(SdJwtError::KeyBinding(_))),
            "{name} was not refused"
        );
    }
}

#[test]
fn a_changed_claim_is_refused() {
    let sent = presented(HOLDER, &transaction()).unwrap();
    let other = presented(HOLDER, &Map::new()).unwrap();
    // The payload of one KB-JWT under the signature of another.
    let (a, b) = (sent.kb_jwt.unwrap(), other.kb_jwt.unwrap());
    let (a, b): (Vec<_>, Vec<_>) = (a.split('.').collect(), b.split('.').collect());
    let kb_jwt = format!("{}.{}.{}", a[0], a[1], b[2]);
    let mixed = SdJwt::new(sent.jws, sent.disclosures, Some(kb_jwt));
    assert!(verified(&mixed, NONCE).is_err());
}

#[test]
fn key_binding_is_required_and_checked() {
    let sent = presented(HOLDER, &transaction()).unwrap();
    assert!(verified(&sent, "another-nonce").is_err());
    let stolen = presented(b"thief-key-for-hmac-256-signing!!", &transaction()).unwrap();
    assert!(verified(&stolen, NONCE).is_err());
    let sd_jwt = credential();
    let revealed: Vec<_> = sd_jwt.disclosures.iter().collect();
    let without = present(&sd_jwt, &revealed, None, &Sha256Hasher).unwrap();
    assert!(matches!(
        verified(&without, NONCE),
        Err(SdJwtError::KeyBinding(_))
    ));
}

#[test]
fn a_wrong_issuer_key_is_refused() {
    let sent = presented(HOLDER, &transaction()).unwrap();
    let other = HmacSha256Verifier::new(b"other-issuer-key-for-hmac-256!!!");
    let result = verify_key_bound(&sent, &other, &Sha256Hasher, &check(NONCE));
    // The issuer's signature is what fails, not the key binding.
    assert!(matches!(result, Err(SdJwtError::Verification(_))));
}

#[test]
fn a_disclosure_removed_after_signing_is_refused() {
    let sent = presented(HOLDER, &transaction()).unwrap();
    assert!(!sent.disclosures.is_empty());
    let trimmed = SdJwt::new(sent.jws, vec![], sent.kb_jwt);
    // The issuer-signed part still verifies; `sd_hash` no longer matches.
    let Err(SdJwtError::KeyBinding(reason)) = verified(&trimmed, NONCE) else {
        panic!("a trimmed presentation was not refused by key binding");
    };
    assert!(reason.contains("sd_hash"), "{reason}");
}

#[test]
fn verify_accepts_additional_claims() {
    let sent = presented(HOLDER, &transaction()).unwrap();
    let options = VerificationOptions::with_key_binding(check(NONCE));
    let issuer = HmacSha256Verifier::new(ISSUER);
    let result = verifier::verify(&sent, &issuer, &Sha256Hasher, &options).unwrap();
    assert!(result.is_verified());
}
