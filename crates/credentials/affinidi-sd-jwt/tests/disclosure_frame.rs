//! A disclosure frame either takes effect or is refused: a claim it was meant
//! to hide is never signed as always visible.

use affinidi_sd_jwt::error::SdJwtError;
use affinidi_sd_jwt::hasher::Sha256Hasher;
use affinidi_sd_jwt::holder::{present, resolve_claims};
use affinidi_sd_jwt::issuer::issue;
use affinidi_sd_jwt::signer::test_utils::HmacSha256Signer;
use affinidi_sd_jwt::{Disclosure, SdJwt};
use serde_json::{Value, json};

fn try_issue(claims: Value, frame: Value) -> Result<SdJwt, SdJwtError> {
    let signer = HmacSha256Signer::new(b"test-key-for-hmac-256-signing!!");
    issue(&claims, &frame, &signer, &Sha256Hasher, None)
}

#[track_caller]
fn refused(claims: Value, frame: Value) {
    let result = try_issue(claims, frame.clone());
    assert!(
        matches!(result, Err(SdJwtError::InvalidFrame(_))),
        "frame {frame} was not refused: {:?}",
        result.map(|sd_jwt| sd_jwt.payload())
    );
}

#[test]
fn a_frame_that_is_not_an_object_is_refused() {
    let claims = json!({ "name": "Wei", "birthdate": "1990-04-12" });
    refused(claims.clone(), json!(["birthdate"]));
    refused(claims.clone(), json!("birthdate"));
    refused(claims, json!(true));
}

#[test]
fn a_nested_frame_that_is_not_an_object_is_refused() {
    refused(
        json!({ "address": { "street": "x" } }),
        json!({ "address": ["street"] }),
    );
    refused(
        json!({ "address": { "street": "x" } }),
        json!({ "_sd": ["address"], "address": ["street"] }),
    );
    refused(
        json!({ "nationalities": ["SG", "MY"] }),
        json!({ "nationalities": [0] }),
    );
}

#[test]
fn an_sd_that_is_not_an_array_of_strings_is_refused() {
    let claims = json!({ "birthdate": "1990-04-12" });
    refused(claims.clone(), json!({ "_sd": "birthdate" }));
    refused(claims.clone(), json!({ "_sd": { "birthdate": true } }));
    refused(claims, json!({ "_sd": ["birthdate", 1] }));
}

#[test]
fn array_elements_named_by_anything_but_an_index_string_are_refused() {
    let claims = json!({ "nationalities": ["SG", "MY"] });
    refused(
        claims.clone(),
        json!({ "nationalities": { "_sd": [0, 1] } }),
    );
    refused(
        claims.clone(),
        json!({ "nationalities": { "_sd": ["SG"] } }),
    );
    refused(claims, json!({ "nationalities": { "_sd": ["-1"] } }));
}

#[test]
fn a_decoy_count_that_is_not_a_count_is_refused() {
    let claims = json!({ "a": 1 });
    refused(claims.clone(), json!({ "_sd_decoy": "3" }));
    refused(claims.clone(), json!({ "_sd_decoy": -1 }));
    refused(claims, json!({ "_sd_decoy": 1.5 }));
}

#[test]
fn claims_with_reserved_sd_keys_are_refused() {
    refused(json!({ "_sd": ["mine"], "a": 1 }), json!({ "_sd": ["a"] }));
    refused(json!({ "a": { "_sd": "mine" } }), json!({}));
    refused(json!({ "_sd_alg": "sha-512", "a": 1 }), json!({}));
}

#[test]
fn no_frame_still_issues_every_claim_as_always_visible() {
    for frame in [json!({}), Value::Null] {
        let sd_jwt = try_issue(json!({ "name": "Wei" }), frame).unwrap();
        assert!(sd_jwt.disclosures.is_empty());
        assert_eq!(sd_jwt.payload().unwrap()["name"], "Wei");
    }
}

/// The frame under a selectively disclosable array element applies, so the
/// holder can reveal the element and still withhold a member of it.
#[test]
fn a_frame_nested_in_a_disclosable_array_element_applies() {
    let claims = json!({ "addresses": [{ "city": "Singapore", "street": "1 Demo Street" }] });
    let frame = json!({ "addresses": { "_sd": ["0"], "0": { "_sd": ["street"] } } });
    let sd_jwt = try_issue(claims.clone(), frame).unwrap();
    assert_eq!(sd_jwt.disclosures.len(), 2);

    let element: Vec<&Disclosure> = sd_jwt
        .disclosures
        .iter()
        .filter(|d| d.claim_name.is_none())
        .collect();
    let shown = present(&sd_jwt, &element, None, &Sha256Hasher).unwrap();
    assert!(!shown.serialize().contains(&street(&sd_jwt).serialized));
    assert_eq!(
        resolve_claims(&shown.payload().unwrap(), &shown.disclosures).unwrap(),
        json!({ "addresses": [{ "city": "Singapore" }] })
    );

    // With both disclosures, the whole element comes back.
    assert_eq!(
        resolve_claims(&sd_jwt.payload().unwrap(), &sd_jwt.disclosures).unwrap(),
        claims
    );
}

fn street(sd_jwt: &SdJwt) -> &Disclosure {
    sd_jwt
        .disclosures
        .iter()
        .find(|d| d.claim_name.as_deref() == Some("street"))
        .expect("a street disclosure")
}
