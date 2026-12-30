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
fn a_frame_on_a_claim_with_no_members_is_refused() {
    let claims = json!({ "birthdate": "1990-04-12" });
    refused(claims.clone(), json!({ "birthdate": true }));
    refused(claims.clone(), json!({ "birthdate": [] }));
    refused(claims.clone(), json!({ "birthdate": { "_sd": ["year"] } }));
    refused(claims.clone(), json!({ "birthdate": { "_sd": "year" } }));
    refused(claims, json!({ "_sd": ["birthdate"], "birthdate": true }));
}

#[test]
fn a_frame_on_an_array_element_with_no_members_is_refused() {
    let claims = json!({ "nationalities": ["SG", "MY"] });
    refused(claims.clone(), json!({ "nationalities": { "0": true } }));
    refused(
        claims.clone(),
        json!({ "nationalities": { "0": { "_sd": ["x"] } } }),
    );
    refused(
        claims,
        json!({ "nationalities": { "_sd": ["0"], "0": true } }),
    );
}

#[test]
fn a_frame_nested_in_an_array_frame_by_anything_but_an_index_is_refused() {
    let claims = json!({ "addresses": [{ "street": "x" }] });
    for name in ["street", "00", "-1"] {
        refused(
            claims.clone(),
            json!({ "addresses": { name: { "_sd": ["street"] } } }),
        );
    }
}

#[test]
fn decoys_for_an_array_are_refused() {
    let claims = json!({ "nationalities": ["SG", "MY"] });
    for count in [json!(3), json!("3"), json!(-1)] {
        refused(
            claims.clone(),
            json!({ "nationalities": { "_sd": ["0"], "_sd_decoy": count } }),
        );
    }
}

/// `null` is "not given" everywhere in a frame, and an empty frame or a decoy
/// count of 0 asks for nothing.
#[test]
fn a_frame_that_asks_for_nothing_is_accepted() {
    let claims = json!({ "name": "Wei", "nationalities": ["SG"] });
    for frame in [
        json!({ "_sd": null, "_sd_decoy": null }),
        json!({ "name": null, "nationalities": null }),
        json!({ "name": {}, "nationalities": { "0": {}, "_sd_decoy": 0 } }),
        json!({ "nationalities": { "_sd": null, "_sd_decoy": null, "0": null } }),
    ] {
        let sd_jwt = try_issue(claims.clone(), frame.clone()).expect("an accepted frame");
        assert!(sd_jwt.disclosures.is_empty(), "frame {frame}");
        assert_eq!(sd_jwt.payload().unwrap(), claims, "frame {frame}");
    }
}

/// One frame can serve optional claims: what it says about a claim or element
/// that does not exist is ignored, and the rest applies.
#[test]
fn a_frame_for_absent_claims_is_ignored() {
    let sd_jwt = try_issue(
        json!({ "name": "Wei", "nationalities": ["SG"] }),
        json!({
            "_sd": ["name", "email"],
            "address": { "_sd": ["street"] },
            "nationalities": { "_sd": ["0", "1"], "1": { "_sd": ["x"] } }
        }),
    )
    .unwrap();
    assert_eq!(sd_jwt.disclosures.len(), 2);
}

/// A caller can put a claim's value in the frame by mistake; the error says
/// where, and must not repeat it.
#[test]
fn an_error_gives_the_place_and_type_but_not_the_content() {
    let claims = json!({
        "a": { "b": "SECRET" },
        "list": ["SECRET"],
        "plain": "SECRET"
    });
    for (frame, place) in [
        (
            json!("SECRET"),
            "at the top level: expected an object, got a string",
        ),
        (
            json!(["SECRET"]),
            "at the top level: expected an object, got an array",
        ),
        (
            json!({ "_sd": "SECRET" }),
            "at /_sd: expected an array of strings, got a string",
        ),
        (
            json!({ "_sd": ["a", ["SECRET"]] }),
            "at /_sd/1: expected a string, got an array",
        ),
        (
            json!({ "_sd_decoy": "SECRET" }),
            "at /_sd_decoy: expected a non-negative integer, got a string",
        ),
        (
            json!({ "a": "SECRET" }),
            "at /a: expected an object, got a string",
        ),
        (
            json!({ "a": { "b": ["SECRET"] } }),
            "at /a/b: expected an object, got an array",
        ),
        (json!({ "a": { "b": { "SECRET": 1 } } }), "at /a/b: "),
        (json!({ "plain": { "_sd": ["SECRET"] } }), "at /plain: "),
        (
            json!({ "list": { "_sd": ["SECRET"] } }),
            "at /list/_sd/0: expected an element index",
        ),
        (
            json!({ "list": { "0": "SECRET" } }),
            "at /list/0: expected an object, got a string",
        ),
        (json!({ "list": { "SECRET": {} } }), "at /list: "),
        (
            json!({ "list": { "_sd_decoy": 7 } }),
            "at /list/_sd_decoy: ",
        ),
    ] {
        let error = try_issue(claims.clone(), frame.clone())
            .expect_err("a refused frame")
            .to_string();
        assert!(error.contains(place), "frame {frame}: {error}");
        assert!(!error.contains("SECRET") && !error.contains('7'), "{error}");
    }
}

#[test]
fn claims_with_reserved_sd_keys_are_refused() {
    refused(json!({ "_sd": ["mine"], "a": 1 }), json!({ "_sd": ["a"] }));
    refused(json!({ "a": { "_sd": "mine" } }), json!({}));
    refused(json!({ "_sd_alg": "sha-512", "a": 1 }), json!({}));
    refused(json!({ "a": { "_sd_alg": "sha-512" } }), json!({}));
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
