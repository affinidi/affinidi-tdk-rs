/*!
 * SD-JWT Issuance: create SD-JWTs from claims and a disclosure frame.
 *
 * The disclosure frame mirrors the claims structure and uses:
 * - `"_sd"`: array of claim names to make selectively disclosable
 * - `"_sd_decoy"`: number of decoy digests to add
 *
 * Array element disclosures use `"_sd"` with element indices as strings.
 *
 * A frame that is not shaped like this, or that does not fit the claim it is
 * for, is refused. Ignoring it would sign the claims it was meant to hide as
 * always visible. `null` anywhere in a frame means "not given".
 *
 * One frame can serve claims that are not always present: a name in `_sd`, an
 * array index past the end, or a nested frame for a claim or element that does
 * not exist is ignored.
 */

use serde_json::{Map, Value};

use crate::SdJwt;
use crate::disclosure::{Disclosure, RESERVED_CLAIM_NAMES, generate_decoy_digest};
use crate::error::{Result, SdJwtError};
use crate::hasher::SdHasher;
use crate::signer::JwtSigner;

/// The JWT `typ` of a plain SD-JWT (RFC 9901 §9.11).
pub const SD_JWT_TYP: &str = "sd+jwt";

/// The JWT `typ` of an SD-JWT VC (draft-ietf-oauth-sd-jwt-vc §3.2.1), which
/// OpenID4VP's `dc+sd-jwt` credential format expects.
pub const DC_SD_JWT_TYP: &str = "dc+sd-jwt";

/// Issue an SD-JWT from claims and a disclosure frame, typed [`SD_JWT_TYP`].
///
/// For an SD-JWT VC use [`issue_with_typ`] with [`DC_SD_JWT_TYP`].
///
/// # Arguments
///
/// * `claims` - The full claims to include in the JWT payload
/// * `disclosure_frame` - Specifies which claims are selectively disclosable
/// * `signer` - Signs the JWT
/// * `hasher` - Hash function for disclosure digests (typically SHA-256)
/// * `holder_jwk` - Optional holder public key JWK for key binding (`cnf` claim)
///
/// # Errors
///
/// Returns [`SdJwtError::InvalidFrame`] if:
/// - `claims` is not a JSON object
/// - The disclosure frame references reserved claim names (`_sd`, `_sd_alg`, `...`)
/// - The input claims contain `"..."`, `"_sd"` or `"_sd_alg"` as a key at any
///   level (reserved per RFC 9901 §4.1 and §4.1.1)
/// - The disclosure frame, or a frame nested in it, is neither an object nor
///   `null`; an `_sd` is not an array of strings (for an array claim, of
///   element indices as strings); or an `_sd_decoy` is not a non-negative
///   integer
/// - A frame that is not empty is given for a claim or element that is neither
///   an object nor an array
/// - A frame nested in an array claim's frame is not named by an element index
/// - An array claim's frame asks for decoys (RFC 9901 §4.2.5 allows them in
///   arrays, but this crate adds them to objects only)
/// - `claims` contains `cnf` and `holder_jwk` is also given
///
/// An error about the frame gives the place in it and the JSON type found
/// there, never the content, which could be a claim's value.
///
/// A name in `_sd`, an array index past the end, or a nested frame for a claim
/// or element that does not exist is not an error: it is ignored, so one frame
/// can serve optional claims.
pub fn issue(
    claims: &Value,
    disclosure_frame: &Value,
    signer: &dyn JwtSigner,
    hasher: &dyn SdHasher,
    holder_jwk: Option<&Value>,
) -> Result<SdJwt> {
    issue_with_typ(
        claims,
        disclosure_frame,
        signer,
        hasher,
        holder_jwk,
        SD_JWT_TYP,
    )
}

/// Issue an SD-JWT as [`issue`] does, with `typ` as the JWT header `typ`.
///
/// Verifiers of SD-JWT VCs check the header for [`DC_SD_JWT_TYP`], and a
/// signer cannot change it afterwards without re-signing.
///
/// # Errors
///
/// As [`issue`], and [`SdJwtError::InvalidFrame`] if `typ` is empty.
pub fn issue_with_typ(
    claims: &Value,
    disclosure_frame: &Value,
    signer: &dyn JwtSigner,
    hasher: &dyn SdHasher,
    holder_jwk: Option<&Value>,
    typ: &str,
) -> Result<SdJwt> {
    if typ.is_empty() {
        return Err(SdJwtError::InvalidFrame("typ must not be empty".into()));
    }
    let claims_obj = claims
        .as_object()
        .ok_or_else(|| SdJwtError::InvalidFrame("claims must be a JSON object".into()))?;

    // Validate no reserved keys in claims (C3)
    validate_no_reserved_keys(claims)?;

    // The key binding comes from `holder_jwk`; a `cnf` in the claims as well
    // would be silently replaced, so refuse the ambiguity.
    if holder_jwk.is_some() && claims_obj.contains_key("cnf") {
        return Err(SdJwtError::InvalidFrame(
            "claims contain `cnf` and `holder_jwk` is given; pass the holder key in one place only"
                .into(),
        ));
    }

    let frame_obj = frame_object(disclosure_frame, "")?;

    let mut disclosures = Vec::new();
    let mut payload_obj = process_object(claims_obj, frame_obj, "", hasher, &mut disclosures)?;

    // Add _sd_alg when disclosures exist (C2), and always for a hash other
    // than the one a verifier assumes when it is absent
    if !disclosures.is_empty() || hasher.alg_name() != crate::verifier::DEFAULT_SD_ALG {
        payload_obj.insert(
            "_sd_alg".to_string(),
            Value::String(hasher.alg_name().to_string()),
        );
    }

    // Add cnf claim for holder key binding
    if let Some(jwk) = holder_jwk {
        payload_obj.insert("cnf".to_string(), serde_json::json!({ "jwk": jwk }));
    }

    let payload = Value::Object(payload_obj);

    // Build JWT header
    let mut header = serde_json::json!({
        "alg": signer.algorithm(),
        "typ": typ,
    });
    if let Some(kid) = signer.key_id() {
        header
            .as_object_mut()
            .unwrap()
            .insert("kid".to_string(), Value::String(kid.to_string()));
    }

    let jws = signer.sign_jwt(&header, &payload)?;

    Ok(SdJwt {
        jws,
        disclosures,
        kb_jwt: None,
    })
}

/// Refuse the frame at `path` (`/address/0`; empty for the whole frame). The
/// error names the JSON type found, not the content: a caller can have put a
/// claim's value there.
fn invalid_frame(path: &str, expected: &str, found: &Value) -> SdJwtError {
    let place = if path.is_empty() {
        "the top level"
    } else {
        path
    };
    let found = match found {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    };
    SdJwtError::InvalidFrame(format!("at {place}: expected {expected}, got {found}"))
}

/// A frame as an object; `null` is no frame. Anything else is refused.
fn frame_object<'a>(frame: &'a Value, path: &str) -> Result<Option<&'a Map<String, Value>>> {
    match frame {
        Value::Null => Ok(None),
        Value::Object(obj) => Ok(Some(obj)),
        other => Err(invalid_frame(path, "an object", other)),
    }
}

/// A member of a frame; `null` is the same as absent.
fn frame_member<'a>(frame: Option<&'a Map<String, Value>>, name: &str) -> Option<&'a Value> {
    frame.and_then(|f| f.get(name)).filter(|v| !v.is_null())
}

/// The strings of a frame's `_sd`; none when it has no `_sd`.
fn frame_sd<'a>(frame: Option<&'a Map<String, Value>>, path: &str) -> Result<Vec<&'a str>> {
    let Some(sd) = frame_member(frame, "_sd") else {
        return Ok(Vec::new());
    };
    let entries = sd
        .as_array()
        .ok_or_else(|| invalid_frame(&format!("{path}/_sd"), "an array of strings", sd))?;
    entries
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            entry
                .as_str()
                .ok_or_else(|| invalid_frame(&format!("{path}/_sd/{i}"), "a string", entry))
        })
        .collect()
}

/// A frame's `_sd_decoy`; 0 when it has none.
fn frame_decoys(frame: Option<&Map<String, Value>>, path: &str) -> Result<u64> {
    let Some(count) = frame_member(frame, "_sd_decoy") else {
        return Ok(0);
    };
    count.as_u64().ok_or_else(|| {
        invalid_frame(
            &format!("{path}/_sd_decoy"),
            "a non-negative integer",
            count,
        )
    })
}

/// Recursively validate that no claim key is `"..."`, `"_sd"` (RFC 9901 §4.1)
/// or `"_sd_alg"` (§4.1.1: never nested, and at the top level set by us).
fn validate_no_reserved_keys(value: &Value) -> Result<()> {
    match value {
        Value::Object(obj) => {
            if let Some(key) = RESERVED_CLAIM_NAMES.iter().find(|k| obj.contains_key(**k)) {
                return Err(SdJwtError::InvalidFrame(format!(
                    "\"{key}\" is a reserved key and must not appear in claims"
                )));
            }
            for val in obj.values() {
                validate_no_reserved_keys(val)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                validate_no_reserved_keys(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Recursively process a claims object against the disclosure frame at `path`.
fn process_object(
    claims: &Map<String, Value>,
    frame: Option<&Map<String, Value>>,
    path: &str,
    hasher: &dyn SdHasher,
    disclosures: &mut Vec<Disclosure>,
) -> Result<Map<String, Value>> {
    let sd_claims = frame_sd(frame, path)?;

    // Validate no reserved claim names in _sd array (S2)
    for name in &sd_claims {
        if RESERVED_CLAIM_NAMES.contains(name) {
            return Err(SdJwtError::InvalidFrame(format!(
                "\"{name}\" is a reserved claim name and cannot be selectively disclosed"
            )));
        }
    }

    let decoy_count = frame_decoys(frame, path)?;

    let mut result = Map::new();
    let mut sd_digests: Vec<String> = Vec::new();

    for (key, value) in claims {
        // A frame nested under the claim applies, or is refused, whether or not
        // the claim itself is selectively disclosable.
        let processed = match frame.and_then(|f| f.get(key)) {
            Some(sub_frame) => {
                let path = format!("{path}/{key}");
                process_value(value, sub_frame, &path, hasher, disclosures)?
            }
            None => value.clone(),
        };
        if sd_claims.contains(&key.as_str()) {
            let disclosure = Disclosure::new_claim(key, processed, hasher)?;
            sd_digests.push(disclosure.digest.clone());
            disclosures.push(disclosure);
        } else {
            result.insert(key.clone(), processed);
        }
    }

    for _ in 0..decoy_count {
        sd_digests.push(generate_decoy_digest(hasher));
    }

    if !sd_digests.is_empty() {
        sd_digests.sort();
        result.insert(
            "_sd".to_string(),
            Value::Array(sd_digests.into_iter().map(Value::String).collect()),
        );
    }

    Ok(result)
}

/// Process a value that has a frame, at `path`.
fn process_value(
    value: &Value,
    frame: &Value,
    path: &str,
    hasher: &dyn SdHasher,
    disclosures: &mut Vec<Disclosure>,
) -> Result<Value> {
    let frame_obj = frame_object(frame, path)?;
    match value {
        Value::Object(obj) => {
            process_object(obj, frame_obj, path, hasher, disclosures).map(Value::Object)
        }
        Value::Array(arr) => process_array(arr, frame_obj, path, hasher, disclosures),
        // Nothing inside this value can be hidden, so the frame can't apply.
        _ if frame_obj.is_some_and(|f| !f.is_empty()) => Err(SdJwtError::InvalidFrame(format!(
            "at {path}: the claim is neither an object nor an array, so a frame can't apply to it"
        ))),
        _ => Ok(value.clone()),
    }
}

/// Process an array, potentially making some elements selectively disclosable.
fn process_array(
    array: &[Value],
    frame: Option<&Map<String, Value>>,
    path: &str,
    hasher: &dyn SdHasher,
    disclosures: &mut Vec<Disclosure>,
) -> Result<Value> {
    if frame_decoys(frame, path)? > 0 {
        return Err(SdJwtError::InvalidFrame(format!(
            "at {path}/_sd_decoy: decoys are not supported in an array"
        )));
    }

    let sd_indices = frame_sd(frame, path)?
        .into_iter()
        .enumerate()
        .map(|(i, index)| {
            index.parse::<usize>().map_err(|_| {
                SdJwtError::InvalidFrame(format!(
                    "at {path}/_sd/{i}: expected an element index, such as \"0\""
                ))
            })
        })
        .collect::<Result<Vec<usize>>>()?;

    // Any other member can't be meant for an element, whatever the array holds.
    // It isn't named in the error: unlike a path, it matches nothing in the
    // claims, so it could be a value put there by mistake.
    let is_index = |name: &str| name.parse::<usize>().is_ok_and(|i| i.to_string() == name);
    if frame.into_iter().flatten().any(|(name, sub_frame)| {
        name != "_sd" && name != "_sd_decoy" && !sub_frame.is_null() && !is_index(name)
    }) {
        return Err(SdJwtError::InvalidFrame(format!(
            "at {path}: a frame nested in an array claim's frame must be named by an element index"
        )));
    }

    let mut result = Vec::new();

    for (i, element) in array.iter().enumerate() {
        // As for an object member: a nested frame applies or is refused.
        let processed = match frame.and_then(|f| f.get(&i.to_string())) {
            Some(sub_frame) => {
                let path = format!("{path}/{i}");
                process_value(element, sub_frame, &path, hasher, disclosures)?
            }
            None => element.clone(),
        };
        if sd_indices.contains(&i) {
            let disclosure = Disclosure::new_array_element(processed, hasher)?;
            result.push(serde_json::json!({"...": disclosure.digest.clone()}));
            disclosures.push(disclosure);
        } else {
            result.push(processed);
        }
    }

    Ok(Value::Array(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hasher::Sha256Hasher;
    use crate::signer::test_utils::HmacSha256Signer;

    fn test_signer() -> HmacSha256Signer {
        HmacSha256Signer::new(b"test-key-for-hmac-256-signing!!")
    }

    #[test]
    fn issue_simple_flat_claims() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({
            "sub": "user123",
            "given_name": "John",
            "family_name": "Doe",
            "email": "john@example.com"
        });

        let frame = serde_json::json!({
            "_sd": ["given_name", "family_name", "email"]
        });

        let sd_jwt = issue(&claims, &frame, &signer, &hasher, None).unwrap();
        assert_eq!(sd_jwt.disclosures.len(), 3);

        let payload = sd_jwt.payload().unwrap();
        assert_eq!(payload["sub"], "user123");
        assert!(payload.get("given_name").is_none());
        assert_eq!(payload["_sd"].as_array().unwrap().len(), 3);
        assert_eq!(payload["_sd_alg"], "sha-256");
    }

    #[test]
    fn issue_with_nested_object() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({
            "sub": "user123",
            "address": {
                "street": "123 Main St",
                "city": "Anytown",
                "state": "CA"
            }
        });

        let frame = serde_json::json!({
            "address": { "_sd": ["street", "city"] }
        });

        let sd_jwt = issue(&claims, &frame, &signer, &hasher, None).unwrap();
        assert_eq!(sd_jwt.disclosures.len(), 2);

        let payload = sd_jwt.payload().unwrap();
        assert_eq!(payload["address"]["state"], "CA");
        assert!(payload["address"].get("street").is_none());
    }

    #[test]
    fn issue_entire_nested_object_as_disclosure() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({
            "sub": "user123",
            "address": { "street": "123 Main St", "city": "Anytown" }
        });

        let frame = serde_json::json!({ "_sd": ["address"] });

        let sd_jwt = issue(&claims, &frame, &signer, &hasher, None).unwrap();
        assert_eq!(sd_jwt.disclosures.len(), 1);
        assert_eq!(sd_jwt.disclosures[0].claim_value["street"], "123 Main St");
    }

    #[test]
    fn issue_with_array_element_disclosures() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({ "nationalities": ["US", "DE", "FR"] });
        let frame = serde_json::json!({ "nationalities": { "_sd": ["0", "2"] } });

        let sd_jwt = issue(&claims, &frame, &signer, &hasher, None).unwrap();
        assert_eq!(sd_jwt.disclosures.len(), 2);

        let payload = sd_jwt.payload().unwrap();
        let arr = payload["nationalities"].as_array().unwrap();
        assert!(arr[0].get("...").is_some());
        assert_eq!(arr[1], "DE");
        assert!(arr[2].get("...").is_some());
    }

    #[test]
    fn issue_with_decoy_digests() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({ "sub": "user123", "name": "John" });
        let frame = serde_json::json!({ "_sd": ["name"], "_sd_decoy": 3 });

        let sd_jwt = issue(&claims, &frame, &signer, &hasher, None).unwrap();
        assert_eq!(sd_jwt.disclosures.len(), 1);
        assert_eq!(
            sd_jwt.payload().unwrap()["_sd"].as_array().unwrap().len(),
            4
        );
    }

    #[test]
    fn issue_with_holder_key_binding() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let holder_jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256",
            "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
            "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
        });

        let claims = serde_json::json!({ "sub": "user123", "name": "John" });
        let frame = serde_json::json!({ "_sd": ["name"] });

        let sd_jwt = issue(&claims, &frame, &signer, &hasher, Some(&holder_jwk)).unwrap();
        let payload = sd_jwt.payload().unwrap();
        assert_eq!(payload["cnf"]["jwk"]["kty"], "EC");
    }

    #[test]
    fn issue_refuses_cnf_in_claims_with_holder_jwk() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let holder_jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256",
            "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
            "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
        });
        let claims = serde_json::json!({ "sub": "user123", "cnf": { "jwk": { "kty": "EC" } } });

        let err = issue(
            &claims,
            &serde_json::json!({}),
            &signer,
            &hasher,
            Some(&holder_jwk),
        );
        assert!(matches!(err, Err(SdJwtError::InvalidFrame(_))));

        // Without holder_jwk, a caller-supplied cnf is kept as before.
        let sd_jwt = issue(&claims, &serde_json::json!({}), &signer, &hasher, None).unwrap();
        assert_eq!(sd_jwt.payload().unwrap()["cnf"]["jwk"]["kty"], "EC");
    }

    #[test]
    fn issue_no_disclosures_omits_sd_alg() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({ "sub": "user123", "name": "John" });
        let frame = serde_json::json!({});

        let sd_jwt = issue(&claims, &frame, &signer, &hasher, None).unwrap();
        assert!(sd_jwt.disclosures.is_empty());
        let payload = sd_jwt.payload().unwrap();
        // _sd_alg should NOT be present when there are no disclosures
        assert!(payload.get("_sd_alg").is_none());
    }

    #[test]
    fn issue_no_disclosures_names_a_non_default_sd_alg() {
        let signer = test_signer();
        let claims = serde_json::json!({ "sub": "user123" });
        let sd_jwt = issue(
            &claims,
            &serde_json::json!({}),
            &signer,
            &crate::hasher::Sha384Hasher,
            None,
        )
        .unwrap();
        assert_eq!(sd_jwt.payload().unwrap()["_sd_alg"], "sha-384");
    }

    #[test]
    fn issue_rejects_reserved_claim_name_sd() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({ "_sd": "bad", "name": "John" });
        let frame = serde_json::json!({ "_sd": ["_sd"] });

        let result = issue(&claims, &frame, &signer, &hasher, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("reserved"));
    }

    #[test]
    fn issue_rejects_reserved_claim_name_dots() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({ "...": "bad", "name": "John" });
        let frame = serde_json::json!({ "_sd": ["..."] });

        let result = issue(&claims, &frame, &signer, &hasher, None);
        assert!(result.is_err());
    }

    #[test]
    fn issue_rejects_dots_key_in_claims() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({ "name": "John", "nested": { "...": "bad" } });
        let frame = serde_json::json!({});

        let result = issue(&claims, &frame, &signer, &hasher, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("reserved key"));
    }

    #[test]
    fn issue_serialization_format() {
        let hasher = Sha256Hasher;
        let signer = test_signer();

        let claims = serde_json::json!({ "sub": "user123", "name": "John" });
        let frame = serde_json::json!({ "_sd": ["name"] });

        let sd_jwt = issue(&claims, &frame, &signer, &hasher, None).unwrap();
        let serialized = sd_jwt.serialize();

        assert!(serialized.ends_with('~'));
        let parts: Vec<&str> = serialized.split('~').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].split('.').count(), 3);
    }
}
