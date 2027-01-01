//! Extends the SSI Crate Document with new methods and functions

use crate::{
    DID, Document, DocumentError, scid::same_reference, verification_method::VerificationMethod,
};
use std::collections::HashMap;

/// Lookups by id match a `did:scid` reference by DID and fragment, ignoring its
/// `src` locator (see [`crate::scid`]): a document lists its keys under the
/// bare DID, and a reference may carry `src` so its recipient can resolve it.
pub trait DocumentExt {
    /// Does this DID contain authentication verification_method with the given id?
    fn contains_authentication(&self, id: &str) -> bool;

    /// Does this DID contain a key agreement with the given id?
    fn contains_key_agreement(&self, id: &str) -> bool;

    /// Does this DID contain an assertion method with the given id?
    fn contains_assertion_method(&self, id: &str) -> bool;

    /// find_authentication or return all
    /// Returns fully defined Vec of authentication id's
    fn find_authentication<'a>(&'a self, id: Option<&'a str>) -> Vec<&'a str>;

    /// find_key_agreement or return all
    /// Returns fully defined Vec of key_agreement id's
    fn find_key_agreement<'a>(&'a self, id: Option<&'a str>) -> Vec<&'a str>;

    /// find_assertion_method or return all
    /// Returns fully defined Vec of assertion_method id's
    fn find_assertion_method<'a>(&'a self, id: Option<&'a str>) -> Vec<&'a str>;

    /// Returns a DID Verification Method if found by ID
    fn get_verification_method(&self, id: &str) -> Option<&VerificationMethod>;

    /// Expand peer DID verification methods from multibase to full JWK format
    ///
    /// This resolves each verification method's `publicKeyMultibase` as a did:key
    /// and replaces it with the full JWK representation. Useful for cryptographic
    /// operations that need the full key material.
    fn expand_peer_keys(&self) -> Result<Document, DocumentError>;
}

impl DocumentExt for Document {
    fn contains_authentication(&self, id: &str) -> bool {
        self.authentication
            .iter()
            .any(|vm| same_reference(vm.get_id(), id))
    }

    fn contains_key_agreement(&self, id: &str) -> bool {
        self.key_agreement
            .iter()
            .any(|vm| same_reference(vm.get_id(), id))
    }

    fn contains_assertion_method(&self, id: &str) -> bool {
        self.assertion_method
            .iter()
            .any(|vm| same_reference(vm.get_id(), id))
    }

    /// Finds a specific authentication_id or returns all authentication ID's
    fn find_authentication<'a>(&'a self, kid: Option<&'a str>) -> Vec<&'a str> {
        if let Some(kid) = kid {
            // Does this kid exist in authentication?
            if self.contains_authentication(kid) {
                vec![kid]
            } else {
                vec![]
            }
        } else {
            self.authentication.iter().map(|a| a.get_id()).collect()
        }
    }

    /// Finds a specific key_id or returns all key_agreement ID's
    fn find_key_agreement<'a>(&'a self, kid: Option<&'a str>) -> Vec<&'a str> {
        if let Some(kid) = kid {
            // Does this kid exist in key_agreements?
            if self.contains_key_agreement(kid) {
                vec![kid]
            } else {
                vec![]
            }
        } else {
            self.key_agreement.iter().map(|ka| ka.get_id()).collect()
        }
    }

    /// Finds a specific assertion_method or returns all assertion_method ID's
    fn find_assertion_method<'a>(&'a self, kid: Option<&'a str>) -> Vec<&'a str> {
        if let Some(kid) = kid {
            // Does this kid exist in key_agreements?
            if self.contains_assertion_method(kid) {
                vec![kid]
            } else {
                vec![]
            }
        } else {
            self.assertion_method.iter().map(|ka| ka.get_id()).collect()
        }
    }

    fn get_verification_method(&self, id: &str) -> Option<&VerificationMethod> {
        self.verification_method
            .iter()
            .find(|vm| same_reference(vm.id.as_str(), id))
    }

    fn expand_peer_keys(&self) -> Result<Document, DocumentError> {
        self.check_key_limits()?;
        let mut new_doc = self.clone();
        let mut expanded_vms: Vec<VerificationMethod> = Vec::new();

        for vm in &self.verification_method {
            expanded_vms.push(expand_verification_method(vm)?);
        }

        new_doc.verification_method = expanded_vms;
        Ok(new_doc)
    }
}

/// Expand a single verification method from multibase to JWK format
fn expand_verification_method(
    vm: &VerificationMethod,
) -> Result<VerificationMethod, DocumentError> {
    // Get the multibase key from either publicKeyMultibase or publicKeyBase58
    let multibase_key = vm
        .property_set
        .get("publicKeyMultibase")
        .or_else(|| vm.property_set.get("publicKeyBase58"))
        .and_then(|v| v.as_str());

    let Some(key_multibase) = multibase_key else {
        // No multibase key to expand, return as-is
        return Ok(vm.clone());
    };

    // Resolve as did:key to get the expanded verification method. did:key
    // pins the multibase header to the key type, but this key may come from
    // a method that does not (a did:peer:2 or did:web ML-DSA key in base58btc),
    // so it is re-encoded in the key type's own header first.
    let (codec, key_bytes) = affinidi_encoding::decode_multikey_with_codec(key_multibase)
        .map_err(|e| DocumentError::KeyExpansionError(format!("Invalid multibase key: {e}")))?;
    // A key-encapsulation key (ML-KEM, MLKEM768-X25519) of a did:peer:2 has
    // no did:key form to expand through: did:key refuses these codecs. It is
    // already in the shape a consumer reads (a `Multikey` with
    // `publicKeyMultibase`, as `key_negotiation::select_ml_kem_key` expects),
    // so it is kept as it is. Without this every did:peer:2 carrying one
    // failed to resolve through `PeerResolver`.
    if crate::did_method::parse::kem_public_key_len(codec).is_some() {
        return Ok(vm.clone());
    }
    let did_key_string = affinidi_encoding::did_key::encode(codec, &key_bytes);
    let did_key: DID = did_key_string.parse().map_err(|e| {
        DocumentError::KeyExpansionError(format!("Failed to parse as did:key: {e}"))
    })?;

    let key_doc = did_key
        .resolve()
        .map_err(|e| DocumentError::KeyExpansionError(format!("Failed to resolve did:key: {e}")))?;

    // Get the first verification method from the resolved document
    let resolved_vm = key_doc.verification_method.first().ok_or_else(|| {
        DocumentError::KeyExpansionError("Resolved did:key has no verification method".to_string())
    })?;

    // Build new verification method with expanded properties but original id/controller
    let mut new_properties: HashMap<String, serde_json::Value> = HashMap::new();
    for (k, v) in &resolved_vm.property_set {
        new_properties.insert(k.clone(), v.clone());
    }
    // Keep the document's own key string, not the re-encoded one.
    if vm.property_set.contains_key("publicKeyMultibase") {
        new_properties.insert(
            "publicKeyMultibase".to_string(),
            serde_json::Value::String(key_multibase.to_string()),
        );
    }

    Ok(VerificationMethod {
        id: vm.id.clone(),
        type_: resolved_vm.type_.clone(),
        controller: vm.controller.clone(),
        expires: vm.expires.clone(),
        revoked: vm.revoked.clone(),
        property_set: new_properties,
    })
}

/// The verification relationships of a DID document, by their JSON names.
pub const VERIFICATION_RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// Resolve a relative DID URL against `base`, the DID of the document it
/// appears in, or return `None` when `reference` is already absolute.
///
/// DID Core lets a document identify its verification methods and services,
/// and refer to them, by a relative DID URL resolved against the document's
/// `id`:
///
/// * `#key-1` becomes `<base>#key-1`, `?service=x` becomes `<base>?service=x`
///   and `/path` becomes `<base>/path`;
/// * a reference with no scheme at all (`key-1`, or the bare SAID a did:webs
///   `DelegatorOOBI` service is identified by) is read as a fragment:
///   `<base>#key-1`.
///
/// Anything containing a `:` is taken as absolute and left alone.
pub fn absolutize_reference(reference: &str, base: &str) -> Option<String> {
    if reference.is_empty() || reference.contains(':') {
        None
    } else if reference.starts_with(['#', '?', '/']) {
        Some(format!("{base}{reference}"))
    } else {
        Some(format!("{base}#{reference}"))
    }
}

/// Make every relative id and reference of a DID document in JSON form
/// absolute against `base` (see [`absolutize_reference`]).
///
/// Rewritten: each verification method's `id` and `controller`; each entry of
/// the verification relationships (a reference, or an embedded method's `id`
/// and `controller`); each service's `id`. Nothing else is touched, so a
/// method-specific member that holds references needs its own pass.
pub fn absolutize_references(document: &mut serde_json::Value, base: &str) {
    use serde_json::Value;

    fn rewrite(value: &mut Value, base: &str) {
        if let Some(absolute) = value.as_str().and_then(|r| absolutize_reference(r, base)) {
            *value = Value::String(absolute);
        }
    }
    fn rewrite_method(method: &mut Value, base: &str) {
        for field in ["id", "controller"] {
            if let Some(value) = method.get_mut(field) {
                rewrite(value, base);
            }
        }
    }

    let Some(object) = document.as_object_mut() else {
        return;
    };
    if let Some(Value::Array(methods)) = object.get_mut("verificationMethod") {
        methods.iter_mut().for_each(|m| rewrite_method(m, base));
    }
    for relationship in VERIFICATION_RELATIONSHIPS {
        if let Some(Value::Array(entries)) = object.get_mut(relationship) {
            for entry in entries {
                if entry.is_object() {
                    rewrite_method(entry, base);
                } else {
                    rewrite(entry, base);
                }
            }
        }
    }
    if let Some(Value::Array(services)) = object.get_mut("service") {
        for service in services {
            if let Some(id) = service.get_mut("id") {
                rewrite(id, base);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Document,
        document::DocumentExt,
        verification_method::{VerificationMethod, VerificationRelationship},
    };
    use std::collections::HashMap;
    use url::Url;

    /// Create a basic document for testing against
    fn document() -> Document {
        Document {
            id: Url::parse("did:test:1234").unwrap(),
            also_known_as: vec![],
            verification_method: vec![VerificationMethod {
                id: Url::parse("did:test:1234#vm").unwrap(),
                type_: "Ed25519VerificationKey2018".to_string(),
                controller: Url::parse("did:test:1234").unwrap(),
                expires: None,
                revoked: None,
                property_set: HashMap::new(),
            }],
            assertion_method: vec![
                VerificationRelationship::Reference("did:test:1234#assert_ref".to_string()),
                VerificationRelationship::VerificationMethod(Box::new(VerificationMethod {
                    id: Url::parse("did:test:1234#assert_vm").unwrap(),
                    type_: "Ed25519VerificationKey2018".to_string(),
                    controller: Url::parse("did:test:1234").unwrap(),
                    expires: None,
                    revoked: None,
                    property_set: HashMap::new(),
                })),
            ],
            key_agreement: vec![
                VerificationRelationship::Reference("did:test:1234#key_ref".to_string()),
                VerificationRelationship::VerificationMethod(Box::new(VerificationMethod {
                    id: Url::parse("did:test:1234#key_vm").unwrap(),
                    type_: "Ed25519VerificationKey2018".to_string(),
                    controller: Url::parse("did:test:1234").unwrap(),
                    expires: None,
                    revoked: None,
                    property_set: HashMap::new(),
                })),
            ],
            capability_delegation: vec![],
            capability_invocation: vec![],
            service: vec![],
            authentication: vec![
                VerificationRelationship::Reference("did:test:1234#auth_ref".to_string()),
                VerificationRelationship::VerificationMethod(Box::new(VerificationMethod {
                    id: Url::parse("did:test:1234#auth_vm").unwrap(),
                    type_: "Ed25519VerificationKey2018".to_string(),
                    controller: Url::parse("did:test:1234").unwrap(),
                    expires: None,
                    revoked: None,
                    property_set: HashMap::new(),
                })),
            ],
            parameters_set: HashMap::new(),
        }
    }

    #[test]
    fn test_get_verification_method_exists() {
        let doc = document();

        assert!(doc.get_verification_method("did:test:1234#vm").is_some());
    }

    #[test]
    fn test_get_verification_method_missing() {
        let doc = document();

        assert!(
            doc.get_verification_method("did:test:1234#missing")
                .is_none()
        );
    }

    #[test]
    fn test_contains_authentication() {
        let doc = document();

        assert!(doc.contains_authentication("did:test:1234#auth_ref"));
        assert!(!doc.contains_authentication("did:test:1234#auth_missing"));
        assert!(doc.contains_authentication("did:test:1234#auth_vm"));

        // `None` returns the *authentication* ids — not keyAgreement (regression
        // guard: this method was once a copy-paste of `find_key_agreement`).
        let all = doc.find_authentication(None);
        assert_eq!(all.len(), 2);
        assert!(all.contains(&"did:test:1234#auth_ref"));
        assert!(all.contains(&"did:test:1234#auth_vm"));
        assert!(!all.contains(&"did:test:1234#key_ref"));
        assert!(!all.contains(&"did:test:1234#key_vm"));
        assert_eq!(
            doc.find_authentication(Some("did:test:1234#auth_ref"))
                .len(),
            1
        );
        assert_eq!(
            doc.find_authentication(Some("did:test:1234#missing")).len(),
            0
        );
    }

    #[test]
    fn test_contains_key_agreement() {
        let doc = document();

        assert!(doc.contains_key_agreement("did:test:1234#key_ref"));
        assert!(!doc.contains_key_agreement("did:test:1234#key_missing"));
        assert!(doc.contains_key_agreement("did:test:1234#key_vm"));

        assert_eq!(doc.find_key_agreement(None).len(), 2);
        assert_eq!(
            doc.find_key_agreement(Some("did:test:1234#key_ref")).len(),
            1
        );
        assert_eq!(
            doc.find_key_agreement(Some("did:test:1234#missing")).len(),
            0
        );
    }

    #[test]
    fn test_contains_assertion_method() {
        let doc = document();

        assert!(doc.contains_assertion_method("did:test:1234#assert_ref"));
        assert!(!doc.contains_assertion_method("did:test:1234#assert_missing"));
        assert!(doc.contains_assertion_method("did:test:1234#assert_vm"));

        assert_eq!(doc.find_assertion_method(None).len(), 2);
        assert_eq!(
            doc.find_assertion_method(Some("did:test:1234#assert_ref"))
                .len(),
            1
        );
        assert_eq!(
            doc.find_assertion_method(Some("did:test:1234#missing"))
                .len(),
            0
        );
    }

    /// A did:peer:2's key-encapsulation keys survive expansion unchanged,
    /// beside the classical keys that expand through did:key.
    #[test]
    fn expand_peer_keys_keeps_kem_keys() {
        use crate::DID;
        for (codec, len) in [
            (affinidi_encoding::ML_KEM_512_PUB, 800),
            (affinidi_encoding::ML_KEM_768_PUB, 1184),
            (affinidi_encoding::ML_KEM_1024_PUB, 1568),
            (crate::posture::MLKEM768_X25519_PUB, 1216),
        ] {
            let kem = affinidi_encoding::encode_multikey(codec, &vec![4u8; len]);
            let did: DID = format!(
                "did:peer:2.Vz6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc.E{kem}"
            )
            .parse()
            .unwrap();
            let doc = did.resolve().unwrap();
            let expanded = doc.expand_peer_keys().unwrap();
            assert_eq!(expanded.verification_method.len(), 3);
            let kem_vm = &expanded.verification_method[2];
            assert_eq!(kem_vm, &doc.verification_method[2], "codec 0x{codec:x}");
            assert_eq!(kem_vm.property_set["publicKeyMultibase"], kem.as_str());
        }
    }

    #[test]
    fn test_expand_peer_keys() {
        use crate::DID;

        // Resolve a did:peer:2 which has multibase keys
        let did: DID = "did:peer:2.Vz6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc"
            .parse()
            .unwrap();
        let doc = did.resolve().unwrap();

        // Verify we have multibase keys before expansion
        assert_eq!(doc.verification_method.len(), 2);
        assert!(
            doc.verification_method[0]
                .property_set
                .contains_key("publicKeyMultibase")
        );

        // Expand the keys
        let expanded = doc.expand_peer_keys().unwrap();

        // Should still have the same number of verification methods
        assert_eq!(expanded.verification_method.len(), 2);

        // Keys should still have publicKeyMultibase (that's what did:key resolution produces)
        // but now they're "expanded" through did:key resolution
        assert!(
            expanded.verification_method[0]
                .property_set
                .contains_key("publicKeyMultibase")
        );

        // The original IDs should be preserved
        assert!(
            expanded.verification_method[0]
                .id
                .as_str()
                .contains("did:peer")
        );
    }
}
