//! DID resolution for locally-resolvable methods
//!
//! This module implements resolution for methods that can be resolved
//! without network access (did:key, did:peer).
//!
//! For network-resolvable methods (did:web, did:cheqd, etc.), use a `Resolver` trait
//! implementation that handles HTTP requests and caching.

use std::collections::HashMap;

use serde_json::{Value, json};

use affinidi_crypto::ed25519::ed25519_public_to_x25519;
use affinidi_encoding::{
    ED25519_PUB, ML_DSA_44_PUB, ML_DSA_65_PUB, ML_DSA_87_PUB, P256_PUB, P384_PUB, SECP256K1_PUB,
    X25519_PUB,
};

use super::DIDMethod;
use super::peer::{PeerNumAlgo, PeerPurpose, PeerService};
use crate::{
    DID, DIDError, Document,
    service::Service,
    verification_method::{VerificationMethod, VerificationRelationship},
};

const PUBLIC_KEY_MULTIBASE: &str = "publicKeyMultibase";
const MULTIKEY_TYPE: &str = "Multikey";

impl DIDMethod {
    /// Resolve this DID method to a DID Document
    ///
    /// Works for locally-resolvable methods (did:key, did:peer).
    /// For network methods, returns an error indicating external resolution is needed.
    pub fn resolve(&self, did: &DID) -> Result<Document, DIDError> {
        match self {
            DIDMethod::Key {
                identifier, codec, ..
            } => resolve_key(
                &did.base_url()?,
                identifier,
                codec.to_u64(),
                affinidi_encoding::did_key::vm_fragment(*codec, identifier),
            ),
            DIDMethod::Peer {
                numalgo,
                identifier,
            } => resolve_peer(did, numalgo, identifier),
            _ => Err(DIDError::ResolutionError(format!(
                "DID method '{}' requires network resolution",
                self.name()
            ))),
        }
    }
}

/// Build the document of a single-key DID (did:key, did:peer numalgo 0).
///
/// `subject` is the bare DID the document is for; every id, controller and
/// reference is under it. `multikey` is the public key as a multikey (the
/// did:key method-specific id), already validated at parse time, and `codec`
/// its multicodec. `fragment` is the primary verification method's fragment:
/// for did:key the one its key type defines (`vm` for ML-DSA and SLH-DSA, the
/// multikey otherwise, see [`affinidi_encoding::did_key::vm_fragment`]); for
/// did:peer:0 always the multikey. A derived X25519 method's fragment is its
/// own multikey.
fn resolve_key(
    subject: &url::Url,
    multikey: &str,
    codec: u64,
    fragment: &str,
) -> Result<Document, DIDError> {
    let identifier = multikey;
    let mut vm_id = subject.clone();
    vm_id.set_fragment(Some(fragment));

    let mut vms = Vec::new();
    let mut key_agreement = Vec::new();

    match codec {
        ED25519_PUB => {
            // Ed25519 keys also derive an X25519 key for key agreement
            let (x25519_encoded, _) = ed25519_public_to_x25519(identifier).map_err(|e| {
                DIDError::ResolutionError(format!("Failed to derive X25519 from Ed25519: {e}"))
            })?;

            let mut x25519_vm_id = subject.clone();
            x25519_vm_id.set_fragment(Some(&x25519_encoded));

            vms.push(VerificationMethod {
                id: x25519_vm_id.clone(),
                type_: MULTIKEY_TYPE.to_string(),
                controller: subject.clone(),
                expires: None,
                revoked: None,
                property_set: HashMap::from([(
                    PUBLIC_KEY_MULTIBASE.to_string(),
                    Value::String(x25519_encoded.to_string()),
                )]),
            });

            key_agreement.push(VerificationRelationship::Reference(
                x25519_vm_id.to_string(),
            ));
        }
        P256_PUB | P384_PUB | SECP256K1_PUB | X25519_PUB => {
            key_agreement.push(VerificationRelationship::Reference(vm_id.to_string()));
        }
        // ML-DSA (FIPS 204) is a signature scheme only: the key is a Multikey
        // under the four signing relationships, and the document has no
        // `keyAgreement` (did:key's document creation algorithm adds one only
        // for an encryption key). The key's length was checked against its
        // codec when the DID was parsed (`decode_multikey_checked`); FIPS 204
        // `pkDecode` accepts every byte string of that length, so there is
        // nothing further to validate here.
        #[cfg(feature = "ml-dsa")]
        ML_DSA_44_PUB | ML_DSA_65_PUB | ML_DSA_87_PUB => {}
        #[cfg(not(feature = "ml-dsa"))]
        ML_DSA_44_PUB | ML_DSA_65_PUB | ML_DSA_87_PUB => {
            return Err(DIDError::ResolutionError(format!(
                "ML-DSA key codec 0x{codec:x} needs affinidi-did-common's `ml-dsa` feature"
            )));
        }
        _ => {
            return Err(DIDError::ResolutionError(format!(
                "Unsupported key codec: 0x{codec:x}"
            )));
        }
    }

    // Primary verification method (inserted at front)
    vms.insert(
        0,
        VerificationMethod {
            id: vm_id.clone(),
            type_: MULTIKEY_TYPE.to_string(),
            controller: subject.clone(),
            expires: None,
            revoked: None,
            property_set: HashMap::from([(
                PUBLIC_KEY_MULTIBASE.to_string(),
                Value::String(identifier.to_string()),
            )]),
        },
    );

    let vm_relationship = VerificationRelationship::Reference(vm_id.to_string());

    Ok(Document {
        id: subject.clone(),
        also_known_as: vec![],
        verification_method: vms,
        authentication: vec![vm_relationship.clone()],
        assertion_method: vec![vm_relationship.clone()],
        key_agreement,
        capability_invocation: vec![vm_relationship.clone()],
        capability_delegation: vec![vm_relationship],
        service: vec![],
        parameters_set: HashMap::from([(
            "@context".to_string(),
            json!([
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1",
            ]),
        )]),
    })
}

/// Resolve a did:peer to its DID Document
fn resolve_peer(did: &DID, numalgo: &PeerNumAlgo, identifier: &str) -> Result<Document, DIDError> {
    match numalgo {
        PeerNumAlgo::InceptionKey => {
            // Numalgo 0: the identifier after the leading '0' is a did:key
            // multikey. The document is a did:key's, built under the
            // did:peer:0 DID itself: its id, every verification method's id
            // and controller, and every reference are `did:peer:0…`, with the
            // multikey as each method's fragment as for did:key.
            let key_multibase = identifier.strip_prefix('0').unwrap_or(identifier);
            let (codec, _) = affinidi_encoding::decode_multikey_with_codec(key_multibase)
                .map_err(|e| DIDError::ResolutionError(format!("Invalid did:peer:0 key: {e}")))?;
            // did:peer's own spec still uses the multikey as the fragment.
            resolve_key(&did.base_url()?, key_multibase, codec, key_multibase)
        }
        PeerNumAlgo::MultipleKeys => resolve_peer_2(did, identifier),
        PeerNumAlgo::HashedDocument => super::peer4::resolve(did.base_url()?.as_str(), identifier),
        PeerNumAlgo::GenesisDoc => Err(DIDError::ResolutionError(
            "did:peer numalgo 1 (genesis doc) is not supported".to_string(),
        )),
    }
}

/// Resolve did:peer:2 format
///
/// Format: did:peer:2.<purpose><multibase>.<purpose><multibase>...S<base64-service>...
fn resolve_peer_2(did: &DID, identifier: &str) -> Result<Document, DIDError> {
    use std::str::FromStr;
    use url::Url;

    let subject = did.base_url()?;
    let did_string = subject.to_string();

    // Skip the leading '2' and split on '.'
    let content = identifier.strip_prefix('2').unwrap_or(identifier);
    let parts: Vec<&str> = content.split('.').filter(|s| !s.is_empty()).collect();

    let mut verification_methods: Vec<VerificationMethod> = Vec::new();
    let mut authentication: Vec<VerificationRelationship> = Vec::new();
    let mut assertion_method: Vec<VerificationRelationship> = Vec::new();
    let mut key_agreement: Vec<VerificationRelationship> = Vec::new();
    let mut capability_delegation: Vec<VerificationRelationship> = Vec::new();
    let mut capability_invocation: Vec<VerificationRelationship> = Vec::new();
    let mut services: Vec<Service> = Vec::new();

    let mut key_count: u32 = 0;
    let mut service_idx: u32 = 0;

    for part in parts {
        if part.is_empty() {
            continue;
        }

        let purpose_char = part
            .chars()
            .next()
            .ok_or_else(|| DIDError::ResolutionError("Empty part in did:peer".to_string()))?;

        let purpose = PeerPurpose::from_char(purpose_char).ok_or_else(|| {
            DIDError::ResolutionError(format!("Invalid purpose code: {purpose_char}"))
        })?;

        if purpose == PeerPurpose::Service {
            // Decode service
            let service = PeerService::decode(part)
                .map_err(|e| DIDError::ResolutionError(format!("Service decode error: {e}")))?;

            let did_service = service
                .to_did_service(&did_string, service_idx)
                .map_err(|e| DIDError::ResolutionError(format!("Service conversion error: {e}")))?;

            services.push(did_service);
            service_idx += 1;
        } else {
            // Key entry
            key_count += 1;
            let kid = format!("{did_string}#key-{key_count}");
            // Skip the purpose char. An ML-DSA key under `E`, and a
            // key-encapsulation key (ML-KEM, MLKEM768-X25519) under anything
            // but `E`, were refused when the DID was parsed.
            let public_key_multibase = &part[1..];

            let vm = VerificationMethod {
                id: Url::from_str(&kid)
                    .map_err(|e| DIDError::ResolutionError(format!("Invalid key ID: {e}")))?,
                type_: MULTIKEY_TYPE.to_string(),
                controller: subject.clone(),
                expires: None,
                revoked: None,
                property_set: HashMap::from([(
                    PUBLIC_KEY_MULTIBASE.to_string(),
                    Value::String(public_key_multibase.to_string()),
                )]),
            };

            verification_methods.push(vm);

            let relationship = VerificationRelationship::Reference(kid);

            match purpose {
                PeerPurpose::Verification => {
                    authentication.push(relationship.clone());
                    assertion_method.push(relationship);
                }
                PeerPurpose::Encryption => {
                    key_agreement.push(relationship);
                }
                PeerPurpose::Assertion => {
                    assertion_method.push(relationship);
                }
                PeerPurpose::Delegation => {
                    capability_delegation.push(relationship);
                }
                PeerPurpose::Invocation => {
                    capability_invocation.push(relationship);
                }
                PeerPurpose::Service => unreachable!(),
            }
        }
    }

    Ok(Document {
        id: subject,
        also_known_as: vec![],
        verification_method: verification_methods,
        authentication,
        assertion_method,
        key_agreement,
        capability_delegation,
        capability_invocation,
        service: services,
        parameters_set: HashMap::from([(
            "@context".to_string(),
            json!(["https://www.w3.org/ns/did/v1.1"]),
        )]),
    })
}

#[cfg(test)]
mod tests {
    use crate::DID;

    #[test]
    fn test_resolve_ed25519() {
        let did: DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
            .parse()
            .unwrap();
        let doc = did.method().resolve(&did).unwrap();

        assert_eq!(
            doc.id.as_str(),
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
        );
        // Ed25519 should have 2 verification methods (Ed25519 + derived X25519)
        assert_eq!(doc.verification_method.len(), 2);
        assert_eq!(doc.key_agreement.len(), 1);
    }

    #[test]
    fn test_resolve_p256() {
        let did: DID = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169"
            .parse()
            .unwrap();
        let doc = did.method().resolve(&did).unwrap();

        assert_eq!(
            doc.id.as_str(),
            "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169"
        );
        // P-256 should have 1 verification method
        assert_eq!(doc.verification_method.len(), 1);
        assert_eq!(doc.key_agreement.len(), 1);
    }

    #[test]
    fn test_resolve_secp256k1() {
        let did: DID = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1a7y8xs6zTcNNvoB5e"
            .parse()
            .unwrap();
        let doc = did.method().resolve(&did).unwrap();

        assert_eq!(doc.verification_method.len(), 1);
    }

    #[test]
    fn test_resolve_web_requires_network() {
        let did: DID = "did:web:example.com".parse().unwrap();
        let result = did.method().resolve(&did);

        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_peer_numalgo_0() {
        // did:peer:0 wraps a did:key
        let did: DID = "did:peer:0z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
            .parse()
            .unwrap();
        let doc = did.resolve().unwrap();

        // Should resolve like did:key
        assert_eq!(doc.verification_method.len(), 2); // Ed25519 + derived X25519
        assert_eq!(doc.authentication.len(), 1);
        assert_eq!(doc.key_agreement.len(), 1);
    }

    /// The numalgo-0 document is the peer DID's, not the did:key's it wraps.
    #[test]
    fn peer_numalgo_0_document_is_under_the_peer_did() {
        let peer = "did:peer:0z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let did: DID = peer.parse().unwrap();
        let doc = did.resolve().unwrap();

        assert_eq!(doc.id.as_str(), peer);
        for vm in &doc.verification_method {
            assert!(vm.id.as_str().starts_with(&format!("{peer}#z")), "{vm:?}");
            assert_eq!(vm.controller.as_str(), peer);
        }
        assert_eq!(
            doc.verification_method[0].id.as_str(),
            format!("{peer}#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
        );
        for relationship in doc
            .authentication
            .iter()
            .chain(&doc.assertion_method)
            .chain(&doc.key_agreement)
            .chain(&doc.capability_invocation)
            .chain(&doc.capability_delegation)
        {
            assert!(
                relationship.get_id().starts_with(&format!("{peer}#")),
                "{relationship:?}"
            );
        }
        assert!(!serde_json::to_string(&doc).unwrap().contains("did:key"));

        // The keys are the did:key's.
        let key: DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
            .parse()
            .unwrap();
        let key_doc = key.resolve().unwrap();
        assert_eq!(
            doc.verification_method[1].property_set,
            key_doc.verification_method[1].property_set
        );
    }

    /// A DID URL resolves to the document of its DID, not one whose subject
    /// carries the URL's fragment or path.
    #[test]
    fn a_did_url_resolves_under_the_bare_did() {
        let did: DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#frag"
            .parse()
            .unwrap();
        let doc = did.resolve().unwrap();
        assert_eq!(
            doc.id.as_str(),
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
        );
        let did: DID = "did:peer:2.Vz6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#key-1"
            .parse()
            .unwrap();
        let doc = did.resolve().unwrap();
        assert_eq!(
            doc.verification_method[0].id.as_str(),
            "did:peer:2.Vz6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#key-1"
        );
        assert_eq!(
            doc.verification_method[0].controller.as_str(),
            "did:peer:2.Vz6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
        );
    }

    #[test]
    fn test_resolve_peer_numalgo_2() {
        // did:peer:2 with V (verification) and E (encryption) keys
        let did: DID = "did:peer:2.Vz6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc"
            .parse()
            .unwrap();
        let doc = did.resolve().unwrap();

        // Should have 2 verification methods
        assert_eq!(doc.verification_method.len(), 2);
        // V key goes to authentication and assertion
        assert_eq!(doc.authentication.len(), 1);
        assert_eq!(doc.assertion_method.len(), 1);
        // E key goes to key_agreement
        assert_eq!(doc.key_agreement.len(), 1);
    }

    #[test]
    fn test_resolve_peer_numalgo_2_with_service() {
        // did:peer:2 with service encoded
        // Service: {"t":"dm","s":"https://example.com/didcomm"}
        let did: DID = "did:peer:2.Vz6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK.SeyJ0IjoiZG0iLCJzIjoiaHR0cHM6Ly9leGFtcGxlLmNvbS9kaWRjb21tIn0"
            .parse()
            .unwrap();
        let doc = did.resolve().unwrap();

        assert_eq!(doc.verification_method.len(), 1);
        assert_eq!(doc.service.len(), 1);
        assert_eq!(doc.service[0].type_, vec!["DIDCommMessaging".to_string()]);
    }

    /// The length of an ML-DSA `did:key` for each parameter set (FIPS 204
    /// public keys of 1312, 1952 and 2592 bytes behind a two-byte varint).
    #[cfg(feature = "ml-dsa")]
    fn ml_dsa_did_key_len(set: affinidi_crypto::ml_dsa::ParameterSet) -> usize {
        use affinidi_crypto::ml_dsa::ParameterSet;
        match set {
            // base64url (`u`) multikeys, per did-key-spec: ML-DSA-65's 2,615
            // characters is the figure the spec quotes.
            ParameterSet::MlDsa44 => 1761,
            ParameterSet::MlDsa65 => 2615,
            ParameterSet::MlDsa87 => 3468,
            other => unreachable!("no did:key length recorded for {other}"),
        }
    }

    /// Assert `doc` is the single-key document of an ML-DSA key: one
    /// Multikey under the four signing relationships, none in
    /// `keyAgreement`, carrying exactly `public` as its key.
    #[cfg(feature = "ml-dsa")]
    fn assert_ml_dsa_document(
        doc: &crate::Document,
        subject: &str,
        set: affinidi_crypto::ml_dsa::ParameterSet,
        public: &[u8],
    ) {
        assert_eq!(doc.id.as_str(), subject);
        assert_eq!(doc.verification_method.len(), 1, "{set}");
        let vm = &doc.verification_method[0];
        assert_eq!(vm.type_, "Multikey");
        assert_eq!(vm.controller.as_str(), subject);
        let multibase = vm.property_set["publicKeyMultibase"].as_str().unwrap();
        // did:key uses the fixed `#vm` fragment for ML-DSA; did:peer:0 keeps
        // the multikey.
        let fragment = if subject.starts_with("did:key:") {
            "vm"
        } else {
            multibase
        };
        assert_eq!(vm.id.as_str(), format!("{subject}#{fragment}"));
        let (codec, bytes) = affinidi_encoding::decode_multikey_checked(multibase).unwrap();
        assert_eq!(codec.to_u64(), set.public_codec(), "{set}");
        assert_eq!(
            bytes, public,
            "{set}: the resolved key is the generated key"
        );

        for relationship in [
            &doc.authentication,
            &doc.assertion_method,
            &doc.capability_invocation,
            &doc.capability_delegation,
        ] {
            assert_eq!(relationship.len(), 1, "{set}");
            assert_eq!(relationship[0].get_id(), vm.id.as_str(), "{set}");
        }
        assert!(
            doc.key_agreement.is_empty(),
            "{set}: ML-DSA never agrees keys"
        );
    }

    /// Every ML-DSA parameter set: a generated `did:key` resolves to a
    /// document carrying the generated public key, as does the `did:peer:0`
    /// wrapping it.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_did_key_generates_and_resolves() {
        use affinidi_crypto::ml_dsa::ParameterSet;
        for set in ParameterSet::ALL {
            let (did, key) = DID::generate_key(set.key_type()).unwrap();
            let did_string = did.to_string();
            assert_eq!(did_string.len(), ml_dsa_did_key_len(set), "{set}");

            let doc = did.resolve().unwrap();
            assert_ml_dsa_document(&doc, &did_string, set, key.public_bytes());
            assert_eq!(doc.verification_method[0].id.as_str(), key.id);

            let multikey = did_string.strip_prefix("did:key:").unwrap();
            let peer = format!("did:peer:0{multikey}");
            let doc = peer.parse::<DID>().unwrap().resolve().unwrap();
            assert_ml_dsa_document(&doc, &peer, set, key.public_bytes());
        }
    }

    /// An ML-DSA key in a did:peer:2 resolves under its purpose: `V` is
    /// authentication and assertion, and an X25519 `E` key beside it stays
    /// the only key-agreement key.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_did_peer_2_verification_key_resolves() {
        use crate::{PeerCreateKey, PeerKeyPurpose};
        use affinidi_crypto::ml_dsa::ParameterSet;
        const X25519: &str = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        for set in ParameterSet::ALL {
            let (_, key) = DID::generate_key(set.key_type()).unwrap();
            let multikey = key.public_multibase().unwrap();
            let (did, created) = DID::generate_peer(
                &[
                    PeerCreateKey::from_multibase(PeerKeyPurpose::Verification, multikey.clone()),
                    PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, X25519.into()),
                ],
                None,
            )
            .unwrap();
            assert!(created.is_empty());

            let doc = did.resolve().unwrap();
            assert_eq!(doc.verification_method.len(), 2, "{set}");
            let vm = &doc.verification_method[0];
            assert_eq!(vm.id.as_str(), format!("{did}#key-1"));
            assert_eq!(vm.property_set["publicKeyMultibase"], multikey.as_str());
            let (_, bytes) = affinidi_encoding::decode_multikey_checked(&multikey).unwrap();
            assert_eq!(bytes, key.public_bytes());
            assert_eq!(doc.authentication[0].get_id(), vm.id.as_str());
            assert_eq!(doc.assertion_method[0].get_id(), vm.id.as_str());
            assert_eq!(doc.key_agreement.len(), 1);
            assert_eq!(
                doc.key_agreement[0].get_id(),
                format!("{did}#key-2"),
                "{set}"
            );
        }
    }

    /// An ML-DSA key under `E` would be a key-agreement key that cannot
    /// agree keys: refused when the DID is parsed, for every parameter set.
    #[test]
    fn ml_dsa_did_peer_2_key_agreement_key_is_refused() {
        // Any byte string of the set's length is an ML-DSA public key's
        // encoding.
        for (codec, len) in [
            (affinidi_encoding::ML_DSA_44_PUB, 1312),
            (affinidi_encoding::ML_DSA_65_PUB, 1952),
            (affinidi_encoding::ML_DSA_87_PUB, 2592),
        ] {
            let multikey = affinidi_encoding::encode_multikey(codec, &vec![7u8; len]);
            let err = format!("did:peer:2.E{multikey}")
                .parse::<DID>()
                .unwrap_err()
                .to_string();
            assert!(err.contains("signature-only"), "{err}");
        }
    }

    /// Truncated, corrupted or mis-sized ML-DSA keys are refused, whether
    /// the bytes are short for their codec or belong to another set.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn malformed_ml_dsa_did_keys_are_refused() {
        use affinidi_crypto::ml_dsa::ParameterSet;
        use affinidi_encoding::{encode_multikey, encode_multikey_canonical};
        for set in ParameterSet::ALL {
            let (did, key) = DID::generate_key(set.key_type()).unwrap();
            let did_string = did.to_string();
            assert!(did_string.starts_with("did:key:u"), "{set}: `u` header");

            // The same key base58btc-encoded is not a did:key: the header is
            // pinned to the key type, so each key has one did:key.
            let z = encode_multikey(set.public_codec(), key.public_bytes());
            assert!(
                format!("did:key:{z}").parse::<DID>().is_err(),
                "{set}: `z` header"
            );

            // Truncated: one character, then one byte, short; one byte long.
            let truncated = &did_string[..did_string.len() - 1];
            assert!(truncated.parse::<DID>().is_err(), "{set}: truncated string");
            let short = encode_multikey_canonical(set.public_codec(), &key.public_bytes()[1..]);
            assert!(
                format!("did:key:{short}").parse::<DID>().is_err(),
                "{set}: a byte short"
            );
            let long =
                encode_multikey_canonical(set.public_codec(), &[key.public_bytes(), &[0]].concat());
            assert!(
                format!("did:key:{long}").parse::<DID>().is_err(),
                "{set}: a byte long"
            );
            assert!(
                format!("did:peer:2.V{short}").parse::<DID>().is_err(),
                "{set}: did:peer:2 short key"
            );

            // '!' is outside the base64url alphabet.
            let mut corrupt = did_string.clone();
            corrupt.replace_range(20..21, "!");
            assert!(corrupt.parse::<DID>().is_err(), "{set}: invalid character");

            // Another parameter set's key under this set's codec.
            for other in ParameterSet::ALL {
                if other == set {
                    continue;
                }
                let wrong = encode_multikey_canonical(
                    set.public_codec(),
                    &vec![1u8; other.public_key_len()],
                );
                assert!(
                    format!("did:key:{wrong}").parse::<DID>().is_err(),
                    "{other} key under the {set} codec"
                );
            }
        }
    }

    /// Without the `ml-dsa` feature an ML-DSA did:key is refused at
    /// resolution, naming the feature.
    #[cfg(not(feature = "ml-dsa"))]
    #[test]
    fn ml_dsa_did_key_needs_the_feature() {
        let multikey = affinidi_encoding::encode_multikey_canonical(
            affinidi_encoding::ML_DSA_65_PUB,
            &[7u8; 1952],
        );
        let did: DID = format!("did:key:{multikey}").parse().unwrap();
        let err = did.resolve().unwrap_err().to_string();
        assert!(err.contains("`ml-dsa` feature"), "{err}");
    }

    /// A classical did:key keeps its document: the Ed25519 key signs and its
    /// derived X25519 key agrees keys; a P-256 key does both.
    #[test]
    fn classical_did_key_documents_are_unchanged() {
        let ed: DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
            .parse()
            .unwrap();
        let doc = ed.resolve().unwrap();
        let signing = doc.verification_method[0].id.as_str();
        assert_eq!(doc.authentication[0].get_id(), signing);
        assert_eq!(doc.capability_delegation[0].get_id(), signing);
        assert_eq!(
            doc.key_agreement[0].get_id(),
            doc.verification_method[1].id.as_str()
        );

        let p256: DID = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169"
            .parse()
            .unwrap();
        let doc = p256.resolve().unwrap();
        let vm = doc.verification_method[0].id.as_str();
        assert_eq!(doc.authentication[0].get_id(), vm);
        assert_eq!(doc.key_agreement[0].get_id(), vm);
    }
    /// The key-encapsulation keys a did:peer:2 may carry under `E`, with each
    /// key's length.
    const KEM_KEYS: [(u64, usize); 4] = [
        (affinidi_encoding::ML_KEM_512_PUB, 800),
        (affinidi_encoding::ML_KEM_768_PUB, 1184),
        (affinidi_encoding::ML_KEM_1024_PUB, 1568),
        (crate::posture::MLKEM768_X25519_PUB, 1216),
    ];

    const PEER_ED25519: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const PEER_X25519: &str = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";

    /// Each key-encapsulation key is created, parsed and resolved under `E`
    /// as a Multikey in `keyAgreement`, beside the classical X25519 key.
    #[test]
    fn kem_did_peer_2_key_agreement_keys_resolve() {
        use crate::{PeerCreateKey, PeerKeyPurpose};
        for (codec, len) in KEM_KEYS {
            let kem = affinidi_encoding::encode_multikey(codec, &vec![7u8; len]);
            let (did, created) = DID::generate_peer(
                &[
                    PeerCreateKey::from_multibase(
                        PeerKeyPurpose::Verification,
                        PEER_ED25519.into(),
                    ),
                    PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, PEER_X25519.into()),
                    PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, kem.clone()),
                ],
                None,
            )
            .unwrap_or_else(|e| panic!("codec 0x{codec:x}: {e}"));
            assert!(created.is_empty());

            let doc = did.resolve().unwrap();
            let vm = &doc.verification_method[2];
            assert_eq!(vm.id.as_str(), format!("{did}#key-3"));
            assert_eq!(vm.type_, "Multikey");
            assert_eq!(vm.property_set["publicKeyMultibase"], kem.as_str());
            let key_agreement: Vec<_> = doc.key_agreement.iter().map(|r| r.get_id()).collect();
            assert_eq!(
                key_agreement,
                [format!("{did}#key-2"), format!("{did}#key-3")],
                "codec 0x{codec:x}"
            );
            let (decoded, bytes) = vm.decode_public_key().unwrap();
            assert_eq!((decoded, bytes.len()), (codec, len));
        }
    }

    /// A key-encapsulation key cannot sign or authenticate: refused under
    /// every purpose but `E`. It is refused at the wrong length too, and
    /// did:key and did:peer:0 (whose one key must sign) still refuse it.
    #[test]
    fn misplaced_or_malformed_kem_did_peer_2_keys_are_refused() {
        for (codec, len) in KEM_KEYS {
            let kem = affinidi_encoding::encode_multikey(codec, &vec![7u8; len]);
            for purpose in ['V', 'A', 'D', 'I'] {
                let err = format!("did:peer:2.{purpose}{kem}")
                    .parse::<DID>()
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("encryption-only"), "{purpose}: {err}");
            }
            for wrong in [len - 1, len + 1] {
                let bad = affinidi_encoding::encode_multikey(codec, &vec![7u8; wrong]);
                let err = format!("did:peer:2.V{PEER_ED25519}.E{bad}")
                    .parse::<DID>()
                    .unwrap_err()
                    .to_string();
                assert!(err.contains(&format!("needs a {len}-byte key")), "{err}");
            }
            assert!(format!("did:key:{kem}").parse::<DID>().is_err());
            assert!(format!("did:peer:0{kem}").parse::<DID>().is_err());
        }
    }

    /// The pnm client identity: Ed25519 + X25519 + a real ML-KEM-1024 key and
    /// a DIDComm service. The ML-KEM key is the one the hybrid post-quantum
    /// envelope selects, and a classical sender still picks X25519.
    #[cfg(feature = "post-quantum")]
    #[test]
    fn ml_kem_1024_did_peer_2_round_trips_to_a_usable_key_agreement_key() {
        use crate::key_negotiation::{
            DEFAULT_CURVE_PREFERENCE, recipient_ml_kem_key, select_anoncrypt_key,
        };
        use crate::{
            PeerCreateKey, PeerKeyPurpose, PeerService, PeerServiceEndpoint,
            PeerServiceEndpointShort, key_negotiation::PQ_HYBRID_PROFILE, one_or_many::OneOrMany,
        };
        use affinidi_crypto::ml_kem::{MlKem1024PrivateKey, MlKemPublic, ParameterSet};

        let pk = MlKem1024PrivateKey::generate().public_key().to_bytes();
        let kem = affinidi_encoding::encode_multikey(affinidi_encoding::ML_KEM_1024_PUB, &pk);
        let service = PeerService {
            type_: "dm".into(),
            // Opting in to the hybrid envelope, as a PQ client identity does.
            endpoint: PeerServiceEndpoint::Short(OneOrMany::One(PeerServiceEndpointShort {
                uri: "https://example.com/didcomm".into(),
                a: vec!["didcomm/v2".into(), PQ_HYBRID_PROFILE.into()],
                r: vec![],
            })),
            id: None,
        };
        let (did, _) = DID::generate_peer(
            &[
                PeerCreateKey::from_multibase(PeerKeyPurpose::Verification, PEER_ED25519.into()),
                PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, PEER_X25519.into()),
                PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, kem),
            ],
            Some(&[service]),
        )
        .unwrap();

        // Parse the string again, as a peer receiving it would.
        let parsed: DID = did.to_string().parse().unwrap();
        let doc = parsed.resolve().unwrap();
        assert_eq!(doc.verification_method.len(), 3);
        assert_eq!(doc.service.len(), 1);
        assert_eq!(doc.service[0].type_, ["DIDCommMessaging"]);
        assert_eq!(doc.authentication[0].get_id(), format!("{did}#key-1"));

        let ka: Vec<String> = doc
            .key_agreement
            .iter()
            .map(|r| r.get_id().to_string())
            .collect();
        let kids: Vec<&str> = ka.iter().map(String::as_str).collect();
        let (kid, key) = recipient_ml_kem_key(&doc, &kids).expect("an ML-KEM key");
        assert_eq!(kid, format!("{did}#key-3"));
        assert_eq!(key.parameter_set(), ParameterSet::MlKem1024);
        assert_eq!(key.to_bytes(), pk);

        let (kid, _) = select_anoncrypt_key(&doc, &kids, &DEFAULT_CURVE_PREFERENCE).unwrap();
        assert_eq!(kid, format!("{did}#key-2"));
    }

    /// The DID size guard of affinidi-did-resolver-cache-sdk leaves one
    /// ML-DSA-sized multikey uncounted without decoding it, which is sound
    /// only while no other key a did:peer:2 accepts has a multikey of an
    /// ML-DSA length (base58btc 1796, 2670, 3544; base64url 1753, 2607,
    /// 3460). The key-encapsulation keys accepted here must not.
    #[test]
    fn kem_multikeys_are_not_ml_dsa_sized() {
        const ML_DSA_MULTIKEY_LENS: [usize; 6] = [1796, 2670, 3544, 1753, 2607, 3460];
        for (codec, len) in KEM_KEYS {
            for fill in [0x00, 0xff] {
                let multikey = affinidi_encoding::encode_multikey(codec, &vec![fill; len]);
                assert!(
                    !ML_DSA_MULTIKEY_LENS.contains(&multikey.len()),
                    "codec 0x{codec:x}: {}-character multikey",
                    multikey.len()
                );
            }
        }
    }
}
