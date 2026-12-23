//! did:peer specific types and validation
//!
//! Implements validation for did:peer method per the spec:
//! https://identity.foundation/peer-did-method-spec/

use std::collections::HashMap;

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::one_or_many::OneOrMany;

/// Peer DID algorithm number (numalgo)
///
/// `#[non_exhaustive]` (ADR 0003): match with a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PeerNumAlgo {
    /// Type 0: Inception key (wraps a did:key)
    InceptionKey = 0,
    /// Type 1: Genesis document (not widely supported)
    GenesisDoc = 1,
    /// Type 2: Multiple inline keys
    MultipleKeys = 2,
    /// Type 4: a hash of an encoded document (short form), optionally
    /// followed by the document itself (long form,
    /// `did:peer:4<hash>:<document>`). Only the long form resolves.
    HashedDocument = 4,
}

impl PeerNumAlgo {
    /// Parse numalgo from the first character of method-specific-id
    pub fn from_char(c: char) -> Option<Self> {
        match c {
            '0' => Some(PeerNumAlgo::InceptionKey),
            '1' => Some(PeerNumAlgo::GenesisDoc),
            '2' => Some(PeerNumAlgo::MultipleKeys),
            '4' => Some(PeerNumAlgo::HashedDocument),
            _ => None,
        }
    }

    /// Convert to character representation
    pub fn to_char(self) -> char {
        match self {
            PeerNumAlgo::InceptionKey => '0',
            PeerNumAlgo::GenesisDoc => '1',
            PeerNumAlgo::MultipleKeys => '2',
            PeerNumAlgo::HashedDocument => '4',
        }
    }
}

/// Purpose codes for did:peer type 2 key entries
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerPurpose {
    /// Assertion method
    Assertion,
    /// Capability delegation
    Delegation,
    /// Key agreement (encryption)
    Encryption,
    /// Capability invocation
    Invocation,
    /// Authentication (verification)
    Verification,
    /// Service endpoint
    Service,
}

impl PeerPurpose {
    /// Parse purpose from character
    pub fn from_char(c: char) -> Option<Self> {
        match c {
            'A' => Some(PeerPurpose::Assertion),
            'D' => Some(PeerPurpose::Delegation),
            'E' => Some(PeerPurpose::Encryption),
            'I' => Some(PeerPurpose::Invocation),
            'V' => Some(PeerPurpose::Verification),
            'S' => Some(PeerPurpose::Service),
            _ => None,
        }
    }

    /// Convert to character representation
    pub fn to_char(self) -> char {
        match self {
            PeerPurpose::Assertion => 'A',
            PeerPurpose::Delegation => 'D',
            PeerPurpose::Encryption => 'E',
            PeerPurpose::Invocation => 'I',
            PeerPurpose::Verification => 'V',
            PeerPurpose::Service => 'S',
        }
    }

    /// Returns true if this purpose represents a key (not a service)
    pub fn is_key(&self) -> bool {
        !matches!(self, PeerPurpose::Service)
    }
}

// ============================================================================
// Error Types
// ============================================================================

/// Errors specific to did:peer operations
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum PeerError {
    #[error("Unsupported key type")]
    UnsupportedKeyType,

    #[error("Unsupported curve: {0}")]
    UnsupportedCurve(String),

    #[error("Syntax error in service definition: {0}")]
    ServiceSyntaxError(String),

    #[error("Unsupported numalgo. Only 0, 2 and 4 are supported")]
    UnsupportedNumalgo,

    #[error("Key parsing error: {0}")]
    KeyParsingError(String),

    #[error("Encoding error: {0}")]
    EncodingError(String),

    #[error("Internal error: {0}")]
    InternalError(String),
}

// ============================================================================
// Key Types for Generation
// ============================================================================

/// Purpose of a key when creating a did:peer
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerKeyPurpose {
    /// Keys for authentication and assertions (V prefix in DID)
    Verification,
    /// Keys for key agreement/encryption (E prefix in DID)
    Encryption,
}

impl PeerKeyPurpose {
    /// Get the DID peer purpose code character
    pub fn to_char(self) -> char {
        match self {
            PeerKeyPurpose::Verification => 'V',
            PeerKeyPurpose::Encryption => 'E',
        }
    }
}

/// Supported key types for did:peer creation
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerKeyType {
    Ed25519,
    Secp256k1,
    P256,
}

impl PeerKeyType {
    /// Convert to affinidi_crypto::KeyType
    pub fn to_crypto_key_type(self) -> affinidi_crypto::KeyType {
        match self {
            PeerKeyType::Ed25519 => affinidi_crypto::KeyType::Ed25519,
            PeerKeyType::Secp256k1 => affinidi_crypto::KeyType::Secp256k1,
            PeerKeyType::P256 => affinidi_crypto::KeyType::P256,
        }
    }
}

/// Key specification for creating a did:peer
#[derive(Debug, Clone)]
pub struct PeerCreateKey {
    /// Purpose of this key (Verification or Encryption)
    pub purpose: PeerKeyPurpose,
    /// Key type to generate (required if public_key_multibase is None)
    pub key_type: Option<PeerKeyType>,
    /// Pre-existing public key in multibase format (z6Mk...)
    /// If None, a new key will be generated
    pub public_key_multibase: Option<String>,
}

impl PeerCreateKey {
    /// Create a new key spec for generation
    pub fn new(purpose: PeerKeyPurpose, key_type: PeerKeyType) -> Self {
        Self {
            purpose,
            key_type: Some(key_type),
            public_key_multibase: None,
        }
    }

    /// Create a key spec from an existing multibase key
    pub fn from_multibase(purpose: PeerKeyPurpose, multibase: String) -> Self {
        Self {
            purpose,
            key_type: None,
            public_key_multibase: Some(multibase),
        }
    }
}

/// Result of key generation during did:peer creation
///
/// It holds the private key: `Debug` does not print it, and it is zeroized
/// when the value is dropped.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PeerCreatedKey {
    /// The multibase-encoded public key (z6Mk...)
    pub key_multibase: String,
    /// The elliptic curve used
    pub curve: String,
    /// Private key value in Base64URL (no padding)
    pub d: String,
    /// Public key X coordinate in Base64URL (no padding)
    pub x: String,
    /// Public key Y coordinate for EC keys (None for Ed25519)
    pub y: Option<String>,
}

impl std::fmt::Debug for PeerCreatedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerCreatedKey")
            .field("key_multibase", &self.key_multibase)
            .field("curve", &self.curve)
            .field("d", &"<redacted>")
            .field("x", &self.x)
            .field("y", &self.y)
            .finish()
    }
}

// ============================================================================
// Service Types
// ============================================================================

/// Service definition for did:peer
///
/// Uses abbreviated format for encoding in the DID string
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerService {
    /// Service type (e.g., "dm" for DIDCommMessaging)
    #[serde(rename = "t")]
    pub type_: String,

    /// Service endpoint
    #[serde(rename = "s")]
    pub endpoint: PeerServiceEndpoint,

    /// Optional service ID fragment (e.g., "#my-service")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// Service endpoint - can be a simple URI or a structured map
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PeerServiceEndpoint {
    /// Simple URI endpoint
    Uri(String),
    /// Structured endpoint with routing info (long format)
    Long(OneOrMany<PeerServiceEndpointLong>),
    /// Structured endpoint with routing info (short format)
    Short(OneOrMany<PeerServiceEndpointShort>),
}

/// The most endpoints a did:peer:2 service may hold, and the most entries in
/// each endpoint's `accept` and `routing_keys` lists.
pub const MAX_SERVICE_LIST_ENTRIES: usize = 32;

/// The longest `accept` or `routing_keys` entry a did:peer:2 service may hold,
/// in bytes: a DID URL's bound, so a routing key naming a post-quantum
/// mediator DID still fits.
pub const MAX_SERVICE_LIST_ENTRY_LEN: usize = 16_384;

/// Short format service endpoint map (for DID encoding)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerServiceEndpointShort {
    /// Service URI
    pub uri: String,
    /// Accepted message types (abbreviated)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub a: Vec<String>,
    /// Routing keys (abbreviated)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub r: Vec<String>,
}

/// Long format service endpoint map (standard DID Document format)
///
/// [`PeerServiceEndpoint`] is untagged and tries this form before the short
/// one, and neither refuses unknown members, so an abbreviated endpoint
/// (`{"uri", "a", "r"}`, as did:peer:2 encodes it) deserializes as this form.
/// The `a` and `r` aliases keep its accept list and routing keys; without them
/// both were dropped when a did:peer:2 was resolved, losing for example the
/// `didcomm/v2;env=pq-hybrid` opt-in of a post-quantum client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerServiceEndpointLong {
    /// Service URI
    pub uri: String,
    /// Accepted message types
    #[serde(default, alias = "a", skip_serializing_if = "Vec::is_empty")]
    pub accept: Vec<String>,
    /// Routing keys
    #[serde(default, alias = "r", skip_serializing_if = "Vec::is_empty")]
    pub routing_keys: Vec<String>,
}

impl PeerServiceEndpointShort {
    /// Convert to long format
    pub fn to_long(&self) -> PeerServiceEndpointLong {
        PeerServiceEndpointLong {
            uri: self.uri.clone(),
            accept: self.a.clone(),
            routing_keys: self.r.clone(),
        }
    }
}

impl PeerServiceEndpointLong {
    /// Convert to short format (for encoding in DID)
    pub fn to_short(&self) -> PeerServiceEndpointShort {
        PeerServiceEndpointShort {
            uri: self.uri.clone(),
            a: self.accept.clone(),
            r: self.routing_keys.clone(),
        }
    }
}

// ============================================================================
// Service Encoding/Decoding
// ============================================================================

impl PeerService {
    /// Encode this service for inclusion in a did:peer string
    pub fn encode(&self) -> Result<String, PeerError> {
        let json = serde_json::to_string(self).map_err(|e| {
            PeerError::ServiceSyntaxError(format!("Failed to serialize service: {e}"))
        })?;
        Ok(format!(
            "S{}",
            BASE64_URL_SAFE_NO_PAD.encode(json.as_bytes())
        ))
    }

    /// Decode a service from a did:peer encoded string (including S prefix)
    pub fn decode(encoded: &str) -> Result<Self, PeerError> {
        let encoded = encoded.strip_prefix('S').unwrap_or(encoded);
        let bytes = BASE64_URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| PeerError::ServiceSyntaxError(format!("Base64 decode failed: {e}")))?;

        let service: Self = serde_json::from_slice(&bytes)
            .map_err(|e| PeerError::ServiceSyntaxError(format!("JSON parse failed: {e}")))?;
        service.check_bounds()?;
        Ok(service)
    }

    /// Refuse a service whose lists exceed [`MAX_SERVICE_LIST_ENTRIES`]
    /// entries or hold an entry longer than [`MAX_SERVICE_LIST_ENTRY_LEN`].
    /// A did:peer:2 is self-asserted, so these bounds are what stop one DID
    /// from handing a consumer an arbitrarily long accept or routing list.
    fn check_bounds(&self) -> Result<(), PeerError> {
        fn list(name: &str, items: &[String]) -> Result<(), PeerError> {
            if items.len() > MAX_SERVICE_LIST_ENTRIES {
                return Err(PeerError::ServiceSyntaxError(format!(
                    "service {name} has {} entries; at most {MAX_SERVICE_LIST_ENTRIES} are allowed",
                    items.len()
                )));
            }
            if let Some(long) = items.iter().find(|i| i.len() > MAX_SERVICE_LIST_ENTRY_LEN) {
                return Err(PeerError::ServiceSyntaxError(format!(
                    "service {name} entry of {} bytes; at most {MAX_SERVICE_LIST_ENTRY_LEN} are allowed",
                    long.len()
                )));
            }
            Ok(())
        }
        fn many<T>(endpoints: &OneOrMany<T>) -> Vec<&T> {
            match endpoints {
                OneOrMany::One(e) => vec![e],
                OneOrMany::Many(es) => es.iter().collect(),
            }
        }
        let endpoints = match &self.endpoint {
            PeerServiceEndpoint::Uri(_) => return Ok(()),
            PeerServiceEndpoint::Long(e) => many(e)
                .into_iter()
                .map(|e| (&e.accept, &e.routing_keys))
                .collect::<Vec<_>>(),
            PeerServiceEndpoint::Short(e) => many(e)
                .into_iter()
                .map(|e| (&e.a, &e.r))
                .collect::<Vec<_>>(),
        };
        if endpoints.len() > MAX_SERVICE_LIST_ENTRIES {
            return Err(PeerError::ServiceSyntaxError(format!(
                "service has {} endpoints; at most {MAX_SERVICE_LIST_ENTRIES} are allowed",
                endpoints.len()
            )));
        }
        for (accept, routing_keys) in endpoints {
            list("accept", accept)?;
            list("routing_keys", routing_keys)?;
        }
        Ok(())
    }

    /// Convert to standard DID Document Service format
    pub fn to_did_service(
        &self,
        did: &str,
        index: u32,
    ) -> Result<crate::service::Service, PeerError> {
        use std::str::FromStr;
        use url::Url;

        // Build service ID
        let id_fragment = if let Some(id) = &self.id {
            id.clone()
        } else if index == 0 {
            "#service".to_string()
        } else {
            format!("#service-{index}")
        };

        let id = Url::from_str(&format!("{did}{id_fragment}"))
            .map_err(|e| PeerError::ServiceSyntaxError(format!("Invalid service ID: {e}")))?;

        // Convert endpoint to standard format
        let service_endpoint = match &self.endpoint {
            PeerServiceEndpoint::Uri(uri) => {
                let url = Url::from_str(uri)
                    .map_err(|e| PeerError::ServiceSyntaxError(format!("Invalid URI: {e}")))?;
                crate::service::Endpoint::Url(url)
            }
            PeerServiceEndpoint::Short(endpoints) => {
                let value = match endpoints {
                    OneOrMany::One(ep) => serde_json::to_value(ep.to_long())
                        .map_err(|e| PeerError::ServiceSyntaxError(e.to_string()))?,
                    OneOrMany::Many(eps) => {
                        let long: Vec<_> = eps.iter().map(|e| e.to_long()).collect();
                        serde_json::to_value(long)
                            .map_err(|e| PeerError::ServiceSyntaxError(e.to_string()))?
                    }
                };
                crate::service::Endpoint::Map(value)
            }
            PeerServiceEndpoint::Long(endpoints) => {
                let value = serde_json::to_value(endpoints)
                    .map_err(|e| PeerError::ServiceSyntaxError(e.to_string()))?;
                crate::service::Endpoint::Map(value)
            }
        };

        // Expand the abbreviated did:peer service type. `dm` is the spec-defined
        // abbreviation for `DIDCommMessaging`; we likewise treat `tsp` as
        // `TSPTransport`. Any other value is preserved verbatim — previously every
        // service type was silently rewritten to `DIDCommMessaging`, which dropped
        // custom service entries (e.g. a TSP transport endpoint).
        let type_ = match self.type_.as_str() {
            "dm" => "DIDCommMessaging".to_string(),
            "tsp" => "TSPTransport".to_string(),
            other => other.to_string(),
        };

        Ok(crate::service::Service {
            id: Some(id),
            type_: vec![type_],
            service_endpoint,
            property_set: HashMap::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- PeerCreatedKey ---

    fn created_key() -> PeerCreatedKey {
        PeerCreatedKey {
            key_multibase: "z6MkPublic".into(),
            curve: "Ed25519".into(),
            d: "c2VjcmV0LXByaXZhdGUta2V5".into(),
            x: "cHVibGljLXg".into(),
            y: None,
        }
    }

    #[test]
    fn created_key_debug_does_not_print_the_private_key() {
        let key = created_key();
        for printed in [format!("{key:?}"), format!("{key:#?}")] {
            assert!(!printed.contains("c2VjcmV0LXByaXZhdGUta2V5"), "{printed}");
            assert!(printed.contains("<redacted>"), "{printed}");
            assert!(printed.contains("z6MkPublic"), "{printed}");
        }
    }

    #[test]
    fn created_key_still_serializes_its_private_key() {
        let value = serde_json::to_value(created_key()).expect("serializes");
        assert_eq!(value["d"], "c2VjcmV0LXByaXZhdGUta2V5");
        let back: PeerCreatedKey = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back.d, "c2VjcmV0LXByaXZhdGUta2V5");
    }

    #[test]
    fn created_key_zeroizes() {
        let mut key = created_key();
        key.zeroize();
        assert!(key.d.is_empty());
        assert!(key.x.is_empty());
    }

    // --- PeerNumAlgo ---

    #[test]
    fn numalgo_from_char_valid() {
        assert_eq!(PeerNumAlgo::from_char('0'), Some(PeerNumAlgo::InceptionKey));
        assert_eq!(PeerNumAlgo::from_char('1'), Some(PeerNumAlgo::GenesisDoc));
        assert_eq!(PeerNumAlgo::from_char('2'), Some(PeerNumAlgo::MultipleKeys));
        assert_eq!(
            PeerNumAlgo::from_char('4'),
            Some(PeerNumAlgo::HashedDocument)
        );
    }

    #[test]
    fn numalgo_from_char_invalid() {
        assert_eq!(PeerNumAlgo::from_char('3'), None);
        assert_eq!(PeerNumAlgo::from_char('5'), None);
        assert_eq!(PeerNumAlgo::from_char('x'), None);
    }

    #[test]
    fn numalgo_to_char() {
        assert_eq!(PeerNumAlgo::InceptionKey.to_char(), '0');
        assert_eq!(PeerNumAlgo::GenesisDoc.to_char(), '1');
        assert_eq!(PeerNumAlgo::MultipleKeys.to_char(), '2');
    }

    #[test]
    fn numalgo_roundtrip() {
        for c in ['0', '1', '2', '4'] {
            let algo = PeerNumAlgo::from_char(c).unwrap();
            assert_eq!(algo.to_char(), c);
        }
    }

    // --- PeerPurpose ---

    #[test]
    fn purpose_from_char_valid() {
        assert_eq!(PeerPurpose::from_char('A'), Some(PeerPurpose::Assertion));
        assert_eq!(PeerPurpose::from_char('D'), Some(PeerPurpose::Delegation));
        assert_eq!(PeerPurpose::from_char('E'), Some(PeerPurpose::Encryption));
        assert_eq!(PeerPurpose::from_char('I'), Some(PeerPurpose::Invocation));
        assert_eq!(PeerPurpose::from_char('V'), Some(PeerPurpose::Verification));
        assert_eq!(PeerPurpose::from_char('S'), Some(PeerPurpose::Service));
    }

    #[test]
    fn purpose_from_char_invalid() {
        assert_eq!(PeerPurpose::from_char('X'), None);
        assert_eq!(PeerPurpose::from_char('a'), None);
    }

    #[test]
    fn purpose_to_char() {
        assert_eq!(PeerPurpose::Assertion.to_char(), 'A');
        assert_eq!(PeerPurpose::Delegation.to_char(), 'D');
        assert_eq!(PeerPurpose::Encryption.to_char(), 'E');
        assert_eq!(PeerPurpose::Invocation.to_char(), 'I');
        assert_eq!(PeerPurpose::Verification.to_char(), 'V');
        assert_eq!(PeerPurpose::Service.to_char(), 'S');
    }

    #[test]
    fn purpose_roundtrip() {
        for c in ['A', 'D', 'E', 'I', 'V', 'S'] {
            let purpose = PeerPurpose::from_char(c).unwrap();
            assert_eq!(purpose.to_char(), c);
        }
    }

    #[test]
    fn purpose_is_key() {
        assert!(PeerPurpose::Assertion.is_key());
        assert!(PeerPurpose::Delegation.is_key());
        assert!(PeerPurpose::Encryption.is_key());
        assert!(PeerPurpose::Invocation.is_key());
        assert!(PeerPurpose::Verification.is_key());
        assert!(!PeerPurpose::Service.is_key());
    }

    // --- PeerKeyPurpose ---

    #[test]
    fn key_purpose_to_char() {
        assert_eq!(PeerKeyPurpose::Verification.to_char(), 'V');
        assert_eq!(PeerKeyPurpose::Encryption.to_char(), 'E');
    }

    // --- PeerKeyType ---

    #[test]
    fn key_type_to_crypto_key_type() {
        assert_eq!(
            PeerKeyType::Ed25519.to_crypto_key_type(),
            affinidi_crypto::KeyType::Ed25519
        );
        assert_eq!(
            PeerKeyType::Secp256k1.to_crypto_key_type(),
            affinidi_crypto::KeyType::Secp256k1
        );
        assert_eq!(
            PeerKeyType::P256.to_crypto_key_type(),
            affinidi_crypto::KeyType::P256
        );
    }

    // --- PeerCreateKey ---

    #[test]
    fn peer_create_key_new() {
        let k = PeerCreateKey::new(PeerKeyPurpose::Verification, PeerKeyType::Ed25519);
        assert_eq!(k.purpose, PeerKeyPurpose::Verification);
        assert_eq!(k.key_type, Some(PeerKeyType::Ed25519));
        assert!(k.public_key_multibase.is_none());
    }

    #[test]
    fn peer_create_key_from_multibase() {
        let k = PeerCreateKey::from_multibase(
            PeerKeyPurpose::Encryption,
            "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string(),
        );
        assert_eq!(k.purpose, PeerKeyPurpose::Encryption);
        assert!(k.key_type.is_none());
        assert_eq!(
            k.public_key_multibase.as_deref(),
            Some("z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
        );
    }

    // --- PeerServiceEndpoint conversion ---

    #[test]
    fn short_to_long_conversion() {
        let short = PeerServiceEndpointShort {
            uri: "https://example.com/didcomm".to_string(),
            a: vec!["didcomm/v2".to_string()],
            r: vec!["did:example:123#key-1".to_string()],
        };
        let long = short.to_long();
        assert_eq!(long.uri, "https://example.com/didcomm");
        assert_eq!(long.accept, vec!["didcomm/v2"]);
        assert_eq!(long.routing_keys, vec!["did:example:123#key-1"]);
    }

    #[test]
    fn long_to_short_conversion() {
        let long = PeerServiceEndpointLong {
            uri: "https://example.com/didcomm".to_string(),
            accept: vec!["didcomm/v2".to_string()],
            routing_keys: vec!["did:example:123#key-1".to_string()],
        };
        let short = long.to_short();
        assert_eq!(short.uri, "https://example.com/didcomm");
        assert_eq!(short.a, vec!["didcomm/v2"]);
        assert_eq!(short.r, vec!["did:example:123#key-1"]);
    }

    #[test]
    fn short_long_roundtrip() {
        let short = PeerServiceEndpointShort {
            uri: "https://example.com".to_string(),
            a: vec!["a".to_string(), "b".to_string()],
            r: vec![],
        };
        let roundtripped = short.to_long().to_short();
        assert_eq!(roundtripped.uri, short.uri);
        assert_eq!(roundtripped.a, short.a);
        assert_eq!(roundtripped.r, short.r);
    }

    // --- PeerService encode/decode ---

    #[test]
    fn service_encode_decode_roundtrip() {
        let svc = PeerService {
            type_: "dm".to_string(),
            endpoint: PeerServiceEndpoint::Uri("https://example.com/didcomm".to_string()),
            id: None,
        };
        let encoded = svc.encode().unwrap();
        assert!(encoded.starts_with('S'));

        let decoded = PeerService::decode(&encoded).unwrap();
        assert_eq!(decoded.type_, "dm");
        if let PeerServiceEndpoint::Uri(uri) = &decoded.endpoint {
            assert_eq!(uri, "https://example.com/didcomm");
        } else {
            panic!("expected Uri endpoint");
        }
    }

    /// An abbreviated endpoint keeps its accept list and routing keys through
    /// decoding and into the DID document.
    #[test]
    fn service_decode_keeps_abbreviated_accept_and_routing_keys() {
        let svc = PeerService {
            type_: "dm".to_string(),
            endpoint: PeerServiceEndpoint::Short(OneOrMany::One(PeerServiceEndpointShort {
                uri: "https://example.com/didcomm".to_string(),
                a: vec!["didcomm/v2".to_string()],
                r: vec!["did:example:mediator#key-1".to_string()],
            })),
            id: None,
        };
        let encoded = svc.encode().unwrap();
        let did_svc = PeerService::decode(&encoded)
            .unwrap()
            .to_did_service("did:peer:2abc", 0)
            .unwrap();
        let crate::service::Endpoint::Map(endpoint) = did_svc.service_endpoint else {
            panic!("expected a map endpoint");
        };
        assert_eq!(endpoint["uri"], "https://example.com/didcomm");
        assert_eq!(endpoint["accept"], serde_json::json!(["didcomm/v2"]));
        assert_eq!(
            endpoint["routing_keys"],
            serde_json::json!(["did:example:mediator#key-1"])
        );
    }

    #[test]
    fn service_decode_without_s_prefix() {
        let svc = PeerService {
            type_: "dm".to_string(),
            endpoint: PeerServiceEndpoint::Uri("https://example.com".to_string()),
            id: None,
        };
        let encoded = svc.encode().unwrap();
        // Strip the S prefix manually
        let without_prefix = &encoded[1..];
        let decoded = PeerService::decode(without_prefix).unwrap();
        assert_eq!(decoded.type_, "dm");
    }

    #[test]
    fn service_decode_invalid_base64() {
        assert!(PeerService::decode("S!!!invalid!!!").is_err());
    }

    #[test]
    fn service_decode_invalid_json() {
        let encoded = format!("S{}", BASE64_URL_SAFE_NO_PAD.encode(b"not json"));
        assert!(PeerService::decode(&encoded).is_err());
    }

    // --- PeerService::to_did_service ---

    #[test]
    fn to_did_service_with_uri_endpoint() {
        let svc = PeerService {
            type_: "dm".to_string(),
            endpoint: PeerServiceEndpoint::Uri("https://example.com/didcomm".to_string()),
            id: None,
        };
        let did_svc = svc.to_did_service("did:peer:2abc", 0).unwrap();
        assert_eq!(did_svc.id.unwrap().as_str(), "did:peer:2abc#service");
        assert_eq!(did_svc.type_, vec!["DIDCommMessaging"]);
    }

    #[test]
    fn to_did_service_expands_service_type() {
        // `dm` → DIDCommMessaging, `tsp` → TSPTransport, and any other type is
        // preserved verbatim (regression: every type was once forced to
        // DIDCommMessaging, dropping custom service entries).
        let svc = |t: &str| PeerService {
            type_: t.to_string(),
            endpoint: PeerServiceEndpoint::Uri("https://example.com".to_string()),
            id: None,
        };
        assert_eq!(
            svc("dm").to_did_service("did:peer:2abc", 0).unwrap().type_,
            vec!["DIDCommMessaging"]
        );
        assert_eq!(
            svc("tsp").to_did_service("did:peer:2abc", 0).unwrap().type_,
            vec!["TSPTransport"]
        );
        assert_eq!(
            svc("CustomType")
                .to_did_service("did:peer:2abc", 0)
                .unwrap()
                .type_,
            vec!["CustomType"]
        );
    }

    #[test]
    fn to_did_service_with_index() {
        let svc = PeerService {
            type_: "dm".to_string(),
            endpoint: PeerServiceEndpoint::Uri("https://example.com".to_string()),
            id: None,
        };
        let did_svc = svc.to_did_service("did:peer:2abc", 3).unwrap();
        assert_eq!(did_svc.id.unwrap().as_str(), "did:peer:2abc#service-3");
    }

    #[test]
    fn to_did_service_with_custom_id() {
        let svc = PeerService {
            type_: "dm".to_string(),
            endpoint: PeerServiceEndpoint::Uri("https://example.com".to_string()),
            id: Some("#my-svc".to_string()),
        };
        let did_svc = svc.to_did_service("did:peer:2abc", 0).unwrap();
        assert_eq!(did_svc.id.unwrap().as_str(), "did:peer:2abc#my-svc");
    }

    fn encoded_service(endpoint: serde_json::Value) -> String {
        let json = serde_json::json!({"t": "dm", "s": endpoint}).to_string();
        BASE64_URL_SAFE_NO_PAD.encode(json.as_bytes())
    }

    #[test]
    fn service_lists_within_bounds_decode() {
        let keys: Vec<String> = (0..MAX_SERVICE_LIST_ENTRIES)
            .map(|i| format!("did:example:{i}#key-1"))
            .collect();
        let encoded = encoded_service(serde_json::json!({
            "uri": "https://example.com",
            "a": ["didcomm/v2"],
            "r": keys,
        }));
        PeerService::decode(&encoded).expect("at the bound decodes");
    }

    #[test]
    fn oversized_service_lists_are_refused() {
        let too_many: Vec<String> = (0..=MAX_SERVICE_LIST_ENTRIES)
            .map(|i| format!("did:example:{i}#key-1"))
            .collect();
        for (field, value) in [
            ("r", serde_json::json!(too_many)),
            ("a", serde_json::json!(too_many)),
            ("routing_keys", serde_json::json!(too_many)),
            (
                "r",
                serde_json::json!(["x".repeat(MAX_SERVICE_LIST_ENTRY_LEN + 1)]),
            ),
        ] {
            let mut endpoint = serde_json::json!({"uri": "https://example.com"});
            endpoint[field] = value;
            assert!(
                PeerService::decode(&encoded_service(endpoint)).is_err(),
                "an oversized {field} must be refused"
            );
        }
        let endpoints: Vec<serde_json::Value> = (0..=MAX_SERVICE_LIST_ENTRIES)
            .map(|_| serde_json::json!({"uri": "https://example.com"}))
            .collect();
        assert!(
            PeerService::decode(&encoded_service(serde_json::json!(endpoints))).is_err(),
            "too many endpoints must be refused"
        );
    }

    #[test]
    fn to_did_service_with_short_endpoint() {
        let short = PeerServiceEndpointShort {
            uri: "https://example.com/didcomm".to_string(),
            a: vec!["didcomm/v2".to_string()],
            r: vec![],
        };
        let svc = PeerService {
            type_: "dm".to_string(),
            endpoint: PeerServiceEndpoint::Short(OneOrMany::One(short)),
            id: None,
        };
        let did_svc = svc.to_did_service("did:peer:2abc", 0).unwrap();
        assert!(matches!(
            did_svc.service_endpoint,
            crate::service::Endpoint::Map(_)
        ));
    }
}
