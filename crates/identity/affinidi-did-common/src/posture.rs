//! Cryptographic posture: one reading of what a DID document declares and
//! publishes for post-quantum protection.
//!
//! The specification is `vta/dids/_shared/0.5` §21 (trustoverip/dtgwg-trust-tasks-tf
//! #1581). An identity declares one posture — `classical`, `hybrid` or `pq` — as a
//! top-level `cryptoPosture` member, and every party that acts on it (the VTA, a
//! mediator, a sender, a console) should derive it from one implementation of
//! §21.1 items 2 and 3, so that two parties never read the same document
//! differently (§21.1 item 4). This module is that implementation.
//!
//! Two readings come out of one document, and they answer different questions:
//!
//! - **[`PostureReport::effective`]** is what the identity *requires*: the declared
//!   posture capped at what the document publishes. A receiver enforces this on
//!   itself, and a sender reads `pq` here as "classical will be refused".
//! - **[`PostureReport::capabilities`]** is what a sender *can use*, channel by
//!   channel, whatever is declared. §21.1 item 3 keeps an ML-KEM key published with
//!   `didcomm/v2;env=pq-hybrid` working for DIDComm on a document that declares
//!   nothing, so a sender picks the hybrid envelope from the capability, never
//!   from the declaration.
//!
//! The reading looks only at the document: multicodecs and key lengths, not key
//! validity. A sender still validates a key before encrypting to it
//! (`keys/_shared/0.5` §8.2 and §10.2), and a key that fails there is an error,
//! not a fallback. Pre-rotation (§21.3) is a property of the method's log, not of
//! the document, so this reading cannot report it.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    Document, key_limits::DocumentKeys, service::Endpoint,
    verification_method::VerificationRelationship,
};

/// The top-level document member that declares a posture (§21.1).
pub const CRYPTO_POSTURE_MEMBER: &str = "cryptoPosture";

/// The DIDComm `accept` profile that advertises the hybrid post-quantum envelope.
pub const PQ_HYBRID_ACCEPT: &str = "didcomm/v2;env=pq-hybrid";

/// The service type of a DIDComm messaging service.
pub const DIDCOMM_SERVICE_TYPE: &str = "DIDCommMessaging";

/// The service type of a Trust Spanning Protocol service.
pub const TSP_SERVICE_TYPE: &str = "TSPTransport";

/// The TSP service member naming the key TSP encrypts to (§21.6 item 2).
pub const TSP_ENCRYPTION_KEY_MEMBER: &str = "encryptionKey";

/// The multicodec of the `MLKEM768-X25519` TSP key (`keys/_shared/0.5` §10.1).
///
/// **Provisional**: `0x300000` is in the private-use range and is what TSP Rev 3's
/// Appendix A vectors use. Expect it to move when a public code is registered.
pub const MLKEM768_X25519_PUB: u64 = 0x300000;

pub(crate) const MLKEM768_X25519_PUB_LEN: usize = 1216;
const ML_DSA_44_PUB_LEN: usize = 1312;
const ML_DSA_65_PUB_LEN: usize = 1952;
const ML_DSA_87_PUB_LEN: usize = 2592;

/// An identity's cryptographic posture (§21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CryptoPosture {
    /// Ed25519 and X25519 only. Every identity that declares none.
    Classical,
    /// The classical keys and the suite's post-quantum keys; post-quantum wherever
    /// the peer supports it, classical otherwise.
    Hybrid,
    /// The same keys as `hybrid`, and post-quantum protection required on every
    /// channel.
    Pq,
}

impl CryptoPosture {
    /// The wire value (`classical`, `hybrid`, `pq`).
    pub fn as_str(self) -> &'static str {
        match self {
            CryptoPosture::Classical => "classical",
            CryptoPosture::Hybrid => "hybrid",
            CryptoPosture::Pq => "pq",
        }
    }
}

impl std::fmt::Display for CryptoPosture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a sender can use with this identity, channel by channel, whatever it
/// declares.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PqCapabilities {
    /// The hybrid DIDComm envelope: an ML-KEM key under `keyAgreement` and a
    /// DIDComm service accepting [`PQ_HYBRID_ACCEPT`] (`keys/_shared/0.5` §8).
    ///
    /// **Either parameter set counts here, on purpose.** This answers a
    /// *sender's* question, "can I seal a hybrid envelope to this DID?", and an
    /// ML-KEM-768 key is a valid hybrid recipient (`keys/_shared/0.5` §8, still
    /// carried while senders move to 1024): refusing it would push the sender to
    /// the classical envelope, a downgrade. The *posture* question is stricter:
    /// the 2026 suite requires ML-KEM-1024 (`vta/dids/_shared/0.5` §21.3), so a
    /// document whose only ML-KEM key is 768 has a hybrid DIDComm capability
    /// and still reports [`PostureGap::MissingDidcommMlKem`] against a declared
    /// `hybrid` or `pq`.
    pub didcomm: bool,
    /// TSP's hybrid HPKE: the TSP encryption key ([`PostureReport::tsp_encryption_key`])
    /// is an `MLKEM768-X25519` key.
    pub tsp: bool,
    /// An ML-DSA key under `authentication` (the `operational` role's
    /// relationship): Trust Task proofs and TSP signatures can be post-quantum.
    pub signing: bool,
    /// An ML-DSA key under `assertionMethod` (the `attestation` role).
    pub attestation: bool,
}

/// Why a document's effective posture is lower than it declares, or what in it
/// does not match its declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PostureGap {
    /// `cryptoPosture` holds something other than `classical`, `hybrid` or `pq`.
    UnknownDeclaration(String),
    /// A `hybrid` or `pq` declaration on a document without `keyRoles`: only a
    /// key-role identity declares one (§21.1 item 1).
    NotKeyRoleIdentity,
    /// No ML-DSA-65 key under `authentication` (§21.2, the `operational` role).
    MissingOperationalMlDsa,
    /// The document has an `assertionMethod` key but no ML-DSA one there.
    MissingAttestationMlDsa,
    /// A DIDComm service, but no ML-KEM-1024 key under `keyAgreement` (§21.3 item 1).
    MissingDidcommMlKem,
    /// A TSP service, but no `MLKEM768-X25519` key under `keyAgreement`
    /// (§21.3 item 2).
    MissingTspHybridKey,
    /// A DIDComm service whose `accept` list lacks [`PQ_HYBRID_ACCEPT`] (§21.4).
    /// Carries the service id, when it has one.
    AcceptMissingPqProfile(Option<String>),
    /// Under `pq`, a DIDComm service that also accepts classical profiles
    /// (§21.4). Caps `pq` at `hybrid`. Carries the service id, when it has one.
    AcceptListsClassical(Option<String>),
    /// A document listing both an `MLKEM768-X25519` key and an X25519 key whose
    /// TSP service does not name its encryption key (§21.6 item 2).
    TspEncryptionKeyUnnamed,
    /// A TSP service's `encryptionKey` names no X25519 or `MLKEM768-X25519` key
    /// under `keyAgreement`. Carries the value it names.
    TspEncryptionKeyInvalid(String),
    /// The document lists more keys than [`crate::key_limits`] allows, so none
    /// was read. Carries the reason. The declared posture stands without them:
    /// it is never lowered because of this gap.
    TooManyKeys(String),
}

/// The TSP encryption key a document publishes, as §21.6 and
/// `keys/_shared/0.5` §10.3 choose it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TspEncryptionKey {
    /// An X25519 key (`DHKEM(X25519, HKDF-SHA256)`).
    X25519 {
        /// The verification method's id.
        id: String,
    },
    /// The `MLKEM768-X25519` hybrid (HPKE KEM `0x647a`).
    MlKem768X25519 {
        /// The verification method's id.
        id: String,
    },
}

impl TspEncryptionKey {
    /// The verification method's id.
    pub fn id(&self) -> &str {
        match self {
            TspEncryptionKey::X25519 { id } | TspEncryptionKey::MlKem768X25519 { id } => id,
        }
    }
}

/// One reading of a document's cryptographic posture (§21.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PostureReport {
    /// What the document declares, when it declares a posture this build knows.
    pub declared: Option<CryptoPosture>,
    /// The declared posture capped at what the document publishes (§21.1 item 3).
    /// `classical` when nothing, or nothing usable, is declared.
    pub effective: CryptoPosture,
    /// What a sender can use, channel by channel.
    pub capabilities: PqCapabilities,
    /// The TSP encryption key, when the document has a TSP service and one can
    /// be chosen without guessing.
    pub tsp_encryption_key: Option<TspEncryptionKey>,
    /// Everything that capped the posture or does not match the declaration.
    pub gaps: Vec<PostureGap>,
}

impl PostureReport {
    /// Whether the identity refuses anything that is not post-quantum protected.
    pub fn requires_pq(&self) -> bool {
        self.effective == CryptoPosture::Pq
    }
}

/// Read `doc`'s cryptographic posture: what it declares, what it effectively
/// requires, and what a sender can use (§21.1 items 2 to 4).
///
/// Of a document that lists more keys than [`crate::key_limits`] allows, no key
/// is read. The report then has [`PostureGap::TooManyKeys`], no capability, and
/// what the document declares as its effective posture, so that a `pq` identity
/// does not read as a classical one.
pub fn crypto_posture(doc: &Document) -> PostureReport {
    match DocumentKeys::new(doc) {
        Ok(keys) => crypto_posture_of(&keys),
        Err(e) => {
            let mut gaps = Vec::new();
            let declared = declared_posture(doc, &mut gaps);
            gaps.push(PostureGap::TooManyKeys(e.to_string()));
            PostureReport {
                declared,
                effective: declared.unwrap_or(CryptoPosture::Classical),
                capabilities: PqCapabilities::default(),
                tsp_encryption_key: None,
                gaps,
            }
        }
    }
}

fn declared_posture(doc: &Document, gaps: &mut Vec<PostureGap>) -> Option<CryptoPosture> {
    match doc.parameters_set.get(CRYPTO_POSTURE_MEMBER) {
        None => None,
        Some(value) => match serde_json::from_value::<CryptoPosture>(value.clone()) {
            Ok(p) => Some(p),
            Err(_) => {
                gaps.push(PostureGap::UnknownDeclaration(match value {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                }));
                None
            }
        },
    }
}

/// [`crypto_posture`] for a caller that reads more of the same document, so that
/// no key is decoded twice.
pub fn crypto_posture_of(document_keys: &DocumentKeys<'_>) -> PostureReport {
    let doc = document_keys.document();
    let mut gaps = Vec::new();
    let declared = declared_posture(doc, &mut gaps);

    let ka = keys(document_keys, &doc.key_agreement);
    let auth = keys(document_keys, &doc.authentication);
    let assertion = keys(document_keys, &doc.assertion_method);

    let has_ml_kem_1024 = ka.iter().any(|k| {
        k.codec == affinidi_encoding::ML_KEM_1024_PUB
            && k.len == affinidi_encoding::ML_KEM_1024_PUB_LEN
    });
    let has_ml_kem = has_ml_kem_1024
        || ka.iter().any(|k| {
            k.codec == affinidi_encoding::ML_KEM_768_PUB
                && k.len == affinidi_encoding::ML_KEM_768_PUB_LEN
        });
    let has_operational_ml_dsa_65 = auth
        .iter()
        .any(|k| k.codec == affinidi_encoding::ML_DSA_65_PUB && k.len == ML_DSA_65_PUB_LEN);
    let signing = auth.iter().any(is_ml_dsa);
    let attestation = assertion.iter().any(is_ml_dsa);

    let didcomm_services: Vec<_> = services_of(doc, DIDCOMM_SERVICE_TYPE).collect();
    let tsp_services: Vec<_> = services_of(doc, TSP_SERVICE_TYPE).collect();
    let any_accepts_pq = didcomm_services
        .iter()
        .any(|s| accept_entries(s).iter().any(|e| e == PQ_HYBRID_ACCEPT));

    let tsp_encryption_key = if tsp_services.is_empty() {
        None
    } else {
        tsp_key(doc, &tsp_services, &ka, &mut gaps)
    };

    let capabilities = PqCapabilities {
        didcomm: has_ml_kem && any_accepts_pq,
        tsp: matches!(
            tsp_encryption_key,
            Some(TspEncryptionKey::MlKem768X25519 { .. })
        ),
        signing,
        attestation,
    };

    let effective = match declared {
        None | Some(CryptoPosture::Classical) => CryptoPosture::Classical,
        Some(wanted) => {
            // §21.1 item 1: only a key-role identity declares a posture.
            if !doc.parameters_set.contains_key("keyRoles") {
                gaps.push(PostureGap::NotKeyRoleIdentity);
            }
            // §21.2: the suite's keys.
            if !has_operational_ml_dsa_65 {
                gaps.push(PostureGap::MissingOperationalMlDsa);
            }
            if !assertion.is_empty() && !attestation {
                gaps.push(PostureGap::MissingAttestationMlDsa);
            }
            // §21.3: keys follow services.
            if !didcomm_services.is_empty() && !has_ml_kem_1024 {
                gaps.push(PostureGap::MissingDidcommMlKem);
            }
            if !tsp_services.is_empty() && !ka.iter().any(is_tsp_hybrid) {
                gaps.push(PostureGap::MissingTspHybridKey);
            }
            // §21.4: every DIDComm service accepts the hybrid profile.
            for s in &didcomm_services {
                if !accept_entries(s).iter().any(|e| e == PQ_HYBRID_ACCEPT) {
                    gaps.push(PostureGap::AcceptMissingPqProfile(service_id(s)));
                }
            }
            // Any gap, including an unnamed or invalid TSP key found above, means
            // the suite is not whole (§21.1 item 2).
            if !gaps.is_empty() {
                CryptoPosture::Classical
            } else if wanted == CryptoPosture::Pq {
                // §21.4: a `pq` DIDComm service accepts the hybrid profile only.
                let mut lists_classical = false;
                for s in &didcomm_services {
                    if accept_entries(s).iter().any(|e| e != PQ_HYBRID_ACCEPT) {
                        gaps.push(PostureGap::AcceptListsClassical(service_id(s)));
                        lists_classical = true;
                    }
                }
                if lists_classical {
                    CryptoPosture::Hybrid
                } else {
                    CryptoPosture::Pq
                }
            } else {
                wanted
            }
        }
    };

    PostureReport {
        declared,
        effective,
        capabilities,
        tsp_encryption_key,
        gaps,
    }
}

/// A public key listed under a relationship: its method id, multicodec and length.
struct ListedKey {
    id: String,
    codec: u64,
    len: usize,
}

fn keys<'a>(
    keys: &DocumentKeys<'a>,
    relationships: &'a [VerificationRelationship],
) -> Vec<ListedKey> {
    keys.listed(relationships)
        .map(|(vm, key)| ListedKey {
            id: vm.id.to_string(),
            codec: key.0,
            len: key.1.len(),
        })
        .collect()
}

fn is_ml_dsa(k: &ListedKey) -> bool {
    matches!(
        (k.codec, k.len),
        (affinidi_encoding::ML_DSA_44_PUB, ML_DSA_44_PUB_LEN)
            | (affinidi_encoding::ML_DSA_65_PUB, ML_DSA_65_PUB_LEN)
            | (affinidi_encoding::ML_DSA_87_PUB, ML_DSA_87_PUB_LEN)
    )
}

fn is_tsp_hybrid(k: &ListedKey) -> bool {
    k.codec == MLKEM768_X25519_PUB && k.len == MLKEM768_X25519_PUB_LEN
}

fn is_x25519(k: &ListedKey) -> bool {
    k.codec == affinidi_encoding::X25519_PUB && k.len == 32
}

fn services_of<'a>(
    doc: &'a Document,
    type_: &'a str,
) -> impl Iterator<Item = &'a crate::service::Service> + 'a {
    doc.service
        .iter()
        .filter(move |s| s.type_.iter().any(|t| t == type_))
}

fn service_id(s: &crate::service::Service) -> Option<String> {
    s.id.as_ref().map(|u| u.to_string())
}

/// Every `accept` entry of a service: on the service itself (DIDComm v2.0 and
/// did:peer) and on its endpoint object or objects (DIDComm v2.1).
fn accept_entries(s: &crate::service::Service) -> Vec<String> {
    fn strings(v: Option<&Value>) -> Vec<String> {
        v.and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }
    let mut out = strings(s.property_set.get("accept"));
    match &s.service_endpoint {
        Endpoint::Map(Value::Object(o)) => out.extend(strings(o.get("accept"))),
        Endpoint::Map(Value::Array(items)) => {
            for item in items {
                out.extend(strings(item.get("accept")));
            }
        }
        _ => {}
    }
    out
}

/// The TSP encryption key: the one a TSP service names, or, where it names none,
/// the only TSP key type the document publishes (§21.6 item 2, `keys/_shared/0.5`
/// §10.3). `None`, with a gap, when the document lists both types and names
/// neither, or names a key that is not a TSP key under `keyAgreement`.
fn tsp_key(
    doc: &Document,
    tsp_services: &[&crate::service::Service],
    ka: &[ListedKey],
    gaps: &mut Vec<PostureGap>,
) -> Option<TspEncryptionKey> {
    let named = tsp_services.iter().find_map(|s| {
        s.property_set
            .get(TSP_ENCRYPTION_KEY_MEMBER)
            .and_then(Value::as_str)
    });
    if let Some(name) = named {
        let wanted = absolute_id(doc, name);
        let found = ka.iter().find(|k| k.id == wanted);
        return match found {
            Some(k) if is_tsp_hybrid(k) => {
                Some(TspEncryptionKey::MlKem768X25519 { id: k.id.clone() })
            }
            Some(k) if is_x25519(k) => Some(TspEncryptionKey::X25519 { id: k.id.clone() }),
            _ => {
                gaps.push(PostureGap::TspEncryptionKeyInvalid(name.to_string()));
                None
            }
        };
    }
    let hybrid = ka.iter().find(|k| is_tsp_hybrid(k));
    let x25519 = ka.iter().find(|k| is_x25519(k));
    match (hybrid, x25519) {
        (Some(_), Some(_)) => {
            gaps.push(PostureGap::TspEncryptionKeyUnnamed);
            None
        }
        (Some(k), None) => Some(TspEncryptionKey::MlKem768X25519 { id: k.id.clone() }),
        (None, Some(k)) => Some(TspEncryptionKey::X25519 { id: k.id.clone() }),
        (None, None) => None,
    }
}

/// A verification-method reference as an absolute DID URL: a relative `#frag`
/// is resolved against the document's id.
fn absolute_id(doc: &Document, id: &str) -> String {
    if id.starts_with('#') {
        format!("{}{id}", doc.id)
    } else {
        id.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_encoding::encode_multikey;
    use serde_json::json;

    const DID: &str = "did:webvh:QmExample:example.com";

    fn vm(frag: &str, codec: u64, len: usize) -> Value {
        json!({
            "id": format!("{DID}#{frag}"),
            "type": "Multikey",
            "controller": DID,
            "publicKeyMultibase": encode_multikey(codec, &vec![7u8; len]),
        })
    }

    struct Doc {
        declared: Option<&'static str>,
        key_roles: bool,
        mldsa65_auth: bool,
        mlkem1024: bool,
        tsp_hybrid: bool,
        x25519: bool,
        didcomm_accept: Option<Vec<&'static str>>,
        tsp: Option<Option<&'static str>>,
    }

    impl Default for Doc {
        fn default() -> Self {
            // A full `hybrid` identity with a DIDComm service and no TSP service.
            Doc {
                declared: Some("hybrid"),
                key_roles: true,
                mldsa65_auth: true,
                mlkem1024: true,
                tsp_hybrid: false,
                x25519: true,
                didcomm_accept: Some(vec![PQ_HYBRID_ACCEPT, "didcomm/v2"]),
                tsp: None,
            }
        }
    }

    impl Doc {
        fn build(&self) -> Document {
            let mut methods = vec![vm("ed-0", affinidi_encoding::ED25519_PUB, 32)];
            let mut auth = vec![json!(format!("{DID}#ed-0"))];
            let mut ka = vec![];
            if self.mldsa65_auth {
                methods.push(vm(
                    "mldsa65-0",
                    affinidi_encoding::ML_DSA_65_PUB,
                    ML_DSA_65_PUB_LEN,
                ));
                auth.push(json!(format!("{DID}#mldsa65-0")));
            }
            if self.x25519 {
                methods.push(vm("x25519-0", affinidi_encoding::X25519_PUB, 32));
                ka.push(json!(format!("{DID}#x25519-0")));
            }
            if self.mlkem1024 {
                methods.push(vm(
                    "mlkem1024-0",
                    affinidi_encoding::ML_KEM_1024_PUB,
                    affinidi_encoding::ML_KEM_1024_PUB_LEN,
                ));
                ka.push(json!(format!("{DID}#mlkem1024-0")));
            }
            if self.tsp_hybrid {
                methods.push(vm(
                    "tsp-kem-0",
                    MLKEM768_X25519_PUB,
                    MLKEM768_X25519_PUB_LEN,
                ));
                ka.push(json!(format!("{DID}#tsp-kem-0")));
            }
            let mut services = vec![];
            if let Some(accept) = &self.didcomm_accept {
                services.push(json!({
                    "id": format!("{DID}#didcomm"),
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": { "uri": "https://example.com/didcomm", "accept": accept },
                }));
            }
            if let Some(named) = &self.tsp {
                let mut s = json!({
                    "id": format!("{DID}#tsp"),
                    "type": "TSPTransport",
                    "serviceEndpoint": "https://example.com/tsp",
                });
                if let Some(n) = named {
                    s["encryptionKey"] = json!(n);
                }
                services.push(s);
            }
            let mut doc = json!({
                "id": DID,
                "verificationMethod": methods,
                "authentication": auth,
                "keyAgreement": ka,
                "service": services,
            });
            if self.key_roles {
                doc["keyRoles"] = json!({});
                doc["keyAssurance"] = json!({ "level": 2 });
            }
            if let Some(d) = self.declared {
                doc["cryptoPosture"] = json!(d);
            }
            serde_json::from_value(doc).expect("test document parses")
        }
    }

    #[test]
    fn the_declaration_survives_parsing_and_serialising() {
        let doc = Doc::default().build();
        let back = serde_json::to_value(&doc).unwrap();
        assert_eq!(back["cryptoPosture"], "hybrid");
    }

    #[test]
    fn a_full_hybrid_suite_is_hybrid() {
        let r = crypto_posture(&Doc::default().build());
        assert_eq!(r.declared, Some(CryptoPosture::Hybrid));
        assert_eq!(r.effective, CryptoPosture::Hybrid);
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert!(r.capabilities.didcomm && r.capabilities.signing);
        assert!(!r.capabilities.tsp);
    }

    #[test]
    fn no_declaration_is_classical_but_a_published_ml_kem_still_works_for_didcomm() {
        // §21.1 item 3: keys alone never make a document hybrid, and an ML-KEM key
        // already published with the accept profile keeps working for DIDComm.
        let r = crypto_posture(
            &Doc {
                declared: None,
                key_roles: false,
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.declared, None);
        assert_eq!(r.effective, CryptoPosture::Classical);
        assert!(r.capabilities.didcomm);
        assert!(r.gaps.is_empty());
    }

    #[test]
    fn a_declaration_without_operational_ml_dsa_is_capped_at_classical() {
        let r = crypto_posture(
            &Doc {
                mldsa65_auth: false,
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.declared, Some(CryptoPosture::Hybrid));
        assert_eq!(r.effective, CryptoPosture::Classical);
        assert_eq!(r.gaps, vec![PostureGap::MissingOperationalMlDsa]);
    }

    #[test]
    fn a_declaration_without_key_roles_is_capped() {
        let r = crypto_posture(
            &Doc {
                key_roles: false,
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.effective, CryptoPosture::Classical);
        assert!(r.gaps.contains(&PostureGap::NotKeyRoleIdentity));
    }

    #[test]
    fn a_didcomm_service_needs_ml_kem_1024_and_the_accept_profile() {
        let r = crypto_posture(
            &Doc {
                mlkem1024: false,
                didcomm_accept: Some(vec!["didcomm/v2"]),
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.effective, CryptoPosture::Classical);
        assert!(r.gaps.contains(&PostureGap::MissingDidcommMlKem));
        assert!(
            r.gaps
                .contains(&PostureGap::AcceptMissingPqProfile(Some(format!(
                    "{DID}#didcomm"
                ))))
        );
        assert!(!r.capabilities.didcomm);
    }

    #[test]
    fn pq_accepting_classical_profiles_is_capped_at_hybrid() {
        let r = crypto_posture(
            &Doc {
                declared: Some("pq"),
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.declared, Some(CryptoPosture::Pq));
        assert_eq!(r.effective, CryptoPosture::Hybrid);
        assert!(matches!(
            r.gaps.as_slice(),
            [PostureGap::AcceptListsClassical(_)]
        ));
    }

    #[test]
    fn pq_accepting_only_the_hybrid_profile_is_pq() {
        let r = crypto_posture(
            &Doc {
                declared: Some("pq"),
                didcomm_accept: Some(vec![PQ_HYBRID_ACCEPT]),
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.effective, CryptoPosture::Pq);
        assert!(r.requires_pq());
    }

    #[test]
    fn an_unknown_declaration_is_reported_and_read_as_classical() {
        let r = crypto_posture(
            &Doc {
                declared: Some("quantum"),
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.declared, None);
        assert_eq!(r.effective, CryptoPosture::Classical);
        assert_eq!(
            r.gaps,
            vec![PostureGap::UnknownDeclaration("quantum".into())]
        );
    }

    #[test]
    fn a_tsp_service_naming_its_hybrid_key_is_tsp_capable() {
        let r = crypto_posture(
            &Doc {
                tsp_hybrid: true,
                tsp: Some(Some("#tsp-kem-0")),
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.effective, CryptoPosture::Hybrid, "{:?}", r.gaps);
        assert!(r.capabilities.tsp);
        assert_eq!(
            r.tsp_encryption_key,
            Some(TspEncryptionKey::MlKem768X25519 {
                id: format!("{DID}#tsp-kem-0")
            })
        );
    }

    #[test]
    fn both_tsp_key_types_and_no_name_is_a_gap_not_a_guess() {
        let r = crypto_posture(
            &Doc {
                tsp_hybrid: true,
                tsp: Some(None),
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.tsp_encryption_key, None);
        assert!(!r.capabilities.tsp);
        assert!(r.gaps.contains(&PostureGap::TspEncryptionKeyUnnamed));
        assert_eq!(r.effective, CryptoPosture::Classical);
    }

    #[test]
    fn a_tsp_only_pq_identity_needs_no_name() {
        // §21.6 item 2: a `pq` identity whose only channel is TSP publishes no
        // X25519 key, so its key set alone says what to use.
        let r = crypto_posture(
            &Doc {
                declared: Some("pq"),
                mlkem1024: false,
                x25519: false,
                tsp_hybrid: true,
                didcomm_accept: None,
                tsp: Some(None),
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.effective, CryptoPosture::Pq, "{:?}", r.gaps);
        assert!(r.capabilities.tsp);
    }

    #[test]
    fn a_tsp_service_naming_a_missing_key_is_a_gap() {
        let r = crypto_posture(
            &Doc {
                tsp_hybrid: true,
                tsp: Some(Some("#nope")),
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.tsp_encryption_key, None);
        assert!(
            r.gaps
                .contains(&PostureGap::TspEncryptionKeyInvalid("#nope".into()))
        );
    }

    #[test]
    fn a_tsp_service_without_its_hybrid_key_is_a_gap() {
        let r = crypto_posture(
            &Doc {
                tsp: Some(None),
                ..Doc::default()
            }
            .build(),
        );
        assert_eq!(r.effective, CryptoPosture::Classical);
        assert!(r.gaps.contains(&PostureGap::MissingTspHybridKey));
        assert_eq!(
            r.tsp_encryption_key,
            Some(TspEncryptionKey::X25519 {
                id: format!("{DID}#x25519-0")
            })
        );
    }

    #[test]
    fn posture_values_serialise_lowercase() {
        assert_eq!(
            serde_json::to_value(CryptoPosture::Pq).unwrap(),
            json!("pq")
        );
        assert_eq!(
            serde_json::from_value::<CryptoPosture>(json!("hybrid")).unwrap(),
            CryptoPosture::Hybrid
        );
    }
}
