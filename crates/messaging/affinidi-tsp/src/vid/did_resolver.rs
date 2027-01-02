//! DID-document-backed VID resolution (behind the `did-resolver` feature).
//!
//! [`DidVidResolver`] resolves a DID (`did:web`, `did:webvh`, `did:peer`, …) to a
//! [`ResolvedVid`] by reading its DID document: the Ed25519 signing key from the
//! `authentication` relationship, the X25519 encryption key from `keyAgreement`,
//! and the TSP transport advertisement from a service entry of type
//! [`TSP_SERVICE_TYPE`].
//!
//! That last one has two shapes, and they are kept apart. A `TSPTransport`
//! `serviceEndpoint` either names a transport URL (`endpoints`) or names the DID
//! of the mediator that carries this VID's traffic (`mediators`), whose own
//! document holds the URL. Both are legitimate; only the first is something a
//! transport can connect to.
//!
//! With the `pq` feature the resolver also reads the VID's ML-DSA-65
//! verifying key (Rev 3 §8.1) from `authentication`, served by
//! [`DidVidResolver::ml_dsa_65_signing_key`]. ML-DSA-65 is the only ML-DSA
//! parameter set TSP binds: an ML-DSA-44 or ML-DSA-87 key in the document is
//! never taken as a TSP signing key.
//!
//! DID resolution is asynchronous (it may hit the network for `did:web` /
//! `did:webvh`), but the [`VidResolver`] trait is synchronous. The resolver
//! therefore caches every resolution: call [`DidVidResolver::resolve_did`]
//! (async) to populate the cache, after which the synchronous
//! [`VidResolver::resolve`] serves the cached [`ResolvedVid`]. This matches the
//! library's existing "register, then resolve" model.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use affinidi_did_common::Document;
use affinidi_did_common::key_limits::{DecodedKey, DocumentKeys};
use affinidi_did_common::verification_method::VerificationRelationship;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_encoding::{ED25519_PUB, X25519_PUB};
#[cfg(feature = "pq")]
use affinidi_encoding::{ML_DSA_44_PUB, ML_DSA_65_PUB, ML_DSA_87_PUB};
use url::Url;

use crate::error::TspError;
use crate::vid::ResolvedVid;
use crate::vid::resolver::VidResolver;

/// The DID-document service `type` that advertises a TSP transport endpoint.
///
/// Matches the ToIP Trust Tasks `bindings/tsp/0.1` convention and the
/// OpenWallet Foundation Labs `tsp` reference resolver.
pub const TSP_SERVICE_TYPE: &str = "TSPTransport";

/// The DID-document service `type` of a TSP relay in the spelling the TSP
/// reference implementation uses: its `serviceEndpoint` is an object whose
/// `uri` member is the relay's URL (`{"uri": "wss://relay.example"}`).
///
/// A different spelling from [`TSP_SERVICE_TYPE`], kept apart from it
/// (draft VTI-LNK-153): a `TSPTransport` endpoint is a URL this workspace's
/// mediators extend with `/inbound`, or a mediator DID, while a `tsp` relay URL
/// is used exactly as published. Read it with [`tsp_relays`].
pub const TSP_RELAY_SERVICE_TYPE: &str = "tsp";

/// How many times `resolve_did` fetches a DID that `refresh` keeps evicting
/// while the fetch is in flight before it gives up.
const MAX_RESOLVE_ATTEMPTS: usize = 3;

/// The multicodec TSP Rev 3 publishes an `MLKEM768-X25519` hybrid encryption
/// key under: the 1216-byte public key as a Multikey in `keyAgreement`.
///
/// **Provisional.** `0x300000` is in the multicodec private-use range and is
/// what the specification's own vectors use (Appendix A, `pq_bob`); no public
/// code is registered for the hybrid yet. Expect it to move when one is.
pub const MLKEM768_X25519_PUB: u64 = 0x300000;

/// The length of an `MLKEM768-X25519` public key: ML-KEM-768's 1184 bytes
/// and X25519's 32 (`crypto::hpke_pq::PK_LEN`, which is behind `pq`).
const MLKEM768_X25519_PUB_LEN: usize = 1216;

/// A TSP encryption (HPKE KEM) key type, Rev 3 §8.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EncryptionKeyType {
    /// DHKEM(X25519, HKDF-SHA256): a 32-byte X25519 key.
    X25519,
    /// The `MLKEM768-X25519` hybrid KEM (§8.2.1): a 1216-byte key.
    MlKem768X25519,
}

/// The TSP encryption key types a DID document publishes in `keyAgreement`,
/// each at most once and in document order. A key of a TSP type but the
/// wrong length is skipped, since nothing could seal to it.
///
/// A message sealed to the VID was sealed under one of these: a receiver
/// splits an HPKE-Base ciphertext by its own key's type (the two KEMs share
/// one ciphertext code). So a VID publishing exactly one type says which KEM
/// protected a message sealed to it, which an observer such as a mediator
/// can report without holding any key.
///
/// Empty for a document that lists more keys than
/// [`key_limits`](affinidi_did_common::key_limits) allows: nothing is sealed to
/// one ([`tsp_encryption_key`]).
pub fn encryption_key_types(doc: &Document) -> Vec<EncryptionKeyType> {
    let mut types = Vec::new();
    let Ok(keys) = DocumentKeys::new(doc) else {
        return types;
    };
    for (_, key) in keys.listed(&doc.key_agreement) {
        let found = match (key.0, key.1.len()) {
            (X25519_PUB, 32) => EncryptionKeyType::X25519,
            (MLKEM768_X25519_PUB, MLKEM768_X25519_PUB_LEN) => EncryptionKeyType::MlKem768X25519,
            _ => continue,
        };
        if !types.contains(&found) {
            types.push(found);
        }
    }
    types
}

/// The member of a `TSPTransport` service that names the key TSP encrypts to
/// (`vta/dids/_shared/0.5` §21.6 item 2): a verification method id, absolute
/// or relative to the document.
pub const TSP_ENCRYPTION_KEY_MEMBER: &str = "encryptionKey";

/// The key a sender seals a TSP message to, with its verification method id.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublishedEncryptionKey {
    /// An X25519 key, for `DHKEM(X25519, HKDF-SHA256)`.
    X25519 {
        /// The verification method's id.
        id: String,
        /// The public key.
        key: [u8; 32],
    },
    /// An `MLKEM768-X25519` hybrid key (KEM `0x647a`), for [`crate::message::direct::pack_pq`].
    #[cfg(feature = "pq")]
    MlKem768X25519 {
        /// The verification method's id.
        id: String,
        /// The 1216-byte public key.
        key: Box<[u8; crate::crypto::hpke_pq::PK_LEN]>,
    },
}

/// The key a sender seals a TSP message to the document's VID under
/// (`keys/_shared/0.5` §10.3).
///
/// - Where a `TSPTransport` service names its key in [`TSP_ENCRYPTION_KEY_MEMBER`],
///   that key, and only that key: it must be an X25519 or `MLKEM768-X25519` key
///   under `keyAgreement`, or this is an error.
/// - Otherwise, with `pq`, the first `MLKEM768-X25519` key under `keyAgreement`
///   in document order, ahead of any X25519 key; then the first X25519 key.
///
/// A hybrid key that fails its checks (§10.2) is an error, never a reason to
/// fall back to X25519: the receiver asked for the post-quantum KEM, and a
/// document altered so that the key fails would otherwise downgrade every
/// message to it unseen. With `pq` that covers a `publicKeyMultibase` under
/// `keyAgreement` that cannot be decoded at all: it may have been the hybrid
/// key, so where no hybrid key is found it is an error too. `Ok(None)` means
/// the document publishes no TSP encryption key.
///
/// With `require_pq` (the sender's policy, or the receiver's effective posture
/// is `pq`), only an `MLKEM768-X25519` key is acceptable: a document that
/// names an X25519 key, or publishes no hybrid key at all, is refused with
/// [`TspError::PqRequired`] rather than sealed to classically. A hybrid key
/// removed from a document leaves no failure to detect, so a caller that must
/// not downgrade has to say so here (§21.4).
pub fn tsp_encryption_key(
    doc: &Document,
    require_pq: bool,
) -> Result<Option<PublishedEncryptionKey>, TspError> {
    encryption_key(&document_keys(doc.id.as_str(), doc)?, require_pq)
}

/// A reader of `doc`'s keys, or an error where it lists more than
/// [`key_limits`](affinidi_did_common::key_limits) allows.
fn document_keys<'a>(did: &str, doc: &'a Document) -> Result<DocumentKeys<'a>, TspError> {
    DocumentKeys::new(doc).map_err(|e| TspError::DidResolution(format!("{did}: {e}")))
}

fn encryption_key(
    keys: &DocumentKeys<'_>,
    require_pq: bool,
) -> Result<Option<PublishedEncryptionKey>, TspError> {
    let doc = keys.document();
    // The first Multikey whose key type could not be read. A method in another
    // form (a JWK of a type not handled here, `publicKeyBase58`) cannot be an
    // `MLKEM768-X25519` key, and is skipped.
    #[cfg(feature = "pq")]
    let mut undecodable: Option<String> = None;
    let listed: Vec<(&str, Rc<DecodedKey>)> = doc
        .key_agreement
        .iter()
        .filter_map(|rel| {
            let vm = keys.method(rel)?;
            let key = keys.key(vm);
            #[cfg(feature = "pq")]
            if key.is_none()
                && undecodable.is_none()
                && vm.property_set.contains_key("publicKeyMultibase")
            {
                undecodable = Some(vm.id.to_string());
            }
            Some((vm.id.as_str(), key?))
        })
        .collect();

    let named = doc
        .service
        .iter()
        .filter(|s| s.type_.iter().any(|t| t == TSP_SERVICE_TYPE))
        .find_map(|s| {
            s.property_set
                .get(TSP_ENCRYPTION_KEY_MEMBER)
                .and_then(serde_json::Value::as_str)
        });

    if let Some(name) = named {
        let wanted = if name.starts_with('#') {
            format!("{}{name}", doc.id)
        } else {
            name.to_string()
        };
        let Some((id, key)) = listed.iter().find(|(id, _)| *id == wanted) else {
            return Err(TspError::DidResolution(format!(
                "{}: the TSP service names encryption key {name}, which is not under keyAgreement",
                doc.id
            )));
        };
        let (codec, bytes) = key.as_ref();
        return match *codec {
            X25519_PUB if require_pq => Err(TspError::PqRequired(format!(
                "{}: the TSP service names X25519 key {name}, and a post-quantum key is required",
                doc.id
            ))),
            X25519_PUB => x25519_key(&doc.id, id, bytes).map(Some),
            MLKEM768_X25519_PUB => hybrid_key(&doc.id, id, bytes).map(Some),
            _ => Err(TspError::DidResolution(format!(
                "{}: the TSP service names encryption key {name}, which is neither X25519 nor MLKEM768-X25519",
                doc.id
            ))),
        };
    }

    #[cfg(feature = "pq")]
    if let Some((id, key)) = listed.iter().find(|(_, key)| key.0 == MLKEM768_X25519_PUB) {
        return hybrid_key(&doc.id, id, &key.1).map(Some);
    }
    #[cfg(feature = "pq")]
    if let Some(id) = undecodable {
        return Err(TspError::DidResolution(format!(
            "{}: keyAgreement key {id} cannot be decoded, so it cannot be ruled out as the post-quantum key",
            doc.id
        )));
    }
    if require_pq {
        return Err(TspError::PqRequired(format!(
            "{}: the document publishes no MLKEM768-X25519 key, and a post-quantum key is required",
            doc.id
        )));
    }
    listed
        .iter()
        .find(|(_, key)| key.0 == X25519_PUB)
        .map(|(id, key)| x25519_key(&doc.id, id, &key.1))
        .transpose()
}

fn x25519_key(did: &Url, id: &str, bytes: &[u8]) -> Result<PublishedEncryptionKey, TspError> {
    let key = <[u8; 32]>::try_from(bytes).map_err(|_| {
        TspError::DidResolution(format!(
            "{did}: X25519 key {id} is {} bytes, not 32",
            bytes.len()
        ))
    })?;
    Ok(PublishedEncryptionKey::X25519 {
        id: id.to_string(),
        key,
    })
}

#[cfg(feature = "pq")]
fn hybrid_key(did: &Url, id: &str, bytes: &[u8]) -> Result<PublishedEncryptionKey, TspError> {
    use crate::crypto::hpke_pq::PK_LEN;
    use hpke::{Deserializable, kem::XWing};
    let key: Box<[u8; PK_LEN]> = bytes.to_vec().into_boxed_slice().try_into().map_err(|_| {
        TspError::DidResolution(format!(
            "{did}: MLKEM768-X25519 key {id} is {} bytes, not {PK_LEN}",
            bytes.len()
        ))
    })?;
    // §10.2 item 3: a key that does not decode is refused here, before
    // anything is sealed to it, rather than skipped.
    <XWing as hpke::Kem>::PublicKey::from_bytes(key.as_slice()).map_err(|e| {
        TspError::DidResolution(format!(
            "{did}: MLKEM768-X25519 key {id} is not a valid encapsulation key: {e:?}"
        ))
    })?;
    Ok(PublishedEncryptionKey::MlKem768X25519 {
        id: id.to_string(),
        key,
    })
}

#[cfg(not(feature = "pq"))]
fn hybrid_key(did: &Url, id: &str, _bytes: &[u8]) -> Result<PublishedEncryptionKey, TspError> {
    Err(TspError::DidResolution(format!(
        "{did}: the TSP encryption key {id} is MLKEM768-X25519, and this build has no `pq` feature"
    )))
}

/// An ML-DSA-65 verifying key (FIPS 204, 1952 bytes).
#[cfg(feature = "pq")]
pub type MlDsa65VerifyingKey = Box<[u8; crate::crypto::ml_dsa::PK_LEN]>;

impl PublishedEncryptionKey {
    /// The verification method's id.
    pub fn id(&self) -> &str {
        match self {
            PublishedEncryptionKey::X25519 { id, .. } => id,
            #[cfg(feature = "pq")]
            PublishedEncryptionKey::MlKem768X25519 { id, .. } => id,
        }
    }

    /// The key as [`crate::message::direct::pack_with_keys`] takes it.
    pub fn as_encryption_key(&self) -> crate::message::direct::EncryptionKey<'_> {
        use crate::message::direct::EncryptionKey;
        match self {
            PublishedEncryptionKey::X25519 { key, .. } => EncryptionKey::X25519(key),
            #[cfg(feature = "pq")]
            PublishedEncryptionKey::MlKem768X25519 { key, .. } => {
                EncryptionKey::MlKem768X25519(key)
            }
        }
    }

    /// Whether this is the post-quantum hybrid key.
    pub fn is_post_quantum(&self) -> bool {
        !matches!(self, PublishedEncryptionKey::X25519 { .. })
    }
}

/// The scheme a sender signs a TSP message with (`vta/dids/_shared/0.5`
/// §21.6): ML-DSA-65 when the receiver's effective posture is `hybrid` or `pq`
/// and the sender holds an ML-DSA-65 key; Ed25519 otherwise.
///
/// - `receiver_posture`: the receiver's *effective* posture,
///   [`PostureReport::effective`](affinidi_did_common::posture::PostureReport)
///   from [`crypto_posture`](affinidi_did_common::posture::crypto_posture) on its
///   resolved document.
/// - `sender_has_ed25519` / `sender_has_ml_dsa_65`: which signing keys the
///   sender's own VID publishes and holds.
///
/// A sender with no Ed25519 key signs with ML-DSA-65 whatever the receiver,
/// since it has nothing else. A `pq` receiver is refused with
/// [`TspError::PqRequired`] when the sender has no ML-DSA-65 key: that receiver
/// refuses an Ed25519 signature, so sending one would only fail later. A sender
/// with neither key is an error.
pub fn sender_signing_scheme(
    receiver_posture: affinidi_did_common::posture::CryptoPosture,
    sender_has_ed25519: bool,
    sender_has_ml_dsa_65: bool,
) -> Result<crate::message::direct::SignatureScheme, TspError> {
    use crate::message::direct::SignatureScheme;
    use affinidi_did_common::posture::CryptoPosture;

    let pq_receiver = !matches!(receiver_posture, CryptoPosture::Classical);
    match (sender_has_ed25519, sender_has_ml_dsa_65) {
        (_, true) if pq_receiver => Ok(SignatureScheme::MlDsa65),
        (false, true) => Ok(SignatureScheme::MlDsa65),
        _ if matches!(receiver_posture, CryptoPosture::Pq) => Err(TspError::PqRequired(
            "the receiver's posture is pq and the sender holds no ML-DSA-65 key".into(),
        )),
        (true, _) => Ok(SignatureScheme::Ed25519),
        (false, false) => Err(TspError::Signing(
            "the sender holds neither an Ed25519 nor an ML-DSA-65 signing key".into(),
        )),
    }
}

/// [`sender_signing_scheme`], returning the key to sign with: `ed25519` is the
/// sender's 32-byte Ed25519 private key, `ml_dsa_65_seed` its 32-byte ML-DSA-65
/// seed (as `affinidi-secrets-resolver` holds it).
///
/// Without the `pq` feature an ML-DSA-65 key cannot sign, so a choice of
/// ML-DSA-65 is an error there.
pub fn sender_signing_key<'a>(
    receiver_posture: affinidi_did_common::posture::CryptoPosture,
    ed25519: Option<&'a [u8; 32]>,
    ml_dsa_65_seed: Option<&'a [u8; 32]>,
) -> Result<crate::message::direct::SigningKey<'a>, TspError> {
    use crate::message::direct::{SignatureScheme, SigningKey};
    match sender_signing_scheme(
        receiver_posture,
        ed25519.is_some(),
        ml_dsa_65_seed.is_some(),
    )? {
        SignatureScheme::Ed25519 => Ok(SigningKey::Ed25519(
            ed25519.expect("Ed25519 is chosen only when the sender holds it"),
        )),
        #[cfg(feature = "pq")]
        SignatureScheme::MlDsa65 => Ok(SigningKey::MlDsa65Seed(
            ml_dsa_65_seed.expect("ML-DSA-65 is chosen only when the sender holds it"),
        )),
        #[allow(unreachable_patterns)]
        _ => Err(TspError::Signing(
            "ML-DSA-65 signing needs the `pq` feature".into(),
        )),
    }
}

/// Every TSP key a VID's document publishes, for any VID: classical, hybrid,
/// or a `pq` VID that publishes no X25519 or no Ed25519 key.
///
/// [`ResolvedVid`] holds exactly one Ed25519 and one X25519 key, so a VID
/// without either cannot be one; this can. Read it with [`vid_keys`] or
/// [`DidVidResolver::vid_keys`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VidKeys {
    /// The VID.
    pub id: String,
    /// The first Ed25519 key under `authentication`.
    pub ed25519: Option<[u8; 32]>,
    /// Every Ed25519 key under `authentication`, in document order, each once
    /// ([`ed25519_keys`]).
    pub ed25519_keys: Vec<[u8; 32]>,
    /// The first ML-DSA-65 key under `authentication`.
    #[cfg(feature = "pq")]
    pub ml_dsa_65: Option<MlDsa65VerifyingKey>,
    /// Every ML-DSA-65 key under `authentication`, in document order, each
    /// once.
    #[cfg(feature = "pq")]
    pub ml_dsa_65_keys: Vec<MlDsa65VerifyingKey>,
    /// The key to seal to ([`tsp_encryption_key`] without `require_pq`).
    pub encryption_key: Option<PublishedEncryptionKey>,
    /// The document's effective posture (`vta/dids/_shared/0.5` §21).
    pub posture: affinidi_did_common::posture::CryptoPosture,
    /// TSP transport URLs, as [`ResolvedVid::endpoints`].
    pub endpoints: Vec<Url>,
    /// Mediator DIDs, as [`ResolvedVid::mediators`].
    pub mediators: Vec<String>,
}

impl VidKeys {
    /// The first verifying key for `scheme`, the one a message's signature
    /// attachment names ([`crate::message::direct::signature_scheme`]).
    /// `None` when the VID publishes no key of that scheme.
    ///
    /// The message may be signed with a later one: see
    /// [`verifying_keys`](Self::verifying_keys).
    pub fn verifying_key(
        &self,
        scheme: crate::message::direct::SignatureScheme,
    ) -> Option<crate::message::direct::VerifyingKey<'_>> {
        use crate::message::direct::{SignatureScheme, VerifyingKey};
        match scheme {
            SignatureScheme::Ed25519 => self.ed25519.as_ref().map(VerifyingKey::Ed25519),
            #[cfg(feature = "pq")]
            SignatureScheme::MlDsa65 => self.ml_dsa_65.as_deref().map(VerifyingKey::MlDsa65),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Every verifying key for `scheme`, in document order, for
    /// [`crate::message::direct::unpack_signed_by_any`]. Empty when the VID
    /// publishes no key of that scheme.
    pub fn verifying_keys(
        &self,
        scheme: crate::message::direct::SignatureScheme,
    ) -> Vec<crate::message::direct::VerifyingKey<'_>> {
        use crate::message::direct::{SignatureScheme, VerifyingKey};
        match scheme {
            SignatureScheme::Ed25519 => self
                .ed25519_keys
                .iter()
                .map(VerifyingKey::Ed25519)
                .collect(),
            #[cfg(feature = "pq")]
            SignatureScheme::MlDsa65 => self
                .ml_dsa_65_keys
                .iter()
                .map(|key| VerifyingKey::MlDsa65(key))
                .collect(),
            #[allow(unreachable_patterns)]
            _ => Vec::new(),
        }
    }

    /// Whether the VID publishes an ML-DSA-65 signing key.
    pub fn has_ml_dsa_65(&self) -> bool {
        #[cfg(feature = "pq")]
        return self.ml_dsa_65.is_some();
        #[cfg(not(feature = "pq"))]
        false
    }
}

/// Read every TSP key `doc` publishes for `did` ([`VidKeys`]).
///
/// Unlike the resolution behind [`ResolvedVid`], a missing Ed25519 or X25519
/// key is not an error. A malformed post-quantum key still is: an ML-DSA-65
/// key of the wrong length, or a hybrid encryption key that fails its checks
/// (`keys/_shared/0.5` §10.2), since resolving either as absent would hide a
/// document that claims a post-quantum key it does not hold. So is a document
/// that lists more keys than [`key_limits`](affinidi_did_common::key_limits)
/// allows.
pub fn vid_keys(did: &str, doc: &Document) -> Result<VidKeys, TspError> {
    let services = tsp_endpoints(doc);
    let keys = document_keys(did, doc)?;
    #[cfg(feature = "pq")]
    let ml_dsa_65_keys = ml_dsa_65_keys_of(did, &keys)?;
    Ok(VidKeys {
        id: did.to_string(),
        ed25519: first_public_key(&keys, &doc.authentication, ED25519_PUB),
        ed25519_keys: ed25519_keys_of(&keys),
        #[cfg(feature = "pq")]
        ml_dsa_65: ml_dsa_65_keys.first().cloned(),
        #[cfg(feature = "pq")]
        ml_dsa_65_keys,
        encryption_key: encryption_key(&keys, false)?,
        posture: affinidi_did_common::posture::crypto_posture_of(&keys).effective,
        endpoints: services.urls,
        mediators: services.mediators,
    })
}

/// Every Ed25519 key `doc` lists under `authentication`, in document order,
/// each once: the keys a message signed with Ed25519 may be checked against
/// ([`VidResolver::ed25519_keys`]). Empty for a document that lists more keys
/// than [`key_limits`](affinidi_did_common::key_limits) allows.
pub fn ed25519_keys(doc: &Document) -> Vec<[u8; 32]> {
    DocumentKeys::new(doc).map_or_else(|_| Vec::new(), |keys| ed25519_keys_of(&keys))
}

fn ed25519_keys_of(keys: &DocumentKeys<'_>) -> Vec<[u8; 32]> {
    let mut found: Vec<[u8; 32]> = Vec::new();
    for (_, key) in keys.listed(&keys.document().authentication) {
        if key.0 == ED25519_PUB
            && let Ok(key) = <[u8; 32]>::try_from(key.1.as_slice())
            && !found.contains(&key)
        {
            found.push(key);
        }
    }
    found
}

/// One resolution: the VID and its signing keys, read from the same document
/// so that they are never from different key states.
#[derive(Clone)]
struct Resolution {
    vid: ResolvedVid,
    ed25519_keys: Vec<[u8; 32]>,
    #[cfg(feature = "pq")]
    ml_dsa_65: Option<MlDsa65VerifyingKey>,
}

impl Resolution {
    fn read(did: &str, doc: &Document) -> Result<Self, TspError> {
        let keys = document_keys(did, doc)?;
        Ok(Self {
            vid: vid_of(did, &keys)?,
            ed25519_keys: ed25519_keys_of(&keys),
            #[cfg(feature = "pq")]
            ml_dsa_65: ml_dsa_65_keys_of(did, &keys)?.into_iter().next(),
        })
    }
}

/// Resolves DID-based VIDs to their public keys and TSP endpoints by reading
/// the DID document, with an internal cache.
pub struct DidVidResolver {
    client: DIDCacheClient,
    cache: RwLock<HashMap<String, Resolution>>,
    /// DIDs evicted by `refresh` and not yet re-resolved.
    evicted: RwLock<HashSet<String>>,
    /// DIDs re-resolved by `resolve_did` since `refresh` evicted them.
    re_resolved: RwLock<HashSet<String>>,
    /// Count of `refresh` evictions, so `resolve_did` can tell that one
    /// happened while its fetch was in flight.
    evictions: AtomicU64,
}

impl DidVidResolver {
    /// Create a resolver over an existing [`DIDCacheClient`].
    pub fn new(client: DIDCacheClient) -> Self {
        Self {
            client,
            cache: RwLock::new(HashMap::new()),
            evicted: RwLock::new(HashSet::new()),
            re_resolved: RwLock::new(HashSet::new()),
            evictions: AtomicU64::new(0),
        }
    }

    /// Resolve a DID to a [`ResolvedVid`], caching the result.
    ///
    /// Returns [`TspError::DidResolution`] if the DID cannot be resolved or its
    /// document lacks an Ed25519 authentication key or an X25519 keyAgreement
    /// key. A missing TSP service entry is not an error — `endpoints` and
    /// `mediators` are then both empty (the caller may deliver out of band).
    ///
    /// After [`VidResolver::refresh`] evicted `did`, this also drops the
    /// client's cached document, so the answer comes from the provenance chain
    /// rather than from either cache, and the next
    /// [`VidResolver::completed_refresh`] returns it.
    pub async fn resolve_did(&self, did: &str) -> Result<ResolvedVid, TspError> {
        if let Some(cached) = self.cache.read().unwrap().get(did) {
            return Ok(cached.vid.clone());
        }

        // A `refresh` of `did` while the fetch below is in flight means the
        // answer may be the key state that refresh distrusts: caching it would
        // undo the eviction. So the eviction count is read before the fetch
        // and checked again, under the cache lock `refresh` also takes, before
        // anything is cached; if `did` was evicted meanwhile, the fetch is
        // repeated from the provenance chain. Bounded, so a VID evicted
        // without pause is an error rather than a loop.
        for _ in 0..MAX_RESOLVE_ATTEMPTS {
            let evictions = self.evictions.load(Ordering::SeqCst);
            let after_eviction = self.evicted.read().unwrap().contains(did);
            if after_eviction {
                self.client.remove(did).await;
            }

            let response =
                self.client.resolve(did).await.map_err(|e| {
                    TspError::DidResolution(format!("could not resolve {did}: {e}"))
                })?;

            let resolution = Resolution::read(did, &response.doc)?;
            let resolved = resolution.vid.clone();

            let mut cache = self.cache.write().unwrap();
            let mut evicted = self.evicted.write().unwrap();
            if evictions != self.evictions.load(Ordering::SeqCst) && evicted.contains(did) {
                continue;
            }
            cache.insert(did.to_string(), resolution);
            if after_eviction && evicted.remove(did) {
                self.re_resolved.write().unwrap().insert(did.to_string());
            }
            return Ok(resolved);
        }
        Err(TspError::DidResolution(format!(
            "{did}: key state was evicted again during each of {MAX_RESOLVE_ATTEMPTS} resolutions"
        )))
    }

    /// Drop any cached resolution for `did` (e.g. after a known DID-doc update).
    pub fn invalidate(&self, did: &str) {
        self.cache.write().unwrap().remove(did);
    }

    /// The ML-DSA-65 verifying key `vid`'s DID document publishes in
    /// `authentication`, from the resolution [`Self::resolve_did`] cached:
    /// the key a message signed under §8.1's ML-DSA-65 scheme verifies
    /// against (`message::direct::VerifyingKey::MlDsa65`).
    ///
    /// `Ok(None)` when the document publishes none. ML-DSA-65 is the only
    /// parameter set TSP binds (Rev 3 §8.1 and the `1AAQ` signature code), so
    /// an ML-DSA-44 or ML-DSA-87 key is never returned here. Like
    /// [`VidResolver::resolve`], this serves the cache only:
    /// [`TspError::VidNotFound`] until `resolve_did` has resolved `vid`, and
    /// again after [`VidResolver::refresh`] or [`Self::invalidate`] evicted
    /// it.
    #[cfg(feature = "pq")]
    pub fn ml_dsa_65_signing_key(
        &self,
        vid: &str,
    ) -> Result<Option<MlDsa65VerifyingKey>, TspError> {
        self.cache
            .read()
            .unwrap()
            .get(vid)
            .map(|resolution| resolution.ml_dsa_65.clone())
            .ok_or_else(|| TspError::VidNotFound(vid.to_string()))
    }

    /// The TSP encryption key types `did`'s document publishes
    /// ([`encryption_key_types`]), resolved through the DID cache client.
    ///
    /// Independent of [`Self::resolve_did`], which requires an X25519 key and
    /// so cannot resolve a VID that publishes only the hybrid: this answers
    /// for any resolvable document, an empty list when it publishes no TSP
    /// encryption key. It neither reads nor fills the VID cache.
    pub async fn encryption_key_types(
        &self,
        did: &str,
    ) -> Result<Vec<EncryptionKeyType>, TspError> {
        let response = self
            .client
            .resolve(did)
            .await
            .map_err(|e| TspError::DidResolution(format!("could not resolve {did}: {e}")))?;
        Ok(encryption_key_types(&response.doc))
    }

    /// The key a sender seals to `did` under ([`tsp_encryption_key`]), resolved
    /// through the DID cache client. Like [`Self::encryption_key_types`], it
    /// answers for a VID that publishes only the hybrid key, and neither reads
    /// nor fills the VID cache.
    pub async fn tsp_encryption_key(
        &self,
        did: &str,
        require_pq: bool,
    ) -> Result<Option<PublishedEncryptionKey>, TspError> {
        let response = self
            .client
            .resolve(did)
            .await
            .map_err(|e| TspError::DidResolution(format!("could not resolve {did}: {e}")))?;
        tsp_encryption_key(&response.doc, require_pq)
    }

    /// Every TSP key `did`'s document publishes ([`vid_keys`]), resolved through
    /// the DID cache client. Works for a VID that [`Self::resolve_did`] cannot
    /// hold (no Ed25519 or no X25519 key). Like [`Self::encryption_key_types`],
    /// it neither reads nor fills the VID cache.
    pub async fn vid_keys(&self, did: &str) -> Result<VidKeys, TspError> {
        let response = self
            .client
            .resolve(did)
            .await
            .map_err(|e| TspError::DidResolution(format!("could not resolve {did}: {e}")))?;
        vid_keys(did, &response.doc)
    }
}

impl VidResolver for DidVidResolver {
    /// Synchronous resolution serves the cache only; call
    /// [`DidVidResolver::resolve_did`] first to populate it.
    fn resolve(&self, vid: &str) -> Result<ResolvedVid, TspError> {
        self.cache
            .read()
            .unwrap()
            .get(vid)
            .map(|resolution| resolution.vid.clone())
            .ok_or_else(|| TspError::VidNotFound(vid.to_string()))
    }

    fn ed25519_keys(&self, vid: &str) -> Vec<[u8; 32]> {
        self.cache
            .read()
            .unwrap()
            .get(vid)
            .map(|resolution| resolution.ed25519_keys.clone())
            .unwrap_or_default()
    }

    /// Evict the cached key state and report that it cannot be re-resolved
    /// here.
    ///
    /// DID resolution is asynchronous and this trait is not, so a synchronous
    /// caller cannot return to the provenance chain itself. Failing closed is
    /// the behaviour §7.4.2 asks for — "an endpoint SHOULD NOT act on a message
    /// when it is unable to confirm the key state of the sending VID" — and
    /// pretending to refresh by handing back the value we already hold would be
    /// the one clearly wrong answer, since that value is what is in doubt.
    ///
    /// Eviction still does useful work: the next [`DidVidResolver::resolve_did`]
    /// misses the cache and returns to the chain. An async caller should treat
    /// this error as the signal to make that call. Once it has,
    /// [`VidResolver::completed_refresh`] returns the new value, and a
    /// `TspAgent` using this resolver treats the key state as confirmed.
    fn refresh(&self, vid: &str) -> Result<ResolvedVid, TspError> {
        // One critical section under the cache lock, which `resolve_did`
        // holds while it decides whether to cache: it sees either none of the
        // eviction or all of it.
        let mut cache = self.cache.write().unwrap();
        cache.remove(vid);
        self.re_resolved.write().unwrap().remove(vid);
        self.evicted.write().unwrap().insert(vid.to_string());
        self.evictions.fetch_add(1, Ordering::SeqCst);
        drop(cache);
        Err(TspError::Vid(format!(
            "key state for {vid} was evicted and cannot be re-resolved synchronously; \
             call resolve_did to return to the provenance chain"
        )))
    }

    fn completed_refresh(&self, vid: &str) -> Option<ResolvedVid> {
        if !self.re_resolved.read().unwrap().contains(vid) {
            return None;
        }
        self.cache
            .read()
            .unwrap()
            .get(vid)
            .map(|resolution| resolution.vid.clone())
    }
}

/// Build a [`ResolvedVid`] from a resolved DID [`Document`].
///
/// Signing key = first `authentication` verification method decoding to an
/// Ed25519 public key; encryption key = first `keyAgreement` method decoding to
/// an X25519 public key. The `serviceEndpoint` of every [`TSP_SERVICE_TYPE`]
/// service is split by `tsp_endpoints` into transport URLs (`endpoints`) and
/// mediator DIDs (`mediators`). Decoding is delegated to
/// `VerificationMethod::decode_public_key`, which handles both
/// `publicKeyMultibase` and `publicKeyJwk` uniformly across DID methods.
///
/// For a caller that already holds the document. An error says that the
/// document names no usable key, never that it could not be read, which
/// [`DidVidResolver::resolve_did`] reports as the same
/// [`TspError::DidResolution`]. A document that lists more keys than
/// [`key_limits`](affinidi_did_common::key_limits) allows is an error too.
pub fn extract_vid(did: &str, doc: &Document) -> Result<ResolvedVid, TspError> {
    vid_of(did, &document_keys(did, doc)?)
}

fn vid_of(did: &str, keys: &DocumentKeys<'_>) -> Result<ResolvedVid, TspError> {
    let doc = keys.document();
    let signing_key =
        first_public_key(keys, &doc.authentication, ED25519_PUB).ok_or_else(|| {
            TspError::DidResolution(format!(
                "{did}: no Ed25519 authentication key in DID document{}",
                if publishes_ml_dsa_65(keys) {
                    " (it publishes an ML-DSA-65 key, but a ResolvedVid still needs Ed25519 \
                 until the VID model carries a VID's signature key type; see \
                 docs/tsp/post-quantum.md)"
                } else {
                    ""
                }
            ))
        })?;

    let encryption_key =
        first_public_key(keys, &doc.key_agreement, X25519_PUB).ok_or_else(|| {
            TspError::DidResolution(format!("{did}: no X25519 keyAgreement key in DID document"))
        })?;

    let services = tsp_endpoints(doc);
    Ok(ResolvedVid {
        id: did.to_string(),
        signing_key,
        encryption_key,
        endpoints: services.urls,
        mediators: services.mediators,
    })
}

/// Whether `doc` names an ML-DSA-65 key in `authentication`.
#[cfg(feature = "pq")]
fn publishes_ml_dsa_65(keys: &DocumentKeys<'_>) -> bool {
    keys.listed(&keys.document().authentication)
        .any(|(_, key)| key.0 == ML_DSA_65_PUB)
}

#[cfg(not(feature = "pq"))]
fn publishes_ml_dsa_65(_: &DocumentKeys<'_>) -> bool {
    false
}

/// The VID's ML-DSA-65 verifying keys: the `authentication` methods that decode
/// to one (Rev 3 §8.1), in document order, each key once.
///
/// ML-DSA-65 is the only parameter set TSP binds — §8.1 names it, and the
/// `1AAQ` signature code carries a 3309-byte ML-DSA-65 signature and nothing
/// else — so ML-DSA-44 and ML-DSA-87 keys are skipped, never read as a TSP
/// signing key. A first ML-DSA-65 key of the wrong length is an error rather
/// than skipped: the document claims a post-quantum key it does not hold, and
/// resolving it as though it published none would hide that. A later one is
/// skipped.
#[cfg(feature = "pq")]
fn ml_dsa_65_keys_of(
    did: &str,
    keys: &DocumentKeys<'_>,
) -> Result<Vec<MlDsa65VerifyingKey>, TspError> {
    let mut found: Vec<MlDsa65VerifyingKey> = Vec::new();
    for (_, key) in keys.listed(&keys.document().authentication) {
        let (codec, bytes) = key.as_ref();
        match *codec {
            ML_DSA_65_PUB => {
                match MlDsa65VerifyingKey::try_from(bytes.clone().into_boxed_slice()) {
                    Ok(key) if !found.contains(&key) => found.push(key),
                    Err(_) if found.is_empty() => {
                        return Err(TspError::DidResolution(format!(
                            "{did}: ML-DSA-65 authentication key is {} bytes, not {}",
                            bytes.len(),
                            crate::crypto::ml_dsa::PK_LEN
                        )));
                    }
                    _ => {}
                }
            }
            // Not bound by TSP: never a TSP signing key.
            ML_DSA_44_PUB | ML_DSA_87_PUB => {}
            _ => {}
        }
    }
    Ok(found)
}

/// First key in `relationships` that decodes to the given multicodec, as 32 raw bytes.
fn first_public_key<'a>(
    keys: &DocumentKeys<'a>,
    relationships: &'a [VerificationRelationship],
    codec: u64,
) -> Option<[u8; 32]> {
    keys.listed(relationships)
        .find(|(_, key)| key.0 == codec)
        .and_then(|(_, key)| <[u8; 32]>::try_from(key.1.as_slice()).ok())
}

/// Every `TSPTransport` `serviceEndpoint` in the document, split by what it
/// actually names: a transport URL, or the DID of the mediator that carries this
/// VID's traffic.
#[derive(Debug, Default)]
struct TspServices {
    /// HTTP-family URLs a sender can connect to directly.
    urls: Vec<Url>,
    /// DIDs naming a mediator; the transport URL is in *that* document.
    mediators: Vec<String>,
}

/// The TSP relays `doc` publishes under [`TSP_RELAY_SERVICE_TYPE`] (`tsp`), in
/// document order: the `uri` of each endpoint object, where it is an `https`
/// or `wss` URL.
///
/// Each URL is the relay itself, to be used exactly as published: no path is
/// added to it, and none is guessed from a mediator DID (draft VTI-LNK-153).
/// An endpoint that is not an object with a `uri` (a bare URL string, or a
/// DID) is not a relay in this spelling and is skipped, as is any other scheme
/// (`http`, `ws`, `tsp`): the relay is reached over TLS. A `TSPTransport`
/// service is not read here (see [`ResolvedVid::endpoints`] and
/// [`ResolvedVid::mediators`]).
///
/// This checks the form of the URL only. A caller contacting a relay from an
/// untrusted document still applies its own host rules, such as VTI-LNK-060
/// and VTI-LNK-061, before connecting.
///
/// A `did:peer:2` service abbreviated `t: "tsp"` is not found here, because
/// affinidi-did-common expands that abbreviation to `TSPTransport` when it
/// resolves the DID.
///
/// [`ResolvedVid::endpoints`]: crate::vid::ResolvedVid::endpoints
/// [`ResolvedVid::mediators`]: crate::vid::ResolvedVid::mediators
pub fn tsp_relays(doc: &Document) -> Vec<Url> {
    use affinidi_did_common::service::Endpoint;
    doc.service
        .iter()
        .filter(|service| service.type_.iter().any(|t| t == TSP_RELAY_SERVICE_TYPE))
        .filter(|service| matches!(service.service_endpoint, Endpoint::Map(_)))
        // `get_uris` reads the `uri` of an endpoint object, or of each object
        // of an array of them, and nothing else from a map.
        .flat_map(|service| service.service_endpoint.get_uris())
        .filter_map(|uri| Url::parse(&uri).ok())
        .filter(|url| matches!(url.scheme(), "https" | "wss"))
        .collect()
}

/// Split the `TSPTransport` service endpoints of `doc` into transport URLs and
/// mediator DIDs.
///
/// The scheme test is the point of this function. `did:` is a perfectly valid
/// URL scheme, so `Url::parse("did:webvh:…")` succeeds and a DID-valued endpoint
/// used to arrive in `endpoints` indistinguishable from a real transport URL —
/// and then travelled all the way to the HTTP client, which failed to build a
/// request from it. A DID here is legitimate data (it says "I am mediated"), so
/// it is kept, just not as something to connect to.
///
/// Only the HTTP family is admitted as a URL: a forwarding mediator appends
/// `/inbound` to these, and any other scheme is something this library has no
/// delivery rule for. A relay published under the `tsp` spelling is not one
/// of these; see [`tsp_relays`].
fn tsp_endpoints(doc: &Document) -> TspServices {
    let mut out = TspServices::default();
    for uri in doc
        .service
        .iter()
        .filter(|service| service.type_.iter().any(|t| t == TSP_SERVICE_TYPE))
        .flat_map(|service| service.service_endpoint.get_uris())
    {
        // `Endpoint::Map` yields JSON-serialized strings (quoted); strip quotes.
        let uri = uri.trim_matches('"');
        if uri.starts_with("did:") {
            out.mediators.push(uri.to_string());
            continue;
        }
        if let Ok(url) = Url::parse(uri)
            && matches!(url.scheme(), "http" | "https" | "ws" | "wss")
        {
            out.urls.push(url);
        }
    }
    out
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    fn doc_with(services: serde_json::Value) -> Document {
        serde_json::from_value(serde_json::json!({
            "id": "did:web:relay.example",
            "service": services,
        }))
        .unwrap()
    }

    #[test]
    fn a_tsp_service_names_its_relay_exactly_as_published() {
        let doc = doc_with(serde_json::json!([
            {"id": "did:web:relay.example#a", "type": "tsp",
             "serviceEndpoint": {"uri": "wss://relay.example/tsp"}},
            {"id": "did:web:relay.example#b", "type": "tsp",
             "serviceEndpoint": [{"uri": "https://relay.example"}]},
        ]));
        let relays: Vec<String> = tsp_relays(&doc).iter().map(Url::to_string).collect();
        assert_eq!(
            relays,
            ["wss://relay.example/tsp", "https://relay.example/"],
            "no path is added"
        );
    }

    #[test]
    fn only_tls_relay_urls_in_an_endpoint_object_are_relays() {
        let doc = doc_with(serde_json::json!([
            // A bare string is not the `tsp` form.
            {"id": "did:web:relay.example#a", "type": "tsp",
             "serviceEndpoint": "https://relay.example"},
            // Not TLS, or not a URL a relay is reached at.
            {"id": "did:web:relay.example#b", "type": "tsp",
             "serviceEndpoint": {"uri": "ws://relay.example"}},
            {"id": "did:web:relay.example#c", "type": "tsp",
             "serviceEndpoint": {"uri": "http://relay.example"}},
            {"id": "did:web:relay.example#d", "type": "tsp",
             "serviceEndpoint": {"uri": "tsp://"}},
            // A DID is never taken for a relay URL.
            {"id": "did:web:relay.example#e", "type": "tsp",
             "serviceEndpoint": {"uri": "did:web:mediator.example"}},
            // The other spelling is not read here.
            {"id": "did:web:relay.example#f", "type": "TSPTransport",
             "serviceEndpoint": {"uri": "https://relay.example"}},
        ]));
        assert!(tsp_relays(&doc).is_empty());
    }

    #[test]
    fn a_tsp_relay_is_not_a_tsptransport_endpoint() {
        // The two spellings stay apart: a `tsp` relay does not become a URL
        // a forwarding mediator would extend with `/inbound`.
        let doc = doc_with(serde_json::json!([
            {"id": "did:web:relay.example#a", "type": "tsp",
             "serviceEndpoint": {"uri": "https://relay.example"}},
        ]));
        let services = tsp_endpoints(&doc);
        assert!(services.urls.is_empty() && services.mediators.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_ed25519_key_is_read_once_and_in_order() {
        let did = "did:web:keys.example";
        let doc = |authentication: &[u8], others: usize| -> Document {
            let id = |n: u8| format!("{did}#k{n}");
            let method = |n: u8, key: u8| {
                serde_json::json!({"id": id(n), "type": "Multikey", "controller": did,
                    "publicKeyMultibase": affinidi_encoding::encode_multikey(ED25519_PUB, &[key; 32])})
            };
            let mut listed: Vec<_> = authentication.iter().map(|n| id(*n)).collect();
            listed.extend((0..others).map(|_| id(1)));
            serde_json::from_value(serde_json::json!({
                "id": did,
                // `k4` is `k2`'s key again, and `k3` is listed nowhere.
                "verificationMethod": [method(1, 1), method(2, 2), method(3, 3), method(4, 2)],
                "authentication": listed,
                "assertionMethod": [id(3)],
            }))
            .unwrap()
        };
        let two = doc(&[2, 1, 4, 1], 0);
        assert_eq!(ed25519_keys(&two), [[2; 32], [1; 32]]);
        let keys = vid_keys(did, &two).unwrap();
        assert_eq!(keys.ed25519, Some([2; 32]));
        assert_eq!(keys.ed25519_keys, [[2; 32], [1; 32]]);
        use crate::message::direct::SignatureScheme;
        assert_eq!(keys.verifying_keys(SignatureScheme::Ed25519).len(), 2);
        assert!(keys.verifying_keys(SignatureScheme::MlDsa65).is_empty());
        assert_eq!(ed25519_keys(&doc(&[], 0)), [[0; 32]; 0]);
        assert_eq!(ed25519_keys(&doc(&[], 64)), [[1; 32]]);
        assert_eq!(ed25519_keys(&doc(&[], 65)), [[0; 32]; 0], "too many");
    }
    use crate::vid::PrivateVid;
    use affinidi_encoding::encode_multikey;

    /// Build a DID document JSON for `did` advertising `vid`'s public keys
    /// (as Multikey verification methods) and an optional TSP endpoint.
    fn did_doc_json(did: &str, vid: &PrivateVid, tsp_endpoint: Option<&str>) -> String {
        did_doc_json_multi(did, vid, tsp_endpoint.as_slice())
    }

    /// As [`did_doc_json`], but with any number of `TSPTransport` services — the
    /// document order of `tsp_endpoints` is what the splitting tests assert on.
    fn did_doc_json_multi(did: &str, vid: &PrivateVid, tsp_endpoints: &[&str]) -> String {
        let ed = encode_multikey(ED25519_PUB, &vid.verifying_key);
        let x = encode_multikey(X25519_PUB, &vid.encryption_key);
        let service = if tsp_endpoints.is_empty() {
            String::new()
        } else {
            let entries = tsp_endpoints
                .iter()
                .enumerate()
                .map(|(i, url)| {
                    format!(
                        r#"{{"id":"{did}#tsp-{i}","type":"TSPTransport","serviceEndpoint":"{url}"}}"#
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(r#","service":[{entries}]"#)
        };
        format!(
            r#"{{
              "id":"{did}",
              "verificationMethod":[
                {{"id":"{did}#key-1","type":"Multikey","controller":"{did}","publicKeyMultibase":"{ed}"}},
                {{"id":"{did}#key-2","type":"Multikey","controller":"{did}","publicKeyMultibase":"{x}"}}
              ],
              "authentication":["{did}#key-1"],
              "keyAgreement":["{did}#key-2"]
              {service}
            }}"#
        )
    }

    /// A document whose `keyAgreement` lists each `(codec, key)`, as Multikeys.
    fn key_agreement_doc(keys: &[(u64, Vec<u8>)]) -> Document {
        let did = "did:web:kem.example";
        let vms: Vec<String> = keys
            .iter()
            .enumerate()
            .map(|(i, (codec, key))| {
                let mk = encode_multikey(*codec, key);
                format!(
                    r#"{{"id":"{did}#k{i}","type":"Multikey","controller":"{did}","publicKeyMultibase":"{mk}"}}"#
                )
            })
            .collect();
        let refs: Vec<String> = (0..keys.len())
            .map(|i| format!(r#""{did}#k{i}""#))
            .collect();
        serde_json::from_str(&format!(
            r#"{{"id":"{did}","verificationMethod":[{}],"keyAgreement":[{}]}}"#,
            vms.join(","),
            refs.join(",")
        ))
        .expect("doc parses")
    }

    /// `key_agreement_doc` plus a TSP service, naming `named` if given.
    fn tsp_doc(keys: &[(u64, Vec<u8>)], named: Option<&str>) -> Document {
        let mut doc = serde_json::to_value(key_agreement_doc(keys)).unwrap();
        let mut service = serde_json::json!({
            "id": "did:web:kem.example#tsp",
            "type": TSP_SERVICE_TYPE,
            "serviceEndpoint": "https://kem.example/tsp",
        });
        if let Some(n) = named {
            service[TSP_ENCRYPTION_KEY_MEMBER] = serde_json::json!(n);
        }
        doc["service"] = serde_json::json!([service]);
        serde_json::from_value(doc).unwrap()
    }

    #[test]
    fn the_named_tsp_encryption_key_is_used() {
        let doc = tsp_doc(&[(X25519_PUB, vec![1; 32])], Some("#k0"));
        assert_eq!(
            tsp_encryption_key(&doc, false).unwrap(),
            Some(PublishedEncryptionKey::X25519 {
                id: "did:web:kem.example#k0".into(),
                key: [1; 32]
            })
        );
    }

    #[test]
    fn a_named_key_missing_from_key_agreement_is_an_error_not_a_fallback() {
        let doc = tsp_doc(&[(X25519_PUB, vec![1; 32])], Some("#nope"));
        assert!(matches!(
            tsp_encryption_key(&doc, false),
            Err(TspError::DidResolution(_))
        ));
    }

    #[test]
    fn no_tsp_key_is_none() {
        assert_eq!(
            tsp_encryption_key(&tsp_doc(&[], None), false).unwrap(),
            None
        );
    }

    mod signing_rule {
        use super::*;
        use crate::message::direct::SignatureScheme;
        use affinidi_did_common::posture::CryptoPosture::{Classical, Hybrid, Pq};

        #[test]
        fn ml_dsa_to_a_hybrid_or_pq_receiver_ed25519_to_a_classical_one() {
            assert_eq!(
                sender_signing_scheme(Hybrid, true, true).unwrap(),
                SignatureScheme::MlDsa65
            );
            assert_eq!(
                sender_signing_scheme(Pq, true, true).unwrap(),
                SignatureScheme::MlDsa65
            );
            assert_eq!(
                sender_signing_scheme(Classical, true, true).unwrap(),
                SignatureScheme::Ed25519
            );
        }

        #[test]
        fn a_classical_sender_signs_ed25519_except_to_pq() {
            assert_eq!(
                sender_signing_scheme(Hybrid, true, false).unwrap(),
                SignatureScheme::Ed25519
            );
            assert!(matches!(
                sender_signing_scheme(Pq, true, false),
                Err(TspError::PqRequired(_))
            ));
        }

        #[test]
        fn a_sender_without_ed25519_signs_ml_dsa_and_one_with_neither_is_an_error() {
            assert_eq!(
                sender_signing_scheme(Classical, false, true).unwrap(),
                SignatureScheme::MlDsa65
            );
            assert!(matches!(
                sender_signing_scheme(Classical, false, false),
                Err(TspError::Signing(_))
            ));
        }

        #[test]
        fn sender_signing_key_returns_the_chosen_key() {
            let ed = [1u8; 32];
            assert!(matches!(
                sender_signing_key(Classical, Some(&ed), None).unwrap(),
                crate::message::direct::SigningKey::Ed25519(_)
            ));
        }
    }

    #[test]
    fn vid_keys_reads_a_classical_document() {
        let vid = PrivateVid::generate("did:web:classical.example");
        let doc: Document = serde_json::from_str(&did_doc_json(
            "did:web:classical.example",
            &vid,
            Some("https://classical.example/tsp"),
        ))
        .unwrap();
        let keys = vid_keys("did:web:classical.example", &doc).unwrap();
        assert_eq!(keys.ed25519, Some(vid.verifying_key));
        assert!(matches!(
            keys.encryption_key,
            Some(PublishedEncryptionKey::X25519 { key, .. }) if key == vid.encryption_key
        ));
        assert_eq!(
            keys.posture,
            affinidi_did_common::posture::CryptoPosture::Classical
        );
        assert!(!keys.has_ml_dsa_65());
        assert_eq!(keys.endpoints.len(), 1);
    }

    #[test]
    fn require_pq_refuses_a_document_with_only_x25519() {
        // A stripped hybrid key leaves nothing to detect, so the caller's
        // requirement is what stops the downgrade (§21.4).
        let doc = tsp_doc(&[(X25519_PUB, vec![1; 32])], None);
        assert!(matches!(
            tsp_encryption_key(&doc, true),
            Err(TspError::PqRequired(_))
        ));
    }

    #[test]
    fn require_pq_refuses_a_named_x25519_key() {
        let doc = tsp_doc(&[(X25519_PUB, vec![1; 32])], Some("#k0"));
        assert!(matches!(
            tsp_encryption_key(&doc, true),
            Err(TspError::PqRequired(_))
        ));
    }

    #[cfg(feature = "pq")]
    mod pq_encryption_key {
        use super::*;

        fn hybrid() -> Vec<u8> {
            crate::crypto::hpke_pq::public_key_from_private(&[5; 32])
                .unwrap()
                .to_vec()
        }

        #[test]
        fn unnamed_prefers_the_first_hybrid_key_over_x25519() {
            let doc = tsp_doc(
                &[(X25519_PUB, vec![1; 32]), (MLKEM768_X25519_PUB, hybrid())],
                None,
            );
            assert!(matches!(
                tsp_encryption_key(&doc, false).unwrap(),
                Some(PublishedEncryptionKey::MlKem768X25519 { ref id, .. }) if id == "did:web:kem.example#k1"
            ));
        }

        #[test]
        fn a_named_x25519_key_wins_over_a_published_hybrid() {
            let doc = tsp_doc(
                &[(X25519_PUB, vec![1; 32]), (MLKEM768_X25519_PUB, hybrid())],
                Some("did:web:kem.example#k0"),
            );
            assert!(matches!(
                tsp_encryption_key(&doc, false).unwrap(),
                Some(PublishedEncryptionKey::X25519 { .. })
            ));
        }

        #[test]
        fn require_pq_takes_the_hybrid_key() {
            let doc = tsp_doc(
                &[(X25519_PUB, vec![1; 32]), (MLKEM768_X25519_PUB, hybrid())],
                None,
            );
            assert!(matches!(
                tsp_encryption_key(&doc, true).unwrap(),
                Some(PublishedEncryptionKey::MlKem768X25519 { .. })
            ));
        }

        #[test]
        fn a_malformed_hybrid_key_is_an_error_not_a_downgrade() {
            // §10.2: never fall back to the X25519 key the document also lists.
            let doc = tsp_doc(
                &[
                    (MLKEM768_X25519_PUB, vec![2; MLKEM768_X25519_PUB_LEN - 1]),
                    (X25519_PUB, vec![1; 32]),
                ],
                None,
            );
            assert!(matches!(
                tsp_encryption_key(&doc, false),
                Err(TspError::DidResolution(_))
            ));
        }
    }

    /// `tsp_doc` of an X25519 key and a second method whose key members are
    /// replaced by `member`.
    #[cfg(feature = "pq")]
    fn x25519_and(member: &str, value: serde_json::Value, named: Option<&str>) -> Document {
        let keys = [(X25519_PUB, vec![1; 32]), (X25519_PUB, vec![2; 32])];
        let mut doc = serde_json::to_value(tsp_doc(&keys, named)).unwrap();
        let vm = doc["verificationMethod"][1].as_object_mut().unwrap();
        vm.remove("publicKeyMultibase");
        vm.insert(member.to_string(), value);
        serde_json::from_value(doc).unwrap()
    }

    /// A key too damaged to read its type may have been the hybrid key.
    #[cfg(feature = "pq")]
    #[test]
    fn an_undecodable_multikey_is_an_error_not_a_downgrade() {
        let hybrid = encode_multikey(
            MLKEM768_X25519_PUB,
            &crate::crypto::hpke_pq::public_key_from_private(&[5; 32]).unwrap()[..],
        );
        // `0` is not in the base58 alphabet; `Q` is not a multibase prefix here.
        for damaged in [
            format!("{}0", &hybrid[..hybrid.len() - 1]),
            format!("Q{}", &hybrid[1..]),
            String::new(),
        ] {
            let doc = x25519_and("publicKeyMultibase", damaged.clone().into(), None);
            for require_pq in [false, true] {
                let err = tsp_encryption_key(&doc, require_pq).unwrap_err();
                assert!(matches!(err, TspError::DidResolution(_)), "got: {err}");
                assert!(err.to_string().contains("#k1"), "got: {err}");
            }
            // The receiver named its key, so the damaged one is not in play.
            let doc = x25519_and("publicKeyMultibase", damaged.into(), Some("#k0"));
            assert!(matches!(
                tsp_encryption_key(&doc, false).unwrap(),
                Some(PublishedEncryptionKey::X25519 { .. })
            ));
        }
    }

    /// A readable hybrid key is used whatever else is listed, and a method that
    /// cannot be a hybrid key does not stand in the way of X25519.
    #[cfg(feature = "pq")]
    #[test]
    fn a_method_that_cannot_be_the_hybrid_key_is_skipped() {
        let jwk = serde_json::json!({"kty": "OKP", "crv": "X448", "x": "AAAA"});
        for (member, value) in [("publicKeyJwk", jwk), ("publicKeyBase58", "2222".into())] {
            let doc = x25519_and(member, value, None);
            assert!(matches!(
                tsp_encryption_key(&doc, false).unwrap(),
                Some(PublishedEncryptionKey::X25519 { ref id, .. }) if id == "did:web:kem.example#k0"
            ));
        }

        let hybrid = crate::crypto::hpke_pq::public_key_from_private(&[5; 32])
            .unwrap()
            .to_vec();
        let keys = [(X25519_PUB, vec![1; 32]), (MLKEM768_X25519_PUB, hybrid)];
        let mut doc = serde_json::to_value(tsp_doc(&keys, None)).unwrap();
        doc["verificationMethod"][0]["publicKeyMultibase"] = "z0".into();
        let doc: Document = serde_json::from_value(doc).unwrap();
        assert!(matches!(
            tsp_encryption_key(&doc, false).unwrap(),
            Some(PublishedEncryptionKey::MlKem768X25519 { .. })
        ));
    }

    #[test]
    fn encryption_key_types_reads_x25519_and_the_hybrid() {
        use EncryptionKeyType::*;
        let x = (X25519_PUB, vec![1; 32]);
        let hybrid = (MLKEM768_X25519_PUB, vec![2; MLKEM768_X25519_PUB_LEN]);
        let types = |keys: &[(u64, Vec<u8>)]| encryption_key_types(&key_agreement_doc(keys));

        assert_eq!(types(std::slice::from_ref(&x)), [X25519]);
        assert_eq!(types(std::slice::from_ref(&hybrid)), [MlKem768X25519]);
        assert_eq!(
            types(&[hybrid.clone(), x.clone(), x.clone()]),
            [MlKem768X25519, X25519]
        );
        assert_eq!(types(&[]), []);
        // A DIDComm ML-KEM key is not a TSP key, nor is a truncated hybrid.
        assert_eq!(
            types(&[
                (affinidi_encoding::ML_KEM_768_PUB, vec![3; 1184]),
                (MLKEM768_X25519_PUB, vec![2; MLKEM768_X25519_PUB_LEN - 1]),
            ]),
            []
        );
    }

    /// About 1 MiB, with one long key listed as often as fits, or as many
    /// different long keys as fit.
    #[test]
    fn a_document_that_lists_too_many_keys_is_refused_at_once() {
        let did = "did:web:many.example";
        let key = "z".to_string() + &"2".repeat(affinidi_encoding::MAX_MULTIKEY_LEN - 1);
        for (methods, times) in [(1, 10_000), (125, 1)] {
            let vm = |i| {
                serde_json::json!({"id": format!("{did}#k{i}"), "type": "Multikey",
                                   "controller": did, "publicKeyMultibase": key})
            };
            let list: Vec<_> = (0..methods * times)
                .map(|i| format!("{did}#k{}", i % methods))
                .collect();
            let doc: Document = serde_json::from_value(serde_json::json!({
                "id": did, "cryptoPosture": "pq",
                "verificationMethod": (0..methods).map(vm).collect::<Vec<_>>(),
                "authentication": list, "keyAgreement": list, "assertionMethod": list,
            }))
            .unwrap();
            let start = std::time::Instant::now();
            let refused = |e: TspError| assert!(e.to_string().contains("limit of"), "{e}");
            refused(extract_vid(did, &doc).unwrap_err());
            refused(vid_keys(did, &doc).unwrap_err());
            refused(tsp_encryption_key(&doc, false).unwrap_err());
            assert!(encryption_key_types(&doc).is_empty());
            let took = start.elapsed();
            assert!(took < std::time::Duration::from_secs(10), "{took:?}");
        }
    }

    /// The most work a document within the limits asks for: 8 keys as long as
    /// the decoder takes and 56 others in each list, all different, and none
    /// that ends the search.
    #[test]
    fn the_largest_document_allowed_is_read_fast() {
        let did = "did:web:large.example";
        let mut methods = Vec::new();
        let mut lists = Vec::new();
        for list in 0..3u8 {
            let mut entries = Vec::new();
            for i in 0..64u8 {
                let key = if i < 8 {
                    "z".to_string() + &"z".repeat(affinidi_encoding::MAX_MULTIKEY_LEN - 1)
                } else {
                    encode_multikey(affinidi_encoding::P521_PUB, &[i; 67])
                };
                let id = format!("{did}#{list}-{i}");
                methods.push(serde_json::json!({"id": id, "type": "Multikey",
                    "controller": did, "publicKeyMultibase": key}));
                entries.push(id);
            }
            lists.push(entries);
        }
        let doc: Document = serde_json::from_value(serde_json::json!({
            "id": did, "verificationMethod": methods, "authentication": lists[0],
            "assertionMethod": lists[1], "keyAgreement": lists[2],
        }))
        .unwrap();
        let time = |name: &str, read: &dyn Fn()| {
            let began = std::time::Instant::now();
            read();
            let took = began.elapsed();
            println!("allowed: {name} {took:?}");
            assert!(
                took < std::time::Duration::from_secs(10),
                "{name}: {took:?}"
            );
        };
        time("check", &|| doc.check_key_limits().unwrap());
        time("extract_vid", &|| assert!(extract_vid(did, &doc).is_err()));
        time("vid_keys", &|| drop(vid_keys(did, &doc)));
        time("tsp_encryption_key", &|| {
            drop(tsp_encryption_key(&doc, false))
        });
        time("crypto_posture", &|| {
            affinidi_did_common::posture::crypto_posture(&doc);
        });
    }

    #[test]
    fn extract_vid_reads_keys_and_endpoint() {
        let did = "did:web:alice.example";
        let vid = PrivateVid::generate(did);
        let doc: Document =
            serde_json::from_str(&did_doc_json(did, &vid, Some("https://mediator.example/")))
                .expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert_eq!(resolved.id, did);
        assert_eq!(resolved.signing_key, vid.verifying_key);
        assert_eq!(resolved.encryption_key, vid.encryption_key);
        assert_eq!(resolved.endpoints.len(), 1);
        assert_eq!(resolved.endpoints[0].as_str(), "https://mediator.example/");
    }

    #[test]
    fn extract_vid_without_tsp_service_has_no_endpoints() {
        let did = "did:web:bob.example";
        let vid = PrivateVid::generate(did);
        let doc: Document =
            serde_json::from_str(&did_doc_json(did, &vid, None)).expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");
        assert!(resolved.endpoints.is_empty());
        assert_eq!(resolved.signing_key, vid.verifying_key);
    }

    /// The production shape this split exists for: a persona document whose
    /// `#tsp` service names its **mediator by DID**, not a URL. `did:` parses as
    /// a URL (scheme `did`, cannot-be-a-base), so before the scheme test this
    /// landed in `endpoints` and was handed to the HTTP client verbatim.
    #[test]
    fn a_did_valued_tsp_endpoint_is_a_mediator_not_an_endpoint() {
        let did = "did:web:persona.example";
        let mediator = "did:webvh:QmbHZC8JUpUD1XrdEcNiAPTxke4WpDyBPjjigPpEwYZiq5:dids.firstperson.dev:firstperson-mediator";
        let vid = PrivateVid::generate(did);
        let doc: Document =
            serde_json::from_str(&did_doc_json(did, &vid, Some(mediator))).expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert!(
            resolved.endpoints.is_empty(),
            "a DID is not a transport URL and must not appear as one"
        );
        assert_eq!(resolved.mediators, vec![mediator.to_string()]);
        assert!(
            resolved.advertises_tsp(),
            "a mediated VID still advertises TSP — dropping the DID silently would read as 'no TSP'"
        );
    }

    /// A document may publish both; each lands in its own bucket, in document
    /// order.
    #[test]
    fn urls_and_mediator_dids_are_split_not_merged() {
        let did = "did:web:both.example";
        let vid = PrivateVid::generate(did);
        let doc: Document = serde_json::from_str(&did_doc_json_multi(
            did,
            &vid,
            &["did:web:mediator.example", "https://direct.example/v1"],
        ))
        .expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert_eq!(
            resolved
                .endpoints
                .iter()
                .map(Url::as_str)
                .collect::<Vec<_>>(),
            vec!["https://direct.example/v1"]
        );
        assert_eq!(
            resolved.mediators,
            vec!["did:web:mediator.example".to_string()]
        );
    }

    /// Neither a DID nor an HTTP-family URL: no delivery rule, so it is dropped
    /// rather than passed on as an endpoint the transport would choke on.
    #[test]
    fn a_non_http_non_did_endpoint_is_dropped() {
        let did = "did:web:odd.example";
        let vid = PrivateVid::generate(did);
        let doc: Document =
            serde_json::from_str(&did_doc_json(did, &vid, Some("mailto:ops@odd.example")))
                .expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert!(resolved.endpoints.is_empty());
        assert!(resolved.mediators.is_empty());
        assert!(!resolved.advertises_tsp());
    }

    /// `ws://` is admitted alongside `http(s)://` — the mediator's own DID
    /// document advertises a WebSocket transport next to its HTTP one.
    #[test]
    fn websocket_endpoints_are_transport_urls() {
        let did = "did:web:ws.example";
        let vid = PrivateVid::generate(did);
        let doc: Document = serde_json::from_str(&did_doc_json(
            did,
            &vid,
            Some("wss://ws.example/mediator/v1/ws"),
        ))
        .expect("doc parses");

        let resolved = extract_vid(did, &doc).expect("extracts");

        assert_eq!(resolved.endpoints.len(), 1);
        assert!(resolved.mediators.is_empty());
    }

    #[test]
    fn extract_vid_errors_without_key_agreement() {
        let did = "did:web:carol.example";
        let vid = PrivateVid::generate(did);
        let ed = encode_multikey(ED25519_PUB, &vid.verifying_key);
        // Only an authentication key, no keyAgreement.
        let json = format!(
            r#"{{"id":"{did}",
                 "verificationMethod":[{{"id":"{did}#key-1","type":"Multikey","controller":"{did}","publicKeyMultibase":"{ed}"}}],
                 "authentication":["{did}#key-1"]}}"#
        );
        let doc: Document = serde_json::from_str(&json).expect("doc parses");
        assert!(matches!(
            extract_vid(did, &doc),
            Err(TspError::DidResolution(_))
        ));
    }

    #[test]
    fn cache_serves_sync_resolve_after_async() {
        // Pure cache behaviour without a live DIDCacheClient: insert directly.
        let did = "did:web:dave.example";
        let vid = PrivateVid::generate(did).to_resolved();
        let cache: RwLock<HashMap<String, ResolvedVid>> = RwLock::new(HashMap::new());
        cache.write().unwrap().insert(did.to_string(), vid.clone());

        // Mirrors the VidResolver::resolve cache read.
        let got = cache.read().unwrap().get(did).cloned();
        assert_eq!(got.unwrap().id, did);
    }

    /// End-to-end against a real `DIDCacheClient`, resolving a `did:key`
    /// (resolved locally, no network) to exercise the async path and the real
    /// `Document` decode. `did:key` carries the Ed25519 key in `authentication`
    /// and derives the X25519 `keyAgreement` key from it.
    #[tokio::test]
    async fn resolve_did_key_end_to_end() {
        use affinidi_did_resolver_cache_sdk::DIDCacheClient;
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;

        let vid = PrivateVid::generate("placeholder");
        let did = format!(
            "did:key:{}",
            encode_multikey(ED25519_PUB, &vid.verifying_key)
        );

        let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("client builds");
        let resolver = DidVidResolver::new(client);

        let resolved = resolver.resolve_did(&did).await.expect("resolves did:key");
        assert_eq!(resolved.signing_key, vid.verifying_key);
        // did:key has no TSP service entry.
        assert!(resolved.endpoints.is_empty());

        // The synchronous trait now serves the cached result.
        assert!(VidResolver::resolve(&resolver, &did).is_ok());
    }

    /// A `refresh` racing an in-flight `resolve_did` never leaves the evicted
    /// key state cached: whenever `did` is marked evicted, nothing is cached
    /// for it (code-scanning #585).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn refresh_during_resolve_never_recaches_the_evicted_state() {
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
        use std::sync::Arc;

        let vid = PrivateVid::generate("placeholder");
        let did = format!(
            "did:key:{}",
            encode_multikey(ED25519_PUB, &vid.verifying_key)
        );
        let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("client builds");
        let resolver = Arc::new(DidVidResolver::new(client));

        for _ in 0..200 {
            resolver.invalidate(&did);
            let task = {
                let (resolver, did) = (resolver.clone(), did.clone());
                tokio::spawn(async move { resolver.resolve_did(&did).await })
            };
            tokio::task::yield_now().await;
            let _ = VidResolver::refresh(resolver.as_ref(), &did);
            task.await.expect("joins").expect("resolves");

            let cached = resolver.cache.read().unwrap().contains_key(&did);
            let evicted = resolver.evicted.read().unwrap().contains(&did);
            assert!(
                !(cached && evicted),
                "an evicted key state was cached again"
            );
        }
    }

    /// The ML-DSA-65 key resolution, against the specification's `pq_alice`
    /// (Appendix A) so that a key read from a document verifies a real
    /// ML-DSA-65 signature.
    #[cfg(feature = "pq")]
    mod ml_dsa_65 {
        use super::*;

        fn ml_dsa_65_key(
            did: &str,
            keys: &DocumentKeys<'_>,
        ) -> Result<Option<MlDsa65VerifyingKey>, TspError> {
            Ok(ml_dsa_65_keys_of(did, keys)?.into_iter().next())
        }
        use crate::crypto::ml_dsa::{self, PK_LEN, SK_LEN};
        use affinidi_encoding::{ML_DSA_44_PUB, ML_DSA_65_PUB, ML_DSA_87_PUB};

        /// `pq_alice`'s expanded ML-DSA-65 signing key and verifying key.
        fn pq_alice() -> (Box<[u8; SK_LEN]>, Box<[u8; PK_LEN]>) {
            let raw = include_str!("../../tests/vectors/rev3.json");
            let json: serde_json::Value = serde_json::from_str(raw).expect("fixture parses");
            let field = |name: &str| -> Vec<u8> {
                b64url(
                    json["identifiers"]["pq_alice"][name]
                        .as_str()
                        .expect("field present"),
                )
            };
            (
                field("skS").into_boxed_slice().try_into().expect("4032"),
                field("pkS").into_boxed_slice().try_into().expect("1952"),
            )
        }

        fn b64url(s: &str) -> Vec<u8> {
            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
            for ch in s.bytes() {
                let v = ALPHABET.iter().position(|c| *c == ch).expect("base64url");
                acc = (acc << 6) | v as u32;
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    out.push((acc >> bits) as u8);
                }
            }
            out
        }

        /// A document whose `authentication` lists the Ed25519 key of `vid`
        /// and then each `(codec, key)` in `extra`, as Multikeys.
        fn doc_with(did: &str, vid: &PrivateVid, extra: &[(u64, &[u8])]) -> Document {
            let ed = encode_multikey(ED25519_PUB, &vid.verifying_key);
            let x = encode_multikey(X25519_PUB, &vid.encryption_key);
            let mut vms = vec![
                format!(
                    r#"{{"id":"{did}#ed","type":"Multikey","controller":"{did}","publicKeyMultibase":"{ed}"}}"#
                ),
                format!(
                    r#"{{"id":"{did}#x","type":"Multikey","controller":"{did}","publicKeyMultibase":"{x}"}}"#
                ),
            ];
            let mut auth = vec![format!(r#""{did}#ed""#)];
            for (i, (codec, key)) in extra.iter().enumerate() {
                let mk = encode_multikey(*codec, key);
                vms.push(format!(
                    r#"{{"id":"{did}#pq-{i}","type":"Multikey","controller":"{did}","publicKeyMultibase":"{mk}"}}"#
                ));
                auth.push(format!(r#""{did}#pq-{i}""#));
            }
            serde_json::from_str(&format!(
                r#"{{"id":"{did}","verificationMethod":[{}],"authentication":[{}],"keyAgreement":["{did}#x"]}}"#,
                vms.join(","),
                auth.join(",")
            ))
            .expect("doc parses")
        }

        /// A document publishing Ed25519 and ML-DSA-65 keys yields both: the
        /// ResolvedVid is unchanged and the ML-DSA-65 key is the published one.
        #[test]
        fn a_published_ml_dsa_65_key_is_read() {
            let did = "did:web:pq.example";
            let vid = PrivateVid::generate(did);
            let (_, pk) = pq_alice();
            let doc = doc_with(did, &vid, &[(ML_DSA_65_PUB, pk.as_slice())]);

            assert_eq!(
                extract_vid(did, &doc).unwrap().signing_key,
                vid.verifying_key
            );
            assert_eq!(
                ml_dsa_65_key(did, &DocumentKeys::new(&doc).unwrap()).unwrap(),
                Some(pk)
            );
        }

        /// ML-DSA-44 and ML-DSA-87 are not bound by TSP: such a key is never
        /// returned, and does not stand in the way of an ML-DSA-65 key after it.
        #[test]
        fn ml_dsa_44_and_87_keys_are_never_tsp_signing_keys() {
            let did = "did:web:other-sets.example";
            let vid = PrivateVid::generate(did);
            let k44 = [4u8; 1312];
            let k87 = [8u8; 2592];
            let doc = doc_with(
                did,
                &vid,
                &[(ML_DSA_44_PUB, k44.as_slice()), (ML_DSA_87_PUB, &k87)],
            );
            assert_eq!(
                ml_dsa_65_key(did, &DocumentKeys::new(&doc).unwrap()).unwrap(),
                None
            );
            // The classical VID still resolves.
            assert!(extract_vid(did, &doc).is_ok());

            let (_, pk) = pq_alice();
            let doc = doc_with(
                did,
                &vid,
                &[
                    (ML_DSA_44_PUB, k44.as_slice()),
                    (ML_DSA_87_PUB, &k87),
                    (ML_DSA_65_PUB, pk.as_slice()),
                ],
            );
            assert_eq!(
                ml_dsa_65_key(did, &DocumentKeys::new(&doc).unwrap()).unwrap(),
                Some(pk)
            );
        }

        /// An ML-DSA-65 key of the wrong length is refused, not skipped.
        #[test]
        fn a_wrong_length_ml_dsa_65_key_is_refused() {
            let did = "did:web:short.example";
            let vid = PrivateVid::generate(did);
            for len in [PK_LEN - 1, PK_LEN + 1, 1312, 2592] {
                let key = vec![6u8; len];
                let doc = doc_with(did, &vid, &[(ML_DSA_65_PUB, &key)]);
                let err = ml_dsa_65_key(did, &DocumentKeys::new(&doc).unwrap())
                    .expect_err("wrong length");
                assert!(err.to_string().contains("ML-DSA-65"), "{err}");
            }
        }

        /// A document with no ML-DSA key, or one only under `keyAgreement`,
        /// has no ML-DSA-65 signing key.
        #[test]
        fn a_classical_document_has_no_ml_dsa_65_key() {
            let did = "did:web:classical.example";
            let vid = PrivateVid::generate(did);
            let doc: Document =
                serde_json::from_str(&did_doc_json(did, &vid, None)).expect("doc parses");
            assert_eq!(
                ml_dsa_65_key(did, &DocumentKeys::new(&doc).unwrap()).unwrap(),
                None
            );

            let (_, pk) = pq_alice();
            let mk = encode_multikey(ML_DSA_65_PUB, pk.as_slice());
            let ed = encode_multikey(ED25519_PUB, &vid.verifying_key);
            let doc: Document = serde_json::from_str(&format!(
                r#"{{"id":"{did}",
                     "verificationMethod":[
                       {{"id":"{did}#ed","type":"Multikey","controller":"{did}","publicKeyMultibase":"{ed}"}},
                       {{"id":"{did}#pq","type":"Multikey","controller":"{did}","publicKeyMultibase":"{mk}"}}],
                     "authentication":["{did}#ed"],
                     "keyAgreement":["{did}#pq"]}}"#
            ))
            .expect("doc parses");
            assert_eq!(
                ml_dsa_65_key(did, &DocumentKeys::new(&doc).unwrap()).unwrap(),
                None
            );
        }

        /// An ML-DSA-65 key published as an RFC 9964 AKP `publicKeyJwk` is
        /// read like a Multikey one.
        #[test]
        fn an_akp_public_key_jwk_is_read() {
            let did = "did:web:jwk.example";
            let vid = PrivateVid::generate(did);
            let (_, pk) = pq_alice();
            let ed = encode_multikey(ED25519_PUB, &vid.verifying_key);
            let x = encode_multikey(X25519_PUB, &vid.encryption_key);
            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut b64 = String::new();
            for chunk in pk.chunks(3) {
                let n = chunk
                    .iter()
                    .enumerate()
                    .fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
                for i in 0..=chunk.len() {
                    b64.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
                }
            }
            let doc: Document = serde_json::from_str(&format!(
                r#"{{"id":"{did}",
                     "verificationMethod":[
                       {{"id":"{did}#ed","type":"Multikey","controller":"{did}","publicKeyMultibase":"{ed}"}},
                       {{"id":"{did}#x","type":"Multikey","controller":"{did}","publicKeyMultibase":"{x}"}},
                       {{"id":"{did}#pq","type":"JsonWebKey","controller":"{did}",
                         "publicKeyJwk":{{"kty":"AKP","alg":"ML-DSA-65","pub":"{b64}"}}}}],
                     "authentication":["{did}#ed","{did}#pq"],
                     "keyAgreement":["{did}#x"]}}"#
            ))
            .expect("doc parses");
            assert_eq!(
                ml_dsa_65_key(did, &DocumentKeys::new(&doc).unwrap()).unwrap(),
                Some(pk)
            );
        }

        /// A `pq` VID: ML-DSA-65 and the hybrid KEM only, no Ed25519 and no
        /// X25519. `ResolvedVid` cannot hold it; `vid_keys` can, and a sender
        /// signs to it with ML-DSA-65 and seals to the hybrid.
        #[test]
        fn vid_keys_reads_a_pq_only_document() {
            let did = "did:web:pq-only.example";
            let (_, pk) = pq_alice();
            let mk = encode_multikey(ML_DSA_65_PUB, pk.as_slice());
            let hybrid = crate::crypto::hpke_pq::public_key_from_private(&[5; 32]).unwrap();
            let kem = encode_multikey(MLKEM768_X25519_PUB, hybrid.as_slice());
            let doc: Document = serde_json::from_str(&format!(
                r#"{{"id":"{did}",
                     "verificationMethod":[
                       {{"id":"{did}#sig","type":"Multikey","controller":"{did}","publicKeyMultibase":"{mk}"}},
                       {{"id":"{did}#tsp-kem-0","type":"Multikey","controller":"{did}","publicKeyMultibase":"{kem}"}}],
                     "authentication":["{did}#sig"],
                     "keyAgreement":["{did}#tsp-kem-0"],
                     "service":[{{"id":"{did}#tsp","type":"TSPTransport","serviceEndpoint":"https://pq-only.example/tsp"}}]}}"#
            ))
            .expect("doc parses");

            assert!(
                extract_vid(did, &doc).is_err(),
                "ResolvedVid still needs Ed25519"
            );
            let keys = vid_keys(did, &doc).expect("vid_keys holds a pq-only VID");
            assert_eq!(keys.ed25519, None);
            assert_eq!(keys.ml_dsa_65.as_deref(), Some(&*pk));
            assert!(matches!(
                keys.encryption_key,
                Some(PublishedEncryptionKey::MlKem768X25519 { ref id, .. }) if id == "did:web:pq-only.example#tsp-kem-0"
            ));
            assert!(
                keys.verifying_key(crate::message::direct::SignatureScheme::Ed25519)
                    .is_none()
            );
            assert!(matches!(
                keys.verifying_key(crate::message::direct::SignatureScheme::MlDsa65),
                Some(crate::message::direct::VerifyingKey::MlDsa65(_))
            ));
            assert_eq!(keys.endpoints.len(), 1);
            assert!(keys.encryption_key.as_ref().unwrap().is_post_quantum());
        }

        /// A document with an ML-DSA-65 key and no Ed25519 one cannot be a
        /// `ResolvedVid` yet, and the error says why.
        #[test]
        fn an_ml_dsa_65_only_document_is_refused_with_the_reason() {
            let did = "did:web:pq-only.example";
            let (_, pk) = pq_alice();
            let mk = encode_multikey(ML_DSA_65_PUB, pk.as_slice());
            let x = encode_multikey(X25519_PUB, &[9u8; 32]);
            let doc: Document = serde_json::from_str(&format!(
                r#"{{"id":"{did}",
                     "verificationMethod":[
                       {{"id":"{did}#pq","type":"Multikey","controller":"{did}","publicKeyMultibase":"{mk}"}},
                       {{"id":"{did}#x","type":"Multikey","controller":"{did}","publicKeyMultibase":"{x}"}}],
                     "authentication":["{did}#pq"],
                     "keyAgreement":["{did}#x"]}}"#
            ))
            .expect("doc parses");
            let err = extract_vid(did, &doc).expect_err("needs Ed25519");
            assert!(err.to_string().contains("ML-DSA-65"), "{err}");
        }

        /// End to end through a real `DIDCacheClient` holding a document that
        /// publishes Ed25519 and ML-DSA-65 authentication keys: the resolver
        /// serves the ML-DSA-65 key, and that key verifies `pq_alice`'s
        /// signature. Eviction drops the key with the rest of the key state.
        #[tokio::test]
        async fn resolve_did_serves_the_ml_dsa_65_key_end_to_end() {
            use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;

            let did = "did:web:pq-agent.example".to_string();
            let vid = PrivateVid::generate(&did);
            let (sk, pk) = pq_alice();
            let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .expect("client builds");
            client
                .add_did_document(
                    &did,
                    doc_with(&did, &vid, &[(ML_DSA_65_PUB, pk.as_slice())]),
                )
                .await;
            let resolver = DidVidResolver::new(client);

            assert!(matches!(
                resolver.ml_dsa_65_signing_key(&did),
                Err(TspError::VidNotFound(_))
            ));
            let resolved = resolver.resolve_did(&did).await.expect("resolves");
            assert_eq!(resolved.signing_key, vid.verifying_key);

            let key = resolver
                .ml_dsa_65_signing_key(&did)
                .expect("resolved")
                .expect("published");
            assert_eq!(key, pk);
            let signature = ml_dsa::sign(b"hello world", &sk).expect("sign");
            ml_dsa::verify(b"hello world", &signature, &key).expect("the resolved key verifies");

            resolver.invalidate(&did);
            assert!(matches!(
                resolver.ml_dsa_65_signing_key(&did),
                Err(TspError::VidNotFound(_))
            ));
            resolver.resolve_did(&did).await.expect("resolves again");
            assert!(VidResolver::refresh(&resolver, &did).is_err());
            assert!(matches!(
                resolver.ml_dsa_65_signing_key(&did),
                Err(TspError::VidNotFound(_))
            ));
        }
    }
}
