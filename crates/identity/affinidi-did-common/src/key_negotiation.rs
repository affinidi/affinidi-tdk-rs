//! Sender/recipient key-agreement negotiation for DIDComm encryption.
//!
//! Packing an authcrypt (ECDH-1PU) message requires the sender and the
//! recipient to share an elliptic curve. A DID document may advertise
//! several `keyAgreement` keys on different curves, so picking a working
//! pair is a small negotiation rather than a blind `first()`.
//!
//! This module is the single home for that logic — both the
//! DID-authentication layer and the messaging SDK delegate here, mapping
//! the neutral [`KeyNegotiationError`] into their own error type at the
//! call site. It lives in `affinidi-did-common` because that crate already
//! owns [`Document`] decoding and already depends on `affinidi-crypto`; no
//! new dependency edge is introduced, and the crypto crate stays free of
//! DID types.
//!
//! Sender *secret* resolution is deliberately **not** done here — it needs
//! the async secrets resolver, which would drag another dependency into
//! this crate. Call sites resolve their sender secrets, hand us the set of
//! curves they can actually use, and we choose the best recipient pairing.

use affinidi_crypto::jose::key_agreement::{Curve, PublicKeyAgreement};

use crate::{
    Document, DocumentExt,
    key_limits::{DecodedKey, DocumentKeys},
    verification_method::{VerificationMethod, VerificationRelationship},
};

/// Default curve preference, most-preferred first.
///
/// `X25519 > P-256 > P-384 > P-521 > secp256k1`: modern/safe curves first,
/// then the NIST P-curves in ascending size, with secp256k1 last (least
/// preferred for general DIDComm use). When several pairings are possible,
/// the earliest curve in the *active* preference list that both sides offer
/// wins. This is the policy used when a caller does not override it; pass a
/// custom `&[Curve]` to [`negotiate_authcrypt`] / [`select_anoncrypt_key`] to
/// force a different order at runtime (e.g. a FIPS deployment that wants
/// P-256 first). Both the authcrypt and anoncrypt paths consult the same
/// ordering, so signed and anonymous encryption never diverge in which curve
/// they choose.
pub const DEFAULT_CURVE_PREFERENCE: [Curve; 5] = [
    Curve::X25519,
    Curve::P256,
    Curve::P384,
    Curve::P521,
    Curve::K256,
];

/// Errors from key-agreement resolution and negotiation.
///
/// Neutral by design: each call site maps these into its own error type so
/// the message context (`DIDAuthError` / `ATMError`) stays at the boundary.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyNegotiationError {
    /// No verification method matched the given key id.
    #[error("verification method not found: {0}")]
    NotFound(String),

    /// The verification material decoded, but its multicodec is not a
    /// supported key-agreement curve (e.g. an Ed25519 signing key listed
    /// under `keyAgreement`).
    #[error("unsupported multicodec for key agreement: 0x{0:x}")]
    UnsupportedCodec(u64),

    /// The verification material could not be decoded at all.
    #[error("invalid verification material: {0}")]
    InvalidMaterial(String),

    /// The decoded bytes were not a valid public key for the curve.
    #[error("invalid key bytes: {0}")]
    InvalidKeyBytes(String),

    /// Sender and recipient share no common key-agreement curve. Names the
    /// curve set each side actually offered, to aid mediator interop
    /// debugging.
    #[error(
        "no common key-agreement curve: sender offers {sender:?}, recipient offers {recipient:?}"
    )]
    NoCommonCurve {
        /// Curves the sender can use (has a usable secret for).
        sender: Vec<Curve>,
        /// Curves the recipient advertises a usable key-agreement key on.
        recipient: Vec<Curve>,
    },

    /// The recipient advertised key-agreement keys, but none resolved to a
    /// supported curve (anoncrypt). Lists the key ids that were tried.
    #[error("recipient has no usable key-agreement key (tried: {0:?})")]
    NoUsableRecipientKey(Vec<String>),
}

/// A chosen authcrypt pairing on a shared curve.
#[derive(Debug)]
pub struct AuthcryptMatch<'a> {
    /// The negotiated curve (the caller selects its sender key on this curve).
    pub curve: Curve,
    /// The recipient key-agreement key id to encrypt to.
    pub recipient_kid: &'a str,
    /// The recipient public key.
    pub recipient_pub: PublicKeyAgreement,
}

/// Resolve a single `keyAgreement` verification method into a
/// [`PublicKeyAgreement`].
///
/// Checks embedded verification methods first, then the document's
/// top-level `verificationMethod` set, and decodes the material through the
/// shared [`VerificationMethod::decode_public_key`] parser so JWK and
/// multibase do not drift between call sites.
///
/// [`VerificationMethod::decode_public_key`]: crate::verification_method::VerificationMethod::decode_public_key
pub fn resolve_public_key_agreement(
    doc: &Document,
    kid: &str,
) -> Result<PublicKeyAgreement, KeyNegotiationError> {
    let vm =
        key_agreement_vm(doc, kid).ok_or_else(|| KeyNegotiationError::NotFound(kid.to_string()))?;
    let key = vm
        .decode_public_key()
        .map_err(|e| KeyNegotiationError::InvalidMaterial(e.to_string()))?;
    public_key_agreement(&key)
}

fn public_key_agreement(
    (codec, key_bytes): &DecodedKey,
) -> Result<PublicKeyAgreement, KeyNegotiationError> {
    let curve = match *codec {
        affinidi_encoding::X25519_PUB => Curve::X25519,
        affinidi_encoding::P256_PUB => Curve::P256,
        affinidi_encoding::SECP256K1_PUB => Curve::K256,
        affinidi_encoding::P384_PUB => Curve::P384,
        affinidi_encoding::P521_PUB => Curve::P521,
        other => return Err(KeyNegotiationError::UnsupportedCodec(other)),
    };

    PublicKeyAgreement::from_raw_bytes(curve, key_bytes)
        .map_err(|e| KeyNegotiationError::InvalidKeyBytes(e.to_string()))
}

/// Resolve the recipient's advertised key-agreement keys, preserving
/// document order and skipping entries that do not resolve to a supported
/// curve (undecodable codecs, unsupported curves, bad key bytes). A document
/// over the limits of [`crate::key_limits`] is refused.
fn resolve_recipient_keys<'a>(
    doc: &Document,
    recipient_ka_kids: &[&'a str],
) -> Result<Vec<(&'a str, PublicKeyAgreement)>, KeyNegotiationError> {
    let keys = document_keys(doc)?;
    Ok(recipient_ka_kids
        .iter()
        .copied()
        .filter_map(|kid| {
            let key = keys.key(key_agreement_vm(doc, kid)?)?;
            Some((kid, public_key_agreement(&key).ok()?))
        })
        .collect())
}

fn document_keys(doc: &Document) -> Result<DocumentKeys<'_>, KeyNegotiationError> {
    DocumentKeys::new(doc).map_err(|e| KeyNegotiationError::InvalidMaterial(e.to_string()))
}

/// Negotiate the best authcrypt pairing from the cross-product of the
/// sender's usable curves and the recipient's usable key-agreement keys.
///
/// `sender_curves` is the set of curves the sender has a usable secret for
/// (order is irrelevant — selection follows `preference`). `preference` is
/// the active curve-preference policy, most-preferred first; pass
/// [`DEFAULT_CURVE_PREFERENCE`] for the standard policy or a custom slice to
/// force a different order. The earliest curve in `preference` that both
/// sides offer is chosen, and the first recipient key on that curve (in
/// document order) is returned.
///
/// Returns [`KeyNegotiationError::NoCommonCurve`] (naming both offered sets)
/// when no shared curve exists, and [`KeyNegotiationError::InvalidMaterial`]
/// for a document that lists more keys than [`crate::key_limits`] allows.
pub fn negotiate_authcrypt<'a>(
    sender_curves: &[Curve],
    doc: &Document,
    recipient_ka_kids: &[&'a str],
    preference: &[Curve],
) -> Result<AuthcryptMatch<'a>, KeyNegotiationError> {
    let recipient = resolve_recipient_keys(doc, recipient_ka_kids)?;

    for &curve in preference {
        if sender_curves.contains(&curve)
            && let Some((kid, pk)) = recipient.iter().find(|(_, pk)| pk.curve() == curve)
        {
            return Ok(AuthcryptMatch {
                curve,
                recipient_kid: kid,
                recipient_pub: pk.clone(),
            });
        }
    }

    Err(KeyNegotiationError::NoCommonCurve {
        sender: dedup_preserve_order(sender_curves.iter().copied()),
        recipient: dedup_preserve_order(recipient.iter().map(|(_, pk)| pk.curve())),
    })
}

/// Select an anoncrypt recipient key using the **same** curve-preference
/// selection as [`negotiate_authcrypt`] — there is simply no sender side to
/// intersect with. The recipient's most-preferred usable curve (per
/// `preference`) wins, and the first key on it (document order) is returned.
/// Keeping the two paths identical avoids a surprising divergence between
/// signed and anonymous encryption over which curve gets used.
pub fn select_anoncrypt_key<'a>(
    doc: &Document,
    recipient_ka_kids: &[&'a str],
    preference: &[Curve],
) -> Result<(&'a str, PublicKeyAgreement), KeyNegotiationError> {
    let recipient = resolve_recipient_keys(doc, recipient_ka_kids)?;

    for &curve in preference {
        if let Some((kid, pk)) = recipient.iter().find(|(_, pk)| pk.curve() == curve) {
            return Ok((kid, pk.clone()));
        }
    }
    Err(KeyNegotiationError::NoUsableRecipientKey(
        recipient_ka_kids.iter().map(|k| k.to_string()).collect(),
    ))
}

/// The `accept` profile a `DIDCommMessaging` service lists to say its
/// endpoint opens hybrid post-quantum envelopes (an Affinidi extension to
/// DIDComm v2.1).
#[cfg(feature = "post-quantum")]
pub const PQ_HYBRID_PROFILE: &str = "didcomm/v2;env=pq-hybrid";

/// The `accept` profile a `DIDCommMessaging` service lists to say its
/// endpoint opens `HPKE-10-KE` envelopes (`draft-ietf-jose-hpke-pq`).
///
/// Proposed, not yet agreed: the string may change before it is standardised.
#[cfg(feature = "post-quantum")]
pub const PQ_HPKE_PROFILE: &str = "didcomm/v2;env=pq-hpke";

/// Whether any `DIDCommMessaging` service in `doc` lists
/// [`PQ_HYBRID_PROFILE`] in its `accept` list.
///
/// Reads `accept` from the endpoint object (DIDComm v2.1:
/// `serviceEndpoint: { uri, accept }`, or an array of those) and from the
/// service itself (the older DIDComm v2.0 / `did:peer` placement).
#[cfg(feature = "post-quantum")]
pub fn advertises_pq_hybrid(doc: &Document) -> bool {
    advertises_profile(doc, PQ_HYBRID_PROFILE)
}

/// Whether any `DIDCommMessaging` service in `doc` lists [`PQ_HPKE_PROFILE`]
/// in its `accept` list (placement as for [`advertises_pq_hybrid`]).
#[cfg(feature = "post-quantum")]
pub fn advertises_pq_hpke(doc: &Document) -> bool {
    advertises_profile(doc, PQ_HPKE_PROFILE)
}

#[cfg(feature = "post-quantum")]
fn advertises_profile(doc: &Document, profile: &str) -> bool {
    use serde_json::Value;

    fn lists_profile(v: Option<&Value>, profile: &str) -> bool {
        v.and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|e| e.as_str() == Some(profile)))
    }

    doc.service
        .iter()
        .filter(|s| s.type_.iter().any(|t| t == "DIDCommMessaging"))
        .any(|s| {
            if lists_profile(s.property_set.get("accept"), profile) {
                return true;
            }
            match &s.service_endpoint {
                crate::service::Endpoint::Map(Value::Object(o)) => {
                    lists_profile(o.get("accept"), profile)
                }
                crate::service::Endpoint::Map(Value::Array(items)) => items
                    .iter()
                    .any(|item| lists_profile(item.get("accept"), profile)),
                _ => false,
            }
        })
}

/// The first `keyAgreement` key in `recipient_ka_kids` (document order) that
/// is an ML-KEM-768 public key, with the key decoded and validated.
///
/// Keys that fail to decode or validate are skipped, as undecodable classical
/// keys are in [`select_anoncrypt_key`]. [`select_ml_kem_key`] does the same
/// for any parameter set.
#[cfg(feature = "post-quantum")]
pub fn select_pq_key<'a>(
    doc: &Document,
    recipient_ka_kids: &[&'a str],
) -> Option<(&'a str, affinidi_crypto::ml_kem::MlKem768PublicKey)> {
    use affinidi_crypto::ml_kem::MlKemPublicKey;
    match select_ml_kem_key(
        doc,
        recipient_ka_kids,
        affinidi_crypto::ml_kem::ParameterSet::MlKem768,
    )? {
        (kid, MlKemPublicKey::MlKem768(pk)) => Some((kid, pk)),
        _ => None,
    }
}

/// The first `keyAgreement` key in `recipient_ka_kids` (document order) that
/// is an ML-KEM public key of `set`, decoded and validated. Keys that fail to
/// decode or validate are skipped.
///
/// `None` too for a document that lists more keys than [`crate::key_limits`]
/// allows; [`select_anoncrypt_key`] and [`negotiate_authcrypt`] refuse it.
#[cfg(feature = "post-quantum")]
pub fn select_ml_kem_key<'a>(
    doc: &Document,
    recipient_ka_kids: &[&'a str],
    set: affinidi_crypto::ml_kem::ParameterSet,
) -> Option<(&'a str, affinidi_crypto::ml_kem::MlKemPublicKey)> {
    ml_kem_key(&DocumentKeys::new(doc).ok()?, recipient_ka_kids, set)
}

#[cfg(feature = "post-quantum")]
fn ml_kem_key<'a>(
    keys: &DocumentKeys<'_>,
    recipient_ka_kids: &[&'a str],
    set: affinidi_crypto::ml_kem::ParameterSet,
) -> Option<(&'a str, affinidi_crypto::ml_kem::MlKemPublicKey)> {
    recipient_ka_kids.iter().copied().find_map(|kid| {
        let key = keys.key(key_agreement_vm(keys.document(), kid)?)?;
        if key.0 != set.public_codec() {
            return None;
        }
        affinidi_crypto::ml_kem::MlKemPublicKey::from_bytes(set, &key.1)
            .ok()
            .map(|pk| (kid, pk))
    })
}

/// The first `keyAgreement` key in `recipient_ka_kids` (document order) that
/// is a JOSE `HPKE-10-KE` public key: a verification method whose
/// `publicKeyJwk` is `{kty: AKP, alg: HPKE-10-KE, pub}`, decoded and
/// validated. Keys that fail to decode or validate, or whose JWK carries
/// `priv`, are skipped.
///
/// Unlike [`recipient_ml_kem_key`] this does not look for a service accept
/// profile; [`recipient_hpke_10_ke_key`] adds that check. `None` too for a
/// document that lists more keys than [`crate::key_limits`] allows.
#[cfg(feature = "post-quantum")]
pub fn select_hpke_10_ke_key<'a>(
    doc: &Document,
    recipient_ka_kids: &[&'a str],
) -> Option<(&'a str, affinidi_crypto::hpke_10_ke::PublicKey)> {
    doc.check_key_limits().ok()?;
    recipient_ka_kids.iter().copied().find_map(|kid| {
        let vm = key_agreement_vm(doc, kid)?;
        let jwk: affinidi_crypto::JWK =
            serde_json::from_value(vm.property_set.get("publicKeyJwk")?.clone()).ok()?;
        let affinidi_crypto::Params::AKP(params) = &jwk.params else {
            return None;
        };
        affinidi_crypto::hpke_10_ke::decode_public_akp(params)
            .ok()
            .map(|key| (kid, key.public_key))
    })
}

/// The recipient's `HPKE-10-KE` key, if and only if its DID document opts in:
/// it lists such a key under `keyAgreement` **and** a `DIDCommMessaging`
/// service accepts [`PQ_HPKE_PROFILE`]. `None` means "do not use `HPKE-10-KE`".
#[cfg(feature = "post-quantum")]
pub fn recipient_hpke_10_ke_key<'a>(
    doc: &Document,
    recipient_ka_kids: &[&'a str],
) -> Option<(&'a str, affinidi_crypto::hpke_10_ke::PublicKey)> {
    if !advertises_pq_hpke(doc) {
        return None;
    }
    select_hpke_10_ke_key(doc, recipient_ka_kids)
}

/// The verification method `kid` names, embedded in `keyAgreement` or listed
/// in `verificationMethod`.
fn key_agreement_vm<'d>(doc: &'d Document, kid: &str) -> Option<&'d VerificationMethod> {
    doc.key_agreement
        .iter()
        .find_map(|ka| match ka {
            VerificationRelationship::VerificationMethod(vm) if vm.id.as_str() == kid => {
                Some(vm.as_ref())
            }
            _ => None,
        })
        .or_else(|| doc.get_verification_method(kid))
}

/// The recipient's ML-KEM-768 key, if and only if its DID document opts in
/// to the hybrid post-quantum envelope: it lists an ML-KEM-768 key under
/// `keyAgreement` **and** a `DIDCommMessaging` service accepts
/// [`PQ_HYBRID_PROFILE`]. `None` means "use standard DIDComm v2.1".
///
/// Considers ML-KEM-768 only; [`recipient_ml_kem_key`] prefers ML-KEM-1024.
#[cfg(feature = "post-quantum")]
pub fn recipient_pq_key<'a>(
    doc: &Document,
    recipient_ka_kids: &[&'a str],
) -> Option<(&'a str, affinidi_crypto::ml_kem::MlKem768PublicKey)> {
    if !advertises_pq_hybrid(doc) {
        return None;
    }
    select_pq_key(doc, recipient_ka_kids)
}

/// The recipient's strongest ML-KEM key, if and only if its DID document
/// opts in to the hybrid post-quantum envelope ([`PQ_HYBRID_PROFILE`] on a
/// `DIDCommMessaging` service). ML-KEM-1024 is preferred over ML-KEM-768
/// ([`ParameterSet::ALL`](affinidi_crypto::ml_kem::ParameterSet::ALL) order),
/// whatever the document order. `None` means "use standard DIDComm v2.1".
#[cfg(feature = "post-quantum")]
pub fn recipient_ml_kem_key<'a>(
    doc: &Document,
    recipient_ka_kids: &[&'a str],
) -> Option<(&'a str, affinidi_crypto::ml_kem::MlKemPublicKey)> {
    if !advertises_pq_hybrid(doc) {
        return None;
    }
    let keys = DocumentKeys::new(doc).ok()?;
    affinidi_crypto::ml_kem::ParameterSet::ALL
        .iter()
        .copied()
        .find_map(|set| ml_kem_key(&keys, recipient_ka_kids, set))
}

/// Deduplicate curves preserving first-seen order, for stable, readable
/// error messages. Unlike the preference filter, this names *every* offered
/// curve (even ones outside the active preference) so a mismatch error shows
/// the real picture.
fn dedup_preserve_order(curves: impl IntoIterator<Item = Curve>) -> Vec<Curve> {
    let mut out: Vec<Curve> = Vec::new();
    for c in curves {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_crypto::jose::key_agreement::PrivateKeyAgreement;
    use serde_json::{Value, json};

    // A valid KA verification method, built from a freshly generated key of
    // the given curve and serialised as a `publicKeyJwk` (the shared decoder
    // accepts JWK, so this avoids re-implementing SEC1 encoding in the test).
    fn ka_vm(kid: &str, curve: Curve) -> Value {
        let pub_key = PrivateKeyAgreement::generate(curve).public_key();
        json!({
            "id": kid,
            "type": "JsonWebKey2020",
            "controller": "did:web:example",
            "publicKeyJwk": pub_key.to_jwk(),
        })
    }

    // An Ed25519 *signing* key erroneously listed under keyAgreement: it
    // decodes fine but its multicodec is not a supported KA curve, so
    // resolution rejects it at the codec step (no key parsing needed — 32
    // arbitrary bytes suffice).
    fn ed25519_vm(kid: &str) -> Value {
        json!({
            "id": kid,
            "type": "Multikey",
            "controller": "did:web:example",
            "publicKeyMultibase":
                affinidi_encoding::encode_multikey(affinidi_encoding::ED25519_PUB, &[9u8; 32]),
        })
    }

    // Build a Document whose keyAgreement lists every supplied VM by id.
    fn doc_with(vms: &[Value]) -> Document {
        let kids: Vec<&str> = vms.iter().map(|vm| vm["id"].as_str().unwrap()).collect();
        serde_json::from_value(json!({
            "id": "did:web:example",
            "verificationMethod": vms,
            "keyAgreement": kids,
        }))
        .unwrap()
    }

    // The standard policy, used by most tests.
    const PREF: &[Curve] = &DEFAULT_CURVE_PREFERENCE;

    // Real bug from the PR description: a *valid* key on the wrong curve must
    // be skipped, not just an undecodable codec. Recipient offers [P-256,
    // X25519]; an X25519 sender must select the X25519 key.
    #[test]
    fn authcrypt_skips_valid_wrong_curve_key() {
        let doc = doc_with(&[
            ka_vm("did:web:example#p256", Curve::P256),
            ka_vm("did:web:example#x", Curve::X25519),
        ]);
        let kids = ["did:web:example#p256", "did:web:example#x"];
        let m = negotiate_authcrypt(&[Curve::X25519], &doc, &kids, PREF).unwrap();
        assert_eq!(m.curve, Curve::X25519);
        assert_eq!(m.recipient_kid, "did:web:example#x");
        assert_eq!(m.recipient_pub.curve(), Curve::X25519);
    }

    // The original #355 test scenario: first keyAgreement entry is an
    // Ed25519 signing key (undecodable as KA); the X25519 key after it wins.
    #[test]
    fn authcrypt_skips_undecodable_codec() {
        let doc = doc_with(&[
            ed25519_vm("did:web:example#ed"),
            ka_vm("did:web:example#x", Curve::X25519),
        ]);
        let kids = ["did:web:example#ed", "did:web:example#x"];
        let m = negotiate_authcrypt(&[Curve::X25519], &doc, &kids, PREF).unwrap();
        assert_eq!(m.recipient_kid, "did:web:example#x");
    }

    // Bidirectional negotiation: sender's *first* curve (P-256) has no
    // recipient match, but its second (X25519) does. Must still succeed.
    #[test]
    fn authcrypt_uses_sender_second_curve() {
        let doc = doc_with(&[ka_vm("did:web:example#x", Curve::X25519)]);
        let kids = ["did:web:example#x"];
        // Sender curve list ordered P-256 first to prove order-independence.
        let m = negotiate_authcrypt(&[Curve::P256, Curve::X25519], &doc, &kids, PREF).unwrap();
        assert_eq!(m.curve, Curve::X25519);
        assert_eq!(m.recipient_kid, "did:web:example#x");
    }

    // Multiple valid pairings: both sides offer P-256 and X25519. The default
    // preference (X25519 > P-256) must win regardless of the order keys
    // appear in the document or the sender list.
    #[test]
    fn authcrypt_follows_curve_preference() {
        let doc = doc_with(&[
            ka_vm("did:web:example#p256", Curve::P256),
            ka_vm("did:web:example#x", Curve::X25519),
        ]);
        let kids = ["did:web:example#p256", "did:web:example#x"];
        // P-256 listed first on the sender side; X25519 must still win.
        let m = negotiate_authcrypt(&[Curve::P256, Curve::X25519], &doc, &kids, PREF).unwrap();
        assert_eq!(m.curve, Curve::X25519);
    }

    // Runtime policy override (#2): same doc as above, but a caller forces
    // P-256 first — the override must beat the default X25519-first policy.
    #[test]
    fn authcrypt_honours_custom_preference_override() {
        let doc = doc_with(&[
            ka_vm("did:web:example#p256", Curve::P256),
            ka_vm("did:web:example#x", Curve::X25519),
        ]);
        let kids = ["did:web:example#p256", "did:web:example#x"];
        let fips_first = [Curve::P256, Curve::X25519, Curve::K256];
        let m =
            negotiate_authcrypt(&[Curve::P256, Curve::X25519], &doc, &kids, &fips_first).unwrap();
        assert_eq!(m.curve, Curve::P256);
        assert_eq!(m.recipient_kid, "did:web:example#p256");
    }

    // No shared curve: sender P-256 only, recipient X25519 only. The error
    // must name both offered curve sets.
    #[test]
    fn authcrypt_no_common_curve_names_both_sets() {
        let doc = doc_with(&[ka_vm("did:web:example#x", Curve::X25519)]);
        let kids = ["did:web:example#x"];
        let err = negotiate_authcrypt(&[Curve::P256], &doc, &kids, PREF).unwrap_err();
        match &err {
            KeyNegotiationError::NoCommonCurve { sender, recipient } => {
                assert_eq!(sender, &vec![Curve::P256]);
                assert_eq!(recipient, &vec![Curve::X25519]);
            }
            other => panic!("expected NoCommonCurve, got {other:?}"),
        }
        let msg = err.to_string();
        assert!(msg.contains("P256"), "msg names sender curve: {msg}");
        assert!(msg.contains("X25519"), "msg names recipient curve: {msg}");
    }

    // Anoncrypt: first entry is an undecodable Ed25519 codec; selection must
    // fall through to the usable X25519 key rather than failing on first().
    #[test]
    fn anoncrypt_skips_undecodable_first_key() {
        let doc = doc_with(&[
            ed25519_vm("did:web:example#ed"),
            ka_vm("did:web:example#x", Curve::X25519),
        ]);
        let kids = ["did:web:example#ed", "did:web:example#x"];
        let (kid, pk) = select_anoncrypt_key(&doc, &kids, PREF).unwrap();
        assert_eq!(kid, "did:web:example#x");
        assert_eq!(pk.curve(), Curve::X25519);
    }

    // Anoncrypt now follows the SAME curve preference as authcrypt (#4):
    // recipient lists secp256k1 *first*, X25519 second — anoncrypt must still
    // pick X25519 (most-preferred), not the document-first secp256k1.
    #[test]
    fn anoncrypt_follows_curve_preference() {
        let doc = doc_with(&[
            ka_vm("did:web:example#k", Curve::K256),
            ka_vm("did:web:example#x", Curve::X25519),
        ]);
        let kids = ["did:web:example#k", "did:web:example#x"];
        let (kid, pk) = select_anoncrypt_key(&doc, &kids, PREF).unwrap();
        assert_eq!(kid, "did:web:example#x");
        assert_eq!(pk.curve(), Curve::X25519);
    }

    #[test]
    fn anoncrypt_no_usable_key_lists_tried() {
        let doc = doc_with(&[ed25519_vm("did:web:example#ed")]);
        let kids = ["did:web:example#ed"];
        let err = select_anoncrypt_key(&doc, &kids, PREF).unwrap_err();
        assert!(matches!(err, KeyNegotiationError::NoUsableRecipientKey(_)));
        assert!(err.to_string().contains("did:web:example#ed"));
    }

    // secp256k1 is the least-preferred but still usable curve.
    #[test]
    fn authcrypt_matches_secp256k1() {
        let doc = doc_with(&[ka_vm("did:web:example#k", Curve::K256)]);
        let kids = ["did:web:example#k"];
        let m = negotiate_authcrypt(&[Curve::K256], &doc, &kids, PREF).unwrap();
        assert_eq!(m.curve, Curve::K256);
    }

    // The larger NIST curves negotiate end-to-end through the shared helper
    // (full JWE/wire support lives in affinidi-crypto + the DIDComm layer).
    #[test]
    fn authcrypt_matches_p384_and_p521() {
        for curve in [Curve::P384, Curve::P521] {
            let doc = doc_with(&[ka_vm("did:web:example#ec", curve)]);
            let kids = ["did:web:example#ec"];
            let m = negotiate_authcrypt(&[curve], &doc, &kids, PREF).unwrap();
            assert_eq!(m.curve, curve);
            assert_eq!(m.recipient_pub.curve(), curve);
        }
    }

    // With the default preference, P-256 outranks the larger NIST curves and
    // secp256k1: a recipient offering all of them, to a sender that has all,
    // selects P-256 (after X25519, which isn't offered here).
    #[test]
    fn authcrypt_default_preference_orders_nist_curves() {
        let doc = doc_with(&[
            ka_vm("did:web:example#k", Curve::K256),
            ka_vm("did:web:example#p521", Curve::P521),
            ka_vm("did:web:example#p384", Curve::P384),
            ka_vm("did:web:example#p256", Curve::P256),
        ]);
        let kids = [
            "did:web:example#k",
            "did:web:example#p521",
            "did:web:example#p384",
            "did:web:example#p256",
        ];
        let m = negotiate_authcrypt(
            &[Curve::K256, Curve::P521, Curve::P384, Curve::P256],
            &doc,
            &kids,
            PREF,
        )
        .unwrap();
        assert_eq!(m.curve, Curve::P256);
    }

    #[cfg(feature = "post-quantum")]
    mod post_quantum {
        use super::*;
        use affinidi_crypto::ml_kem::{
            MlKem768PrivateKey, MlKem1024PrivateKey, MlKemPublic, ParameterSet,
        };

        const X: &str = "did:web:example#x25519";
        const PQ: &str = "did:web:example#mlkem768";
        const PQ1024: &str = "did:web:example#mlkem1024";

        fn mlkem1024_vm(kid: &str, bytes: &[u8]) -> Value {
            json!({
                "id": kid,
                "type": "Multikey",
                "controller": "did:web:example",
                "publicKeyMultibase":
                    affinidi_encoding::encode_multikey(affinidi_encoding::ML_KEM_1024_PUB, bytes),
            })
        }

        fn doc_with(vms: Vec<Value>, accept: &[&str]) -> Document {
            serde_json::from_value(json!({
                "id": "did:web:example",
                "keyAgreement": vms,
                "service": [didcomm_service(accept)],
            }))
            .unwrap()
        }

        #[test]
        fn parses_an_ml_kem_1024_key_agreement_multikey() {
            let pk = MlKem1024PrivateKey::generate().public_key().to_bytes();
            let d = doc_with(
                vec![ka_vm(X, Curve::X25519), mlkem1024_vm(PQ1024, &pk)],
                &[],
            );
            let vm = d
                .key_agreement
                .iter()
                .find_map(|ka| match ka {
                    VerificationRelationship::VerificationMethod(vm)
                        if vm.id.as_str() == PQ1024 =>
                    {
                        Some(vm.as_ref())
                    }
                    _ => None,
                })
                .expect("listed under keyAgreement");
            let (codec, bytes) = vm.decode_public_key().unwrap();
            assert_eq!(codec, affinidi_encoding::ML_KEM_1024_PUB);
            assert_eq!(bytes, pk);
            let (kid, key) = select_ml_kem_key(&d, &[X, PQ1024], ParameterSet::MlKem1024).unwrap();
            assert_eq!((kid, key.to_bytes()), (PQ1024, pk));
            // Not a 768 key, and never a classical one.
            assert!(select_pq_key(&d, &[X, PQ1024]).is_none());
            let (kid, _) =
                select_anoncrypt_key(&d, &[PQ1024, X], &DEFAULT_CURVE_PREFERENCE).unwrap();
            assert_eq!(kid, X);
        }

        #[test]
        fn recipient_ml_kem_key_prefers_1024_over_768() {
            let k768 = MlKem768PrivateKey::generate().public_key().to_bytes();
            let k1024 = MlKem1024PrivateKey::generate().public_key().to_bytes();
            // 768 listed first: document order does not beat the preference.
            let both = doc_with(
                vec![
                    ka_vm(X, Curve::X25519),
                    mlkem_vm(PQ, &k768),
                    mlkem1024_vm(PQ1024, &k1024),
                ],
                &[PQ_HYBRID_PROFILE],
            );
            let (kid, key) = recipient_ml_kem_key(&both, &[X, PQ, PQ1024]).unwrap();
            assert_eq!(
                (kid, key.parameter_set()),
                (PQ1024, ParameterSet::MlKem1024)
            );
            // The 768-only API still returns the 768 key.
            assert_eq!(recipient_pq_key(&both, &[X, PQ, PQ1024]).unwrap().0, PQ);

            let only768 = doc_with(
                vec![ka_vm(X, Curve::X25519), mlkem_vm(PQ, &k768)],
                &[PQ_HYBRID_PROFILE],
            );
            let (kid, key) = recipient_ml_kem_key(&only768, &[X, PQ]).unwrap();
            assert_eq!((kid, key.parameter_set()), (PQ, ParameterSet::MlKem768));

            // An invalid 1024 key falls back to the valid 768 one.
            let bad1024 = doc_with(
                vec![mlkem_vm(PQ, &k768), mlkem1024_vm(PQ1024, &[0xff; 1568])],
                &[PQ_HYBRID_PROFILE],
            );
            assert_eq!(recipient_ml_kem_key(&bad1024, &[PQ, PQ1024]).unwrap().0, PQ);

            // No profile: classical.
            let no_profile = doc_with(vec![mlkem1024_vm(PQ1024, &k1024)], &["didcomm/v2"]);
            assert!(recipient_ml_kem_key(&no_profile, &[PQ1024]).is_none());
        }

        fn hpke_vm(kid: &str, jwk: &affinidi_crypto::JWK) -> Value {
            json!({
                "id": kid,
                "type": "JsonWebKey",
                "controller": "did:web:example",
                "publicKeyJwk": jwk,
            })
        }

        #[test]
        fn selects_an_hpke_10_ke_jwk_key() {
            use affinidi_crypto::hpke_10_ke::{PrivateKey, private_jwk, public_jwk};
            const H: &str = "did:web:example#hpke";
            let key = PrivateKey::generate();
            let d = doc_with(
                vec![
                    ka_vm(X, Curve::X25519),
                    hpke_vm(H, &public_jwk(&key.public_key())),
                ],
                &["didcomm/v2"],
            );
            let (kid, pk) = select_hpke_10_ke_key(&d, &[X, H]).unwrap();
            assert_eq!((kid, pk), (H, key.public_key()));

            // A document must not publish the private seed.
            let with_priv = doc_with(vec![hpke_vm(H, &private_jwk(&key))], &["didcomm/v2"]);
            assert!(select_hpke_10_ke_key(&with_priv, &[H]).is_none());
            // A wrong-length `pub` is skipped.
            let mut bad = serde_json::to_value(public_jwk(&key.public_key())).unwrap();
            bad["pub"] = json!("AAAA");
            let bad = doc_with(
                vec![
                    json!({"id": H, "type": "JsonWebKey", "controller": "did:web:example",
                    "publicKeyJwk": bad}),
                ],
                &["didcomm/v2"],
            );
            assert!(select_hpke_10_ke_key(&bad, &[H]).is_none());

            // An ML-DSA AKP key in keyAgreement is skipped, the HPKE key after it chosen.
            const M: &str = "did:web:example#mldsa";
            let ml_dsa = json!({
                "id": M, "type": "JsonWebKey", "controller": "did:web:example",
                "publicKeyJwk": {"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA"},
            });
            let d = doc_with(
                vec![ml_dsa, hpke_vm(H, &public_jwk(&key.public_key()))],
                &["didcomm/v2"],
            );
            assert!(select_hpke_10_ke_key(&d, &[M]).is_none());
            let (kid, _) = select_hpke_10_ke_key(&d, &[M, H]).unwrap();
            assert_eq!(kid, H);
        }

        #[test]
        fn hpke_10_ke_needs_the_accept_profile() {
            use affinidi_crypto::hpke_10_ke::{PrivateKey, public_jwk};
            const H: &str = "did:web:example#hpke";
            let key = PrivateKey::generate();
            let vm = || vec![hpke_vm(H, &public_jwk(&key.public_key()))];

            let with = doc_with(vm(), &["didcomm/v2", PQ_HPKE_PROFILE]);
            assert!(advertises_pq_hpke(&with));
            assert!(!advertises_pq_hybrid(&with));
            assert_eq!(recipient_hpke_10_ke_key(&with, &[H]).unwrap().0, H);

            // A key without the profile, and the hybrid profile alone, are not opt-ins.
            let without = doc_with(vm(), &["didcomm/v2"]);
            assert!(recipient_hpke_10_ke_key(&without, &[H]).is_none());
            let hybrid_only = doc_with(vm(), &[PQ_HYBRID_PROFILE]);
            assert!(recipient_hpke_10_ke_key(&hybrid_only, &[H]).is_none());
        }

        fn mlkem_vm(kid: &str, bytes: &[u8]) -> Value {
            json!({
                "id": kid,
                "type": "Multikey",
                "controller": "did:web:example",
                "publicKeyMultibase":
                    affinidi_encoding::encode_multikey(affinidi_encoding::ML_KEM_768_PUB, bytes),
            })
        }

        fn doc(with_pq_key: bool, service: Option<Value>) -> Document {
            let mut vms = vec![ka_vm(X, Curve::X25519)];
            if with_pq_key {
                vms.push(mlkem_vm(
                    PQ,
                    &MlKem768PrivateKey::generate().public_key().to_bytes(),
                ));
            }
            let mut v = json!({
                "id": "did:web:example",
                "keyAgreement": vms,
            });
            if let Some(service) = service {
                v["service"] = json!([service]);
            }
            serde_json::from_value(v).unwrap()
        }

        fn didcomm_service(accept: &[&str]) -> Value {
            json!({
                "id": "did:web:example#didcomm",
                "type": "DIDCommMessaging",
                "serviceEndpoint": { "uri": "https://example.com/didcomm", "accept": accept },
            })
        }

        #[test]
        fn needs_both_the_key_and_the_accept_profile() {
            let both = doc(
                true,
                Some(didcomm_service(&["didcomm/v2", PQ_HYBRID_PROFILE])),
            );
            let (kid, _) = recipient_pq_key(&both, &[X, PQ]).expect("opted in");
            assert_eq!(kid, PQ);

            let key_only = doc(true, Some(didcomm_service(&["didcomm/v2"])));
            assert!(recipient_pq_key(&key_only, &[X, PQ]).is_none());
            assert!(select_pq_key(&key_only, &[X, PQ]).is_some());

            let profile_only = doc(false, Some(didcomm_service(&[PQ_HYBRID_PROFILE])));
            assert!(recipient_pq_key(&profile_only, &[X]).is_none());

            let no_service = doc(true, None);
            assert!(recipient_pq_key(&no_service, &[X, PQ]).is_none());
        }

        #[test]
        fn reads_accept_from_every_placement() {
            // Endpoint as an array of objects.
            let array = doc(
                true,
                Some(json!({
                    "id": "did:web:example#didcomm",
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": [{ "uri": "https://a", "accept": [PQ_HYBRID_PROFILE] }],
                })),
            );
            assert!(advertises_pq_hybrid(&array));

            // DIDComm v2.0 / did:peer: `accept` on the service itself.
            let legacy = doc(
                true,
                Some(json!({
                    "id": "did:web:example#didcomm",
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": "https://a",
                    "accept": [PQ_HYBRID_PROFILE],
                })),
            );
            assert!(advertises_pq_hybrid(&legacy));
        }

        #[test]
        fn ignores_the_profile_on_other_service_types() {
            let other = doc(
                true,
                Some(json!({
                    "id": "did:web:example#ld",
                    "type": "LinkedDomains",
                    "serviceEndpoint": { "uri": "https://a", "accept": [PQ_HYBRID_PROFILE] },
                })),
            );
            assert!(!advertises_pq_hybrid(&other));
        }

        #[test]
        fn skips_an_invalid_ml_kem_key_and_classical_negotiation_ignores_it() {
            let mut v: Value = json!({
                "id": "did:web:example",
                "keyAgreement": [ka_vm(X, Curve::X25519), mlkem_vm(PQ, &[0xff; 1184])],
                "service": [didcomm_service(&[PQ_HYBRID_PROFILE])],
            });
            let bad: Document = serde_json::from_value(v.take()).unwrap();
            assert!(recipient_pq_key(&bad, &[X, PQ]).is_none());

            // A classical sender still negotiates X25519 as before.
            let good = doc(true, Some(didcomm_service(&[PQ_HYBRID_PROFILE])));
            let m =
                negotiate_authcrypt(&[Curve::X25519], &good, &[X, PQ], &DEFAULT_CURVE_PREFERENCE)
                    .unwrap();
            assert_eq!(m.recipient_kid, X);
            let (kid, _) =
                select_anoncrypt_key(&good, &[PQ, X], &DEFAULT_CURVE_PREFERENCE).unwrap();
            assert_eq!(kid, X);
        }
    }
}
