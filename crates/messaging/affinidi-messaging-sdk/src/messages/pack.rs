use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
use affinidi_did_authentication::{errors::DIDAuthError, signing::sign_as};
use affinidi_did_common::{
    document::DocumentExt,
    key_negotiation::{DEFAULT_CURVE_PREFERENCE, negotiate_authcrypt, select_anoncrypt_key},
};
use affinidi_messaging_didcomm::{
    jwe::encrypt,
    message::{Message, pack},
};
use affinidi_secrets_resolver::SecretsResolver;
use tracing::{Instrument, Level, debug, span};

use crate::{ATM, SharedState, errors::ATMError};

use super::compat::PackEncryptedMetadata;

impl ATM {
    /// Pack a message for sending to a recipient
    /// from: if None, then will use anonymous encryption
    /// sign_by: if set, the message is signed (JWS) before it is encrypted.
    /// A DID signs with its first `authentication` key this agent holds a
    /// secret for (DIDComm v2.1: a verifier rejects a signature by a key that
    /// is not in the sender's `authentication` section, so `assertionMethod`
    /// keys do not sign); a DID URL signs with exactly that key. The signer
    /// must be the message `from` and, if set, `from`. The JWS
    /// `alg` follows the key: `EdDSA` (Ed25519), `ES256` (P-256), `ES256K`
    /// (secp256k1), or `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` with the
    /// `post-quantum` feature. No usable signing key is an error; the message
    /// is never sent unsigned instead.
    ///
    /// A signed message is non-repudiable: any recipient can show the inner
    /// JWS to a third party as proof that the sender signed that content.
    /// DIDComm v2.1 notes that sign-then-encrypt puts the sender "on the
    /// record", which is not desirable by default, so set `sign_by` only where
    /// that is wanted.
    /// NOTE: If the recipient DID contains a service endpoint,
    /// the message could be auto-forwarded which default to anonymous
    pub async fn pack_encrypted(
        &self,
        message: &Message,
        to: &str,
        from: Option<&str>,
        sign_by: Option<&str>,
    ) -> Result<(String, PackEncryptedMetadata), ATMError> {
        self.inner
            .pack_encrypted_signed(message, to, from, sign_by)
            .await
    }
}

impl SharedState {
    /// Pack a message for sending to a recipient
    /// from: if None, then will use anonymous encryption
    pub async fn pack_encrypted(
        &self,
        message: &Message,
        to: &str,
        from: Option<&str>,
    ) -> Result<(String, PackEncryptedMetadata), ATMError> {
        self.pack_encrypted_signed(message, to, from, None).await
    }

    /// [`Self::pack_encrypted`], signing first when `sign_by` is set (see
    /// [`ATM::pack_encrypted`]).
    pub async fn pack_encrypted_signed(
        &self,
        message: &Message,
        to: &str,
        from: Option<&str>,
        sign_by: Option<&str>,
    ) -> Result<(String, PackEncryptedMetadata), ATMError> {
        let _span = span!(Level::DEBUG, "pack_encrypted",);

        async move {
            let signed = match sign_by {
                Some(sign_by) => Some(self.sign_message(message, from, sign_by).await?),
                None => None,
            };
            let sign_by_kid = signed.as_ref().map(|(_, kid)| kid.clone());
            let signed = signed.map(|(jws, _)| jws);

            // Resolve recipient DID document (needed for both anoncrypt and authcrypt)
            let recipient_doc = self
                .tdk_common
                .did_resolver()
                .resolve(to)
                .await
                .map_err(|e| {
                    ATMError::DidcommError(
                        "pack_encrypted".into(),
                        format!("Failed to resolve recipient DID: {e}"),
                    )
                })?;
            let recipient_ka_kids = recipient_doc.doc.find_key_agreement(None);

            // Curve-preference policy: a runtime override from config, else
            // the negotiator's documented default order. Shared by both the
            // authcrypt and anoncrypt paths so they never disagree.
            let preference = self
                .config
                .get_curve_preference()
                .unwrap_or(&DEFAULT_CURVE_PREFERENCE);

            if let Some(sender_did) = from {
                // Authcrypt: enumerate the sender's *usable* key-agreement
                // keys (a secret we hold, on a supported curve), then
                // negotiate the best shared curve with the recipient.
                // Selection follows the documented curve preference, so the
                // sender's list order is irrelevant — a later sender curve can
                // still match when the first does not.
                let sender_doc = self
                    .tdk_common
                    .did_resolver()
                    .resolve(sender_did)
                    .await
                    .map_err(|e| {
                        ATMError::DidcommError(
                            "pack_encrypted".into(),
                            format!("Failed to resolve sender DID: {e}"),
                        )
                    })?;
                let sender_ka_kids = sender_doc.doc.find_key_agreement(None);

                let mut sender_keys: Vec<(&str, PrivateKeyAgreement, Curve)> = Vec::new();
                for &kid in &sender_ka_kids {
                    let Some(secret) = self.tdk_common.secrets_resolver().get_secret(kid).await
                    else {
                        continue;
                    };
                    let Some(curve) = secret.get_key_type().key_agreement_curve() else {
                        continue;
                    };
                    match PrivateKeyAgreement::from_raw_bytes(curve, secret.get_private_bytes()) {
                        Ok(private) => sender_keys.push((kid, private, curve)),
                        Err(e) => debug!("skipping unusable sender key {kid}: {e}"),
                    }
                }
                if sender_keys.is_empty() {
                    return Err(ATMError::DidcommError(
                        "pack_encrypted".into(),
                        "sender has no usable key agreement key".into(),
                    ));
                }
                let sender_curves: Vec<Curve> = sender_keys.iter().map(|(_, _, c)| *c).collect();

                let pairing = negotiate_authcrypt(
                    &sender_curves,
                    &recipient_doc.doc,
                    &recipient_ka_kids,
                    preference,
                )
                .map_err(|e| ATMError::DidcommError("pack_encrypted".into(), e.to_string()))?;

                // The negotiated curve was drawn from `sender_curves`, so a
                // matching sender key is guaranteed present.
                let (sender_kid, sender_private, _) = sender_keys
                    .iter()
                    .find(|(_, _, c)| *c == pairing.curve)
                    .expect("negotiated curve came from sender_curves");
                // A did:scid sender's document lists its keys under the bare
                // DID, but a recipient resolves the `skid` before it can read
                // anything else, so it carries the `src` the sender was given
                // with (VTI-KEY-163) or the recipient has no source to resolve.
                let sender_kid = match affinidi_did_common::scid::scid_src(sender_did) {
                    Some(src) => affinidi_did_common::scid::with_scid_src(sender_kid, src),
                    None => sender_kid.to_string(),
                };

                // Hybrid post-quantum authcrypt only when both DID documents
                // opt in (an ML-KEM key plus the pq-hybrid accept profile);
                // the recipient's strongest set (1024, then 768) picks the
                // alg. Otherwise standard DIDComm v2.1.
                #[cfg(feature = "post-quantum")]
                let pq = pq_pairing(&recipient_doc.doc, &recipient_ka_kids)
                    .filter(|_| pq_pairing(&sender_doc.doc, &sender_ka_kids).is_some());
                #[cfg(not(feature = "post-quantum"))]
                let pq: Option<()> = None;

                let packed = match pq {
                    #[cfg(feature = "post-quantum")]
                    Some((pq_kid, pq_pub)) => {
                        debug!("pack_encrypted: hybrid post-quantum authcrypt to {pq_kid}");
                        affinidi_messaging_didcomm::jwe::encrypt::authcrypt_pq_for(
                            &plaintext(message, signed.as_deref())?,
                            &sender_kid,
                            sender_private,
                            &[affinidi_messaging_didcomm::jwe::encrypt::PqRecipient {
                                kid: pairing.recipient_kid,
                                public: &pairing.recipient_pub,
                                pq_kid,
                                pq_public: &pq_pub,
                            }],
                        )
                    }
                    _ => match &signed {
                        Some(jws) => encrypt::authcrypt(
                            jws.as_bytes(),
                            &sender_kid,
                            sender_private,
                            &[(pairing.recipient_kid, &pairing.recipient_pub)],
                        ),
                        None => pack::pack_encrypted_authcrypt(
                            message,
                            &sender_kid,
                            sender_private,
                            &[(pairing.recipient_kid, &pairing.recipient_pub)],
                        ),
                    },
                }
                .map_err(|e| {
                    ATMError::DidcommError(
                        "SDK".to_string(),
                        format!("pack_encrypted() authcrypt failed. Reason: {e}"),
                    )
                })?;

                let metadata = PackEncryptedMetadata {
                    from_kid: Some(sender_kid),
                    sign_by_kid: sign_by_kid.clone(),
                    to_kids: vec![pairing.recipient_kid.to_string()],
                };

                Ok((packed, metadata))
            } else {
                // `HPKE-10-KE` first, when the recipient advertises it; it needs
                // no classical key, so it is chosen before one is selected.
                #[cfg(feature = "post-quantum")]
                if let Some((hpke_kid, hpke_pub)) =
                    affinidi_did_common::key_negotiation::recipient_hpke_10_ke_key(
                        &recipient_doc.doc,
                        &recipient_ka_kids,
                    )
                {
                    debug!("pack_encrypted: HPKE-10-KE anoncrypt to {hpke_kid}");
                    let packed = affinidi_messaging_didcomm::jwe::encrypt::anoncrypt_hpke_10_ke(
                        &plaintext(message, signed.as_deref())?,
                        &[(hpke_kid, &hpke_pub)],
                    )
                    .map_err(|e| {
                        ATMError::DidcommError(
                            "SDK".to_string(),
                            format!("pack_encrypted() anoncrypt failed. Reason: {e}"),
                        )
                    })?;
                    let metadata = PackEncryptedMetadata {
                        from_kid: None,
                        sign_by_kid: sign_by_kid.clone(),
                        to_kids: vec![hpke_kid.to_string()],
                    };
                    return Ok((packed, metadata));
                }

                // Anoncrypt: pick the first advertised key-agreement key that
                // resolves to a supported curve (skipping undecodable codecs),
                // rather than blindly taking `first()`.
                let (recipient_kid, recipient_pub) =
                    select_anoncrypt_key(&recipient_doc.doc, &recipient_ka_kids, preference)
                        .map_err(|e| {
                            ATMError::DidcommError("pack_encrypted".into(), e.to_string())
                        })?;

                // Anoncrypt has no sender, so the recipient opting in is enough.
                #[cfg(feature = "post-quantum")]
                let pq = pq_pairing(&recipient_doc.doc, &recipient_ka_kids);
                #[cfg(not(feature = "post-quantum"))]
                let pq: Option<()> = None;

                let packed = match pq {
                    #[cfg(feature = "post-quantum")]
                    Some((pq_kid, pq_pub)) => {
                        debug!("pack_encrypted: hybrid post-quantum anoncrypt to {pq_kid}");
                        affinidi_messaging_didcomm::jwe::encrypt::anoncrypt_pq_for(
                            &plaintext(message, signed.as_deref())?,
                            &[affinidi_messaging_didcomm::jwe::encrypt::PqRecipient {
                                kid: recipient_kid,
                                public: &recipient_pub,
                                pq_kid,
                                pq_public: &pq_pub,
                            }],
                        )
                    }
                    _ => match &signed {
                        Some(jws) => {
                            encrypt::anoncrypt(jws.as_bytes(), &[(recipient_kid, &recipient_pub)])
                        }
                        None => pack::pack_encrypted_anoncrypt(
                            message,
                            &[(recipient_kid, &recipient_pub)],
                        ),
                    },
                }
                .map_err(|e| {
                    ATMError::DidcommError(
                        "SDK".to_string(),
                        format!("pack_encrypted() anoncrypt failed. Reason: {e}"),
                    )
                })?;

                let metadata = PackEncryptedMetadata {
                    from_kid: None,
                    sign_by_kid: sign_by_kid.clone(),
                    to_kids: vec![recipient_kid.to_string()],
                };

                Ok((packed, metadata))
            }
        }
        .instrument(_span)
        .await
    }

    /// Sign `message` as a DIDComm v2 signed message (JWS) with the key
    /// `sign_by` names; returns the JWS and the signer kid.
    async fn sign_message(
        &self,
        message: &Message,
        from: Option<&str>,
        sign_by: &str,
    ) -> Result<(String, String), ATMError> {
        let err = |reason: String| ATMError::DidcommError("pack_encrypted".into(), reason);
        let signer_did = sign_by.split_once('#').map_or(sign_by, |(did, _)| did);
        let signer = affinidi_did_common::scid::strip_scid_src(signer_did);
        // A recipient accepts a signature only from the message's sender, so
        // a mismatch would be refused on unpack; fail here instead.
        let base = |did: &str| {
            affinidi_did_common::scid::strip_scid_src(did.split('#').next().unwrap_or(did))
                .into_owned()
        };
        if message.from.as_deref().map(base).as_deref() != Some(signer.as_ref()) {
            return Err(err(format!(
                "sign_by ({sign_by}) is not the message `from` ({})",
                message.from.as_deref().unwrap_or("<none>")
            )));
        }
        if let Some(from) = from
            && base(from) != signer.as_ref()
        {
            return Err(err(format!(
                "sign_by ({sign_by}) is not the sender ({from})"
            )));
        }

        let doc = self
            .tdk_common
            .did_resolver()
            .resolve(signer_did)
            .await
            .map_err(|e| err(format!("Failed to resolve signer DID: {e}")))?;
        let payload = message
            .to_json()
            .map_err(|e| ATMError::DidcommError("SDK".to_string(), e.to_string()))?;
        // One key-selection rule for messages and the mediator login:
        // the signer's own `authentication` keys only.
        sign_as(
            &payload,
            sign_by,
            signer_did,
            &doc.doc,
            self.tdk_common.secrets_resolver(),
        )
        .await
        .map_err(|e| match e {
            DIDAuthError::DIDComm(reason) => err(reason),
            other => err(other.to_string()),
        })
    }
}

/// The plaintext to encrypt: the signed JWS when there is one, else the
/// message itself.
#[cfg(feature = "post-quantum")]
fn plaintext(message: &Message, signed: Option<&str>) -> Result<Vec<u8>, ATMError> {
    match signed {
        Some(jws) => Ok(jws.as_bytes().to_vec()),
        None => message
            .to_json()
            .map_err(|e| ATMError::DidcommError("SDK".to_string(), e.to_string())),
    }
}

/// The strongest ML-KEM key (1024, then 768) a DID document opts in to hybrid
/// post-quantum DIDComm with, or `None` when it does not (no ML-KEM key in
/// `keyAgreement`, or no `didcomm/v2;env=pq-hybrid` accept profile).
#[cfg(feature = "post-quantum")]
fn pq_pairing<'a>(
    doc: &affinidi_did_common::Document,
    ka_kids: &[&'a str],
) -> Option<(&'a str, affinidi_crypto::ml_kem::MlKemPublicKey)> {
    affinidi_did_common::key_negotiation::recipient_ml_kem_key(doc, ka_kids)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use affinidi_crypto::jose::key_agreement::PublicKeyAgreement;
    use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose};
    use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};
    use serde_json::json;

    use super::*;
    use crate::{
        config::{ATMConfig, UnpackPolicy},
        messages::wrapping::MessageWrappingType,
    };
    use affinidi_secrets_resolver::secrets::Secret;

    /// A did:peer:2 with an Ed25519 signing key (`#key-1`, in
    /// `authentication`) and an X25519 key (`#key-2`, in `keyAgreement`).
    struct Peer {
        did: String,
        ed25519: Secret,
        x25519: Secret,
    }

    fn peer() -> Peer {
        let mut ed25519 = Secret::generate_ed25519(None, None);
        let mut x25519 = Secret::generate_x25519(None, None).unwrap();
        let keys = [
            PeerCreateKey::from_multibase(
                PeerKeyPurpose::Verification,
                ed25519.get_public_keymultibase().unwrap(),
            ),
            PeerCreateKey::from_multibase(
                PeerKeyPurpose::Encryption,
                x25519.get_public_keymultibase().unwrap(),
            ),
        ];
        let did = DID::generate_peer(&keys, None).unwrap().0.to_string();
        ed25519.id = format!("{did}#key-1");
        x25519.id = format!("{did}#key-2");
        Peer {
            did,
            ed25519,
            x25519,
        }
    }

    async fn atm(secrets: &[&Secret], policy: UnpackPolicy) -> ATM {
        let tdk = Arc::new(
            TDKSharedState::new(TDKConfig::headless().unwrap())
                .await
                .unwrap(),
        );
        for secret in secrets {
            tdk.secrets_resolver().insert((*secret).clone()).await;
        }
        let config = ATMConfig::builder()
            .with_unpack_policy(policy)
            .build()
            .unwrap();
        ATM::new(config, tdk).await.unwrap()
    }

    fn message(from: &str, to: &str) -> Message {
        Message::build("m-1", "example/v1", json!({"k": 1}))
            .from(from.to_string())
            .to(to.to_string())
            .finalize()
    }

    fn pack_error(result: Result<(String, PackEncryptedMetadata), ATMError>) -> String {
        match result {
            Ok(_) => panic!("packed, expected an error"),
            Err(e) => e.to_string(),
        }
    }

    #[tokio::test]
    async fn test_sign_by_ed25519_authcrypt_round_trip_verifies_signer() {
        let (alice, bob) = (peer(), peer());
        let sender = atm(&[&alice.ed25519, &alice.x25519], UnpackPolicy::default()).await;
        let receiver = atm(&[&bob.x25519], UnpackPolicy::default()).await;
        let kid = format!("{}#key-1", alice.did);

        let (packed, meta) = sender
            .pack_encrypted(
                &message(&alice.did, &bob.did),
                &bob.did,
                Some(&alice.did),
                Some(&alice.did),
            )
            .await
            .expect("packs");
        assert_eq!(meta.sign_by_kid.as_deref(), Some(kid.as_str()));

        let (received, meta) = receiver.unpack(&packed).await.expect("unpacks");
        assert_eq!(received.body, json!({"k": 1}));
        assert_eq!(meta.wrapping, MessageWrappingType::AuthcryptSignPlaintext);
        assert!(meta.authenticated);
        assert!(meta.non_repudiation);
        assert_eq!(meta.signers, vec![kid.clone()]);
        assert_eq!(meta.sign_from, Some(kid));
    }

    #[tokio::test]
    async fn test_sign_by_did_url_signs_with_that_key() {
        let (alice, bob) = (peer(), peer());
        let sender = atm(&[&alice.ed25519, &alice.x25519], UnpackPolicy::default()).await;
        let kid = format!("{}#key-1", alice.did);
        let (_, meta) = sender
            .pack_encrypted(
                &message(&alice.did, &bob.did),
                &bob.did,
                Some(&alice.did),
                Some(&kid),
            )
            .await
            .expect("packs");
        assert_eq!(meta.sign_by_kid, Some(kid));
    }

    #[tokio::test]
    async fn test_sign_by_none_authcrypt_is_unsigned() {
        let (alice, bob) = (peer(), peer());
        let sender = atm(&[&alice.ed25519, &alice.x25519], UnpackPolicy::default()).await;
        let receiver = atm(&[&bob.x25519], UnpackPolicy::default()).await;
        let (packed, meta) = sender
            .pack_encrypted(
                &message(&alice.did, &bob.did),
                &bob.did,
                Some(&alice.did),
                None,
            )
            .await
            .expect("packs");
        assert_eq!(meta.sign_by_kid, None);
        let (_, meta) = receiver.unpack(&packed).await.expect("unpacks");
        assert_eq!(meta.wrapping, MessageWrappingType::AuthcryptPlaintext);
        assert!(!meta.non_repudiation);
        assert!(meta.signers.is_empty());
    }

    #[tokio::test]
    async fn test_sign_by_anoncrypt_round_trip_verifies_signer() {
        let (alice, bob) = (peer(), peer());
        let sender = atm(&[&alice.ed25519], UnpackPolicy::default()).await;
        let mut policy = UnpackPolicy::default();
        policy
            .expected
            .push(MessageWrappingType::AnoncryptSignPlaintext);
        let receiver = atm(&[&bob.x25519], policy).await;
        let (packed, meta) = sender
            .pack_encrypted(
                &message(&alice.did, &bob.did),
                &bob.did,
                None,
                Some(&alice.did),
            )
            .await
            .expect("packs");
        assert_eq!(meta.from_kid, None);
        let (_, meta) = receiver.unpack(&packed).await.expect("unpacks");
        assert_eq!(meta.wrapping, MessageWrappingType::AnoncryptSignPlaintext);
        assert_eq!(meta.signers, vec![format!("{}#key-1", alice.did)]);
    }

    /// End to end: a receiver whose policy accepts `anoncrypt(sign)` hands the
    /// delivery layer the signer as the authenticated sender; the same signed
    /// message re-encrypted by its recipient to a third party authenticates
    /// no one there (surreptitious forwarding).
    #[tokio::test]
    async fn test_signed_anoncrypt_sender_reaches_the_delivery_layer_only_for_its_recipient() {
        let (alice, bob, carol) = (peer(), peer(), peer());
        let sender = atm(&[&alice.ed25519], UnpackPolicy::default()).await;
        let mut policy = UnpackPolicy::default();
        policy
            .expected
            .push(MessageWrappingType::AnoncryptSignPlaintext);
        let receiver = atm(&[&bob.x25519], policy.clone()).await;
        let (packed, _) = sender
            .pack_encrypted(
                &message(&alice.did, &bob.did),
                &bob.did,
                None,
                Some(&alice.did),
            )
            .await
            .expect("packs");
        let (received, meta) = receiver.unpack(&packed).await.expect("unpacks");
        let inbound = crate::transport_adapter::to_inbound(received.clone(), &meta).unwrap();
        assert_eq!(inbound.message.sender.as_deref(), Some(alice.did.as_str()));
        assert!(inbound.message.verified);

        // Bob forwards alice's signed plaintext, anoncrypted, to carol.
        let third = atm(&[&carol.x25519], policy).await;
        let signed = sender
            .inner
            .sign_message(&message(&alice.did, &bob.did), None, &alice.did)
            .await
            .expect("signs")
            .0;
        let carol_x25519 =
            affinidi_crypto::jose::key_agreement::PublicKeyAgreement::from_raw_bytes(
                affinidi_crypto::jose::key_agreement::Curve::X25519,
                carol.x25519.get_public_bytes(),
            )
            .unwrap();
        let rewrapped = affinidi_messaging_didcomm::jwe::encrypt::anoncrypt(
            signed.as_bytes(),
            &[(&format!("{}#key-2", carol.did), &carol_x25519)],
        )
        .expect("re-encrypts");
        match third.unpack(&rewrapped).await {
            // Refused outright by the receiver's addressing checks, or
            // accepted with no authenticated sender: never alice.
            Err(_) => {}
            Ok((m, meta)) => {
                let inbound = crate::transport_adapter::to_inbound(m, &meta).unwrap();
                assert_eq!(inbound.message.sender, None);
                assert!(!inbound.message.verified);
            }
        }
    }

    #[tokio::test]
    async fn test_sign_by_without_signing_secret_errors() {
        let (alice, bob) = (peer(), peer());
        let sender = atm(&[&alice.x25519], UnpackPolicy::default()).await;
        let err = pack_error(
            sender
                .pack_encrypted(
                    &message(&alice.did, &bob.did),
                    &bob.did,
                    Some(&alice.did),
                    Some(&alice.did),
                )
                .await,
        );
        assert!(err.contains("usable signing secret"), "{err}");
    }

    #[tokio::test]
    async fn test_sign_by_key_agreement_key_errors() {
        let (alice, bob) = (peer(), peer());
        let sender = atm(&[&alice.ed25519, &alice.x25519], UnpackPolicy::default()).await;
        let err = pack_error(
            sender
                .pack_encrypted(
                    &message(&alice.did, &bob.did),
                    &bob.did,
                    Some(&alice.did),
                    Some(&alice.x25519.id),
                )
                .await,
        );
        assert!(err.contains("usable signing secret"), "{err}");
    }

    #[tokio::test]
    async fn test_sign_by_other_than_sender_errors() {
        let (alice, bob, carol) = (peer(), peer(), peer());
        let sender = atm(
            &[&alice.ed25519, &alice.x25519, &carol.ed25519],
            UnpackPolicy::default(),
        )
        .await;
        let err = pack_error(
            sender
                .pack_encrypted(
                    &message(&alice.did, &bob.did),
                    &bob.did,
                    Some(&alice.did),
                    Some(&carol.did),
                )
                .await,
        );
        assert!(err.contains("is not the message `from`"), "{err}");
        let err = pack_error(
            sender
                .pack_encrypted(
                    &message(&carol.did, &bob.did),
                    &bob.did,
                    Some(&alice.did),
                    Some(&carol.did),
                )
                .await,
        );
        assert!(err.contains("is not the sender"), "{err}");
    }

    /// Cache a hand-written document for `did`, with the given verification
    /// methods and relationships.
    async fn with_document(
        atm: &ATM,
        did: &str,
        methods: &[(&str, &Secret)],
        authentication: &[&str],
        assertion_method: &[&str],
    ) {
        let methods: Vec<_> = methods
            .iter()
            .map(|(id, secret)| {
                json!({
                    "id": id,
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": secret.get_public_multikey().unwrap(),
                })
            })
            .collect();
        let doc = serde_json::from_value(json!({
            "id": did,
            "verificationMethod": methods,
            "authentication": authentication,
            "assertionMethod": assertion_method,
        }))
        .unwrap();
        atm.inner
            .tdk_common
            .did_resolver()
            .clone()
            .add_did_document(did, doc)
            .await;
    }

    fn secret_for(id: &str) -> Secret {
        let mut secret = Secret::generate_ed25519(None, None);
        secret.id = id.to_string();
        secret
    }

    /// DIDComm v2.1: a verifier rejects a signature by a key outside the
    /// sender's `authentication` section, so an `assertionMethod` key is not
    /// used to sign, and nothing is packed.
    #[tokio::test]
    async fn test_sign_by_assertion_method_only_key_errors() {
        let (alice, bob) = ("did:example:alice", peer());
        let key = secret_for(&format!("{alice}#a1"));
        let sender = atm(&[&key], UnpackPolicy::default()).await;
        with_document(&sender, alice, &[(&key.id, &key)], &[], &[&key.id]).await;
        for sign_by in [alice, key.id.as_str()] {
            let err = pack_error(
                sender
                    .pack_encrypted(&message(alice, &bob.did), &bob.did, None, Some(sign_by))
                    .await,
            );
            assert!(
                err.contains("no authentication key with a usable signing secret"),
                "{err}"
            );
        }
    }

    /// A key listed under another DID's id in `authentication` is not the
    /// sender's own, and is not used.
    #[tokio::test]
    async fn test_sign_by_key_of_another_did_in_authentication_is_not_used() {
        let (alice, bob) = ("did:example:alice", peer());
        let foreign = secret_for("did:example:mallory#k");
        let sender = atm(&[&foreign], UnpackPolicy::default()).await;
        with_document(
            &sender,
            alice,
            &[(&foreign.id, &foreign)],
            &[&foreign.id],
            &[],
        )
        .await;
        let err = pack_error(
            sender
                .pack_encrypted(&message(alice, &bob.did), &bob.did, None, Some(alice))
                .await,
        );
        assert!(
            err.contains("no authentication key with a usable signing secret"),
            "{err}"
        );
    }

    /// A bare DID signs with an `authentication` key even when an
    /// `assertionMethod` key it also holds a secret for comes first.
    #[tokio::test]
    async fn test_sign_by_bare_did_picks_an_authentication_key() {
        let (alice, bob) = ("did:example:alice", peer());
        let assertion = secret_for(&format!("{alice}#a1"));
        let auth = secret_for(&format!("{alice}#a2"));
        let sender = atm(&[&assertion, &auth], UnpackPolicy::default()).await;
        with_document(
            &sender,
            alice,
            &[(&assertion.id, &assertion), (&auth.id, &auth)],
            &[&auth.id],
            &[&assertion.id, &auth.id],
        )
        .await;
        let (_, meta) = sender
            .pack_encrypted(&message(alice, &bob.did), &bob.did, None, Some(alice))
            .await
            .expect("packs");
        assert_eq!(meta.sign_by_kid, Some(auth.id.clone()));
    }

    /// A message signed by one DID inside authcrypt from another is refused,
    /// whichever of the two the message `from` names.
    #[tokio::test]
    async fn test_unpack_signer_other_than_authcrypt_sender_is_refused() {
        let (alice, bob, carol) = (peer(), peer(), peer());
        let receiver = atm(&[&bob.x25519], UnpackPolicy::default()).await;
        let carol_private =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, carol.x25519.get_private_bytes())
                .unwrap();
        let bob_public =
            PublicKeyAgreement::from_raw_bytes(Curve::X25519, bob.x25519.get_public_bytes())
                .unwrap();
        let alice_key: &[u8; 32] = alice.ed25519.get_private_bytes().try_into().unwrap();

        for from in [&alice.did, &carol.did] {
            let jws =
                pack::pack_signed(&message(from, &bob.did), &alice.ed25519.id, alice_key).unwrap();
            let packed = encrypt::authcrypt(
                jws.as_bytes(),
                &carol.x25519.id,
                &carol_private,
                &[(bob.x25519.id.as_str(), &bob_public)],
            )
            .unwrap();
            match receiver.unpack(&packed).await {
                Err(ATMError::AddressingMismatch(_)) => {}
                other => panic!("from {from}: expected AddressingMismatch, got {other:?}"),
            }
        }
    }
}
