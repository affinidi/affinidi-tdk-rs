use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
use affinidi_did_common::{
    document::DocumentExt,
    key_negotiation::{DEFAULT_CURVE_PREFERENCE, negotiate_authcrypt, select_anoncrypt_key},
};
use affinidi_messaging_didcomm::{
    jwe::encrypt,
    jws::sign,
    message::{Message, pack},
};
use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
use tracing::{Instrument, Level, debug, span};

use crate::{ATM, SharedState, errors::ATMError};

use super::compat::PackEncryptedMetadata;

impl ATM {
    /// Pack a message for sending to a recipient
    /// from: if None, then will use anonymous encryption
    /// sign_by: if set, the message is signed (JWS) before it is encrypted.
    /// A DID signs with its first `authentication` (then `assertionMethod`)
    /// key this agent holds a secret for; a DID URL signs with exactly that
    /// key. The signer must be the message `from` and, if set, `from`. The JWS
    /// `alg` follows the key: `EdDSA` (Ed25519), `ES256` (P-256), `ES256K`
    /// (secp256k1), or `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` with the
    /// `post-quantum` feature. No usable signing key is an error; the message
    /// is never sent unsigned instead.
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
        let (signer_did, fragment) = match sign_by.split_once('#') {
            Some((did, _)) => (did, Some(sign_by)),
            None => (sign_by, None),
        };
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
        let mut kids = doc.doc.find_authentication(None);
        kids.extend(doc.doc.find_assertion_method(None));
        if let Some(fragment) = fragment {
            kids.retain(|kid| affinidi_did_common::scid::same_reference(kid, fragment));
        }

        let payload = message
            .to_json()
            .map_err(|e| ATMError::DidcommError("SDK".to_string(), e.to_string()))?;
        for kid in kids {
            let Some(secret) = self.tdk_common.secrets_resolver().get_secret(kid).await else {
                continue;
            };
            // As for `skid`: a did:scid signer kid carries the `src` the
            // recipient needs to resolve it.
            let jws_kid = match affinidi_did_common::scid::scid_src(signer_did) {
                Some(src) => affinidi_did_common::scid::with_scid_src(kid, src),
                None => kid.to_string(),
            };
            match sign_jws(&payload, &jws_kid, &secret) {
                Some(jws) => {
                    let jws = jws.map_err(|e| err(format!("signing failed: {e}")))?;
                    return Ok((jws, jws_kid));
                }
                None => debug!("skipping signing key {kid}: unsupported key type"),
            }
        }
        Err(err(format!(
            "sign_by ({sign_by}) has no authentication or assertionMethod key with a usable \
             signing secret"
        )))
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

/// A JWS over `payload` with `secret`, its `alg` fixed by the key type, or
/// `None` when the key type cannot sign DIDComm messages.
fn sign_jws(
    payload: &[u8],
    kid: &str,
    secret: &Secret,
) -> Option<Result<String, affinidi_messaging_didcomm::error::DIDCommError>> {
    use affinidi_crypto::KeyType;
    // Borrowed, not copied, so no unzeroized copy of the key is left behind.
    let private: &[u8; 32] = secret.get_private_bytes().try_into().ok()?;
    let signer = match secret.get_key_type() {
        KeyType::Ed25519 => sign::JwsSigner::Ed25519 { kid, private },
        KeyType::P256 => sign::JwsSigner::P256 { kid, private },
        KeyType::Secp256k1 => sign::JwsSigner::Secp256k1 { kid, private },
        #[cfg(feature = "post-quantum")]
        KeyType::MlDsa44 => return Some(sign::sign_ml_dsa_44(payload, kid, private)),
        #[cfg(feature = "post-quantum")]
        KeyType::MlDsa65 => return Some(sign::sign_ml_dsa_65(payload, kid, private)),
        #[cfg(feature = "post-quantum")]
        KeyType::MlDsa87 => return Some(sign::sign_ml_dsa_87(payload, kid, private)),
        _ => return None,
    };
    Some(sign::sign_multi(payload, &[signer]))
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
