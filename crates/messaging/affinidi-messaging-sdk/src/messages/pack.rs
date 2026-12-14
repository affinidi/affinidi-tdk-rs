use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement};
use affinidi_did_common::{
    document::DocumentExt,
    key_negotiation::{DEFAULT_CURVE_PREFERENCE, negotiate_authcrypt, select_anoncrypt_key},
};
use affinidi_messaging_didcomm::message::{Message, pack};
use affinidi_secrets_resolver::SecretsResolver;
use tracing::{Instrument, Level, debug, span};

use crate::{ATM, SharedState, errors::ATMError};

use super::compat::PackEncryptedMetadata;

impl ATM {
    /// Pack a message for sending to a recipient
    /// from: if None, then will use anonymous encryption
    /// sign_by: currently unused (signing is not yet supported in the new crate bridge)
    /// NOTE: If the recipient DID contains a service endpoint,
    /// the message could be auto-forwarded which default to anonymous
    pub async fn pack_encrypted(
        &self,
        message: &Message,
        to: &str,
        from: Option<&str>,
        _sign_by: Option<&str>,
    ) -> Result<(String, PackEncryptedMetadata), ATMError> {
        self.inner.pack_encrypted(message, to, from).await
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
        let _span = span!(Level::DEBUG, "pack_encrypted",);

        async move {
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
                            &message.to_json().map_err(|e| {
                                ATMError::DidcommError("SDK".to_string(), e.to_string())
                            })?,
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
                    _ => pack::pack_encrypted_authcrypt(
                        message,
                        &sender_kid,
                        sender_private,
                        &[(pairing.recipient_kid, &pairing.recipient_pub)],
                    ),
                }
                .map_err(|e| {
                    ATMError::DidcommError(
                        "SDK".to_string(),
                        format!("pack_encrypted() authcrypt failed. Reason: {e}"),
                    )
                })?;

                let metadata = PackEncryptedMetadata {
                    from_kid: Some(sender_kid),
                    sign_by_kid: None,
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
                            &message.to_json().map_err(|e| {
                                ATMError::DidcommError("SDK".to_string(), e.to_string())
                            })?,
                            &[affinidi_messaging_didcomm::jwe::encrypt::PqRecipient {
                                kid: recipient_kid,
                                public: &recipient_pub,
                                pq_kid,
                                pq_public: &pq_pub,
                            }],
                        )
                    }
                    _ => {
                        pack::pack_encrypted_anoncrypt(message, &[(recipient_kid, &recipient_pub)])
                    }
                }
                .map_err(|e| {
                    ATMError::DidcommError(
                        "SDK".to_string(),
                        format!("pack_encrypted() anoncrypt failed. Reason: {e}"),
                    )
                })?;

                let metadata = PackEncryptedMetadata {
                    from_kid: None,
                    sign_by_kid: None,
                    to_kids: vec![recipient_kid.to_string()],
                };

                Ok((packed, metadata))
            }
        }
        .instrument(_span)
        .await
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
