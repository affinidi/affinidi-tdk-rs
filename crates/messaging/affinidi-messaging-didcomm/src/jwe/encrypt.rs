//! JWE encryption — build DIDComm encrypted messages.

use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};

use crate::error::DIDCommError;
use crate::jwe::envelope::*;
use affinidi_crypto::jose::{aes_kw, content_encryption, ecdh, key_agreement::*};
use zeroize::Zeroizing;

/// Encrypt a plaintext payload for one or more recipients using authcrypt (ECDH-1PU).
///
/// The sender is cryptographically bound to the ciphertext.
pub fn authcrypt(
    plaintext: &[u8],
    sender_kid: &str,
    sender_private: &PrivateKeyAgreement,
    recipients: &[(&str, &PublicKeyAgreement)], // (kid, public_key)
) -> Result<String, DIDCommError> {
    if recipients.is_empty() {
        return Err(DIDCommError::InvalidMessage("no recipients".into()));
    }
    if sender_kid.is_empty() {
        return Err(DIDCommError::InvalidMessage(
            "sender KID must not be empty".into(),
        ));
    }

    let curve = recipients[0].1.curve();
    // Validate all recipients use the same curve
    for (kid, pk) in recipients {
        if kid.is_empty() {
            return Err(DIDCommError::InvalidMessage(
                "recipient KID must not be empty".into(),
            ));
        }
        if pk.curve() != curve {
            return Err(DIDCommError::KeyAgreement(format!(
                "all recipients must use the same curve; expected {curve:?} but '{}' uses {:?}",
                kid,
                pk.curve()
            )));
        }
    }
    let ephemeral = EphemeralKeyPair::generate(curve);

    // Compute APU and APV
    let apu_raw = sender_kid.as_bytes();
    let apv_raw = compute_apv(recipients.iter().map(|(kid, _)| *kid));

    // Generate CEK and IV, encrypt content
    let cek = Zeroizing::new(content_encryption::generate_cek());
    let iv = content_encryption::generate_iv();

    // Build protected header (needed as AAD before encryption)
    let protected_header = ProtectedHeader {
        typ: Some("application/didcomm-encrypted+json".into()),
        alg: "ECDH-1PU+A256KW".into(),
        enc: "A256CBC-HS512".into(),
        skid: Some(sender_kid.to_string()),
        apu: Some(Base64UrlUnpadded::encode_string(apu_raw)),
        apv: Base64UrlUnpadded::encode_string(&apv_raw),
        epk: ephemeral.public.to_jwk(),
    };
    let protected_str = serde_json::to_string(&protected_header)
        .map_err(|e| DIDCommError::Serialization(format!("protected header: {e}")))?;
    let protected_b64 = Base64UrlUnpadded::encode_string(protected_str.as_bytes());

    // Encrypt plaintext with CEK
    let (ciphertext, tag) =
        content_encryption::encrypt(plaintext, &cek, &iv, protected_b64.as_bytes())?;

    // Wrap CEK for each recipient using ECDH-1PU (with tag-in-KDF)
    let mut jwe_recipients = Vec::with_capacity(recipients.len());
    for (kid, recipient_pub) in recipients {
        let kek = ecdh::derive_sender_key_1pu(
            &ephemeral,
            sender_private,
            recipient_pub,
            apu_raw,
            &apv_raw,
            &tag,
        )?;
        let wrapped = aes_kw::wrap(&kek, cek.as_slice())?;
        jwe_recipients.push(Recipient {
            header: PerRecipientHeader {
                kid: kid.to_string(),
            },
            encrypted_key: Base64UrlUnpadded::encode_string(&wrapped),
        });
    }

    let jwe = Jwe {
        protected: protected_b64,
        recipients: jwe_recipients,
        iv: Base64UrlUnpadded::encode_string(&iv),
        ciphertext: Base64UrlUnpadded::encode_string(&ciphertext),
        tag: Base64UrlUnpadded::encode_string(&tag),
    };

    serde_json::to_string(&jwe).map_err(|e| DIDCommError::Serialization(format!("JWE: {e}")))
}

/// Encrypt a plaintext payload for one or more recipients using anoncrypt (ECDH-ES).
///
/// Anonymous encryption — no sender identity is bound.
pub fn anoncrypt(
    plaintext: &[u8],
    recipients: &[(&str, &PublicKeyAgreement)],
) -> Result<String, DIDCommError> {
    if recipients.is_empty() {
        return Err(DIDCommError::InvalidMessage("no recipients".into()));
    }

    let curve = recipients[0].1.curve();
    // Validate all recipients use the same curve and have non-empty KIDs
    for (kid, pk) in recipients {
        if kid.is_empty() {
            return Err(DIDCommError::InvalidMessage(
                "recipient KID must not be empty".into(),
            ));
        }
        if pk.curve() != curve {
            return Err(DIDCommError::KeyAgreement(format!(
                "all recipients must use the same curve; expected {curve:?} but '{}' uses {:?}",
                kid,
                pk.curve()
            )));
        }
    }
    let ephemeral = EphemeralKeyPair::generate(curve);

    let apv_raw = compute_apv(recipients.iter().map(|(kid, _)| *kid));

    let cek = Zeroizing::new(content_encryption::generate_cek());
    let iv = content_encryption::generate_iv();

    let protected_header = ProtectedHeader {
        typ: Some("application/didcomm-encrypted+json".into()),
        alg: "ECDH-ES+A256KW".into(),
        enc: "A256CBC-HS512".into(),
        skid: None,
        apu: None,
        apv: Base64UrlUnpadded::encode_string(&apv_raw),
        epk: ephemeral.public.to_jwk(),
    };
    let protected_str = serde_json::to_string(&protected_header)
        .map_err(|e| DIDCommError::Serialization(format!("protected header: {e}")))?;
    let protected_b64 = Base64UrlUnpadded::encode_string(protected_str.as_bytes());

    let (ciphertext, tag) =
        content_encryption::encrypt(plaintext, &cek, &iv, protected_b64.as_bytes())?;

    let mut jwe_recipients = Vec::with_capacity(recipients.len());
    for (kid, recipient_pub) in recipients {
        let kek = ecdh::derive_sender_key(&ephemeral, recipient_pub, &[], &apv_raw)?;
        let wrapped = aes_kw::wrap(&kek, cek.as_slice())?;
        jwe_recipients.push(Recipient {
            header: PerRecipientHeader {
                kid: kid.to_string(),
            },
            encrypted_key: Base64UrlUnpadded::encode_string(&wrapped),
        });
    }

    let jwe = Jwe {
        protected: protected_b64,
        recipients: jwe_recipients,
        iv: Base64UrlUnpadded::encode_string(&iv),
        ciphertext: Base64UrlUnpadded::encode_string(&ciphertext),
        tag: Base64UrlUnpadded::encode_string(&tag),
    };

    serde_json::to_string(&jwe).map_err(|e| DIDCommError::Serialization(format!("JWE: {e}")))
}

/// One recipient of a hybrid post-quantum envelope: its classical
/// key-agreement key and its ML-KEM key, each with the key id the DID
/// document lists it under.
///
/// `K` is the ML-KEM public key type: [`MlKem768PublicKey`] (the default),
/// [`MlKem1024PublicKey`], or [`MlKemPublicKey`] when the set is chosen at
/// run time. Every recipient of one envelope must use the same set.
///
/// [`MlKem768PublicKey`]: affinidi_crypto::ml_kem::MlKem768PublicKey
/// [`MlKem1024PublicKey`]: affinidi_crypto::ml_kem::MlKem1024PublicKey
/// [`MlKemPublicKey`]: affinidi_crypto::ml_kem::MlKemPublicKey
#[cfg(feature = "post-quantum")]
pub struct PqRecipient<'a, K = affinidi_crypto::ml_kem::MlKem768PublicKey> {
    /// Classical key-agreement key id (goes in the header's `kid`).
    pub kid: &'a str,
    /// Classical key-agreement public key.
    pub public: &'a PublicKeyAgreement,
    /// ML-KEM key id (goes in the header's `pq_kid`).
    pub pq_kid: &'a str,
    /// ML-KEM public key.
    pub pq_public: &'a K,
}

// By hand: a derive would require `K: Clone + Copy`, and the key types are not
// `Copy`; only references are held.
#[cfg(feature = "post-quantum")]
impl<K> Clone for PqRecipient<'_, K> {
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(feature = "post-quantum")]
impl<K> Copy for PqRecipient<'_, K> {}

#[cfg(feature = "post-quantum")]
impl<K: std::fmt::Debug> std::fmt::Debug for PqRecipient<'_, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqRecipient")
            .field("kid", &self.kid)
            .field("public", &self.public)
            .field("pq_kid", &self.pq_kid)
            .field("pq_public", &self.pq_public)
            .finish()
    }
}

/// Encrypt for one or more recipients with hybrid post-quantum authcrypt:
/// `ECDH-1PU+MLKEM768+A256KW` or `ECDH-1PU+MLKEM1024+A256KW`, after the
/// recipients' ML-KEM parameter set.
///
/// Not part of DIDComm v2.1: only send this to recipients that advertise an
/// ML-KEM key and the `didcomm/v2;env=pq-hybrid` profile. The sender is
/// authenticated by the classical ECDH-1PU term, as in [`authcrypt`]; the
/// content key is confidential while either the curve or ML-KEM holds.
///
/// Recipients with different ML-KEM parameter sets are refused: the `alg`
/// is in the shared protected header.
#[cfg(feature = "post-quantum")]
pub fn authcrypt_pq_for<K: affinidi_crypto::ml_kem::MlKemPublic>(
    plaintext: &[u8],
    sender_kid: &str,
    sender_private: &PrivateKeyAgreement,
    recipients: &[PqRecipient<'_, K>],
) -> Result<String, DIDCommError> {
    if sender_kid.is_empty() {
        return Err(DIDCommError::InvalidMessage(
            "sender KID must not be empty".into(),
        ));
    }
    encrypt_pq(plaintext, Some((sender_kid, sender_private)), recipients)
}

/// [`authcrypt_pq_for`] for ML-KEM-768 recipients
/// (`ECDH-1PU+MLKEM768+A256KW`). Kept with its original signature; use
/// [`authcrypt_pq_for`] for ML-KEM-1024 or a set chosen at run time.
#[cfg(feature = "post-quantum")]
pub fn authcrypt_pq(
    plaintext: &[u8],
    sender_kid: &str,
    sender_private: &PrivateKeyAgreement,
    recipients: &[PqRecipient<'_>],
) -> Result<String, DIDCommError> {
    authcrypt_pq_for(plaintext, sender_kid, sender_private, recipients)
}

/// Encrypt for one or more recipients with hybrid post-quantum anoncrypt
/// (`ECDH-ES+MLKEM768+A256KW` or `ECDH-ES+MLKEM1024+A256KW`), after the
/// recipients' ML-KEM parameter set. See [`authcrypt_pq_for`] for when to
/// use it.
#[cfg(feature = "post-quantum")]
pub fn anoncrypt_pq_for<K: affinidi_crypto::ml_kem::MlKemPublic>(
    plaintext: &[u8],
    recipients: &[PqRecipient<'_, K>],
) -> Result<String, DIDCommError> {
    encrypt_pq(plaintext, None, recipients)
}

/// [`anoncrypt_pq_for`] for ML-KEM-768 recipients
/// (`ECDH-ES+MLKEM768+A256KW`). Kept with its original signature; use
/// [`anoncrypt_pq_for`] for ML-KEM-1024 or a set chosen at run time.
#[cfg(feature = "post-quantum")]
pub fn anoncrypt_pq(
    plaintext: &[u8],
    recipients: &[PqRecipient<'_>],
) -> Result<String, DIDCommError> {
    anoncrypt_pq_for(plaintext, recipients)
}

#[cfg(feature = "post-quantum")]
fn encrypt_pq<K: affinidi_crypto::ml_kem::MlKemPublic>(
    plaintext: &[u8],
    sender: Option<(&str, &PrivateKeyAgreement)>,
    recipients: &[PqRecipient<'_, K>],
) -> Result<String, DIDCommError> {
    use affinidi_crypto::jose::hybrid;

    let first = recipients
        .first()
        .ok_or_else(|| DIDCommError::InvalidMessage("no recipients".into()))?;
    let curve = first.public.curve();
    let set = first.pq_public.parameter_set();
    for r in recipients {
        if r.pq_public.parameter_set() != set {
            return Err(DIDCommError::KeyAgreement(format!(
                "all recipients must use the same ML-KEM parameter set; expected {set} but '{}' uses {}",
                r.pq_kid,
                r.pq_public.parameter_set()
            )));
        }
        if r.kid.is_empty() || r.pq_kid.is_empty() {
            return Err(DIDCommError::InvalidMessage(
                "recipient KID and PQ KID must not be empty".into(),
            ));
        }
        if r.public.curve() != curve {
            return Err(DIDCommError::KeyAgreement(format!(
                "all recipients must use the same curve; expected {curve:?} but '{}' uses {:?}",
                r.kid,
                r.public.curve()
            )));
        }
    }
    let ephemeral = EphemeralKeyPair::generate(curve);

    // PartyVInfo binds every recipient's classical and ML-KEM key id.
    let apv_raw = compute_apv(recipients.iter().flat_map(|r| [r.kid, r.pq_kid]));
    let apu_raw = sender.map(|(kid, _)| kid.as_bytes()).unwrap_or_default();

    let cek = Zeroizing::new(content_encryption::generate_cek());
    let iv = content_encryption::generate_iv();

    let protected_header = ProtectedHeader {
        typ: Some("application/didcomm-encrypted+json".into()),
        alg: if sender.is_some() {
            hybrid::authcrypt_alg(set)
        } else {
            hybrid::anoncrypt_alg(set)
        }
        .into(),
        enc: "A256CBC-HS512".into(),
        skid: sender.map(|(kid, _)| kid.to_string()),
        apu: sender.map(|(kid, _)| Base64UrlUnpadded::encode_string(kid.as_bytes())),
        apv: Base64UrlUnpadded::encode_string(&apv_raw),
        epk: ephemeral.public.to_jwk(),
    };
    let protected_str = serde_json::to_string(&protected_header)
        .map_err(|e| DIDCommError::Serialization(format!("protected header: {e}")))?;
    let protected_b64 = Base64UrlUnpadded::encode_string(protected_str.as_bytes());

    let (ciphertext, tag) =
        content_encryption::encrypt(plaintext, &cek, &iv, protected_b64.as_bytes())?;

    let mut jwe_recipients = Vec::with_capacity(recipients.len());
    for r in recipients {
        let (mlkem_ct, pq_secret) = r.pq_public.encapsulate();
        let kek = match sender {
            Some((_, sender_private)) => hybrid::derive_sender_key_1pu_pq_for(
                set,
                &ephemeral,
                sender_private,
                r.public,
                &pq_secret,
                &mlkem_ct,
                apu_raw,
                &apv_raw,
                &tag,
            )?,
            None => hybrid::derive_sender_key_es_pq_for(
                set, &ephemeral, r.public, &pq_secret, &mlkem_ct, apu_raw, &apv_raw,
            )?,
        };
        let wrapped = aes_kw::wrap(&kek, cek.as_slice())?;
        jwe_recipients.push(HybridRecipient {
            header: HybridRecipientHeader {
                kid: r.kid.to_string(),
                pq_kid: Some(r.pq_kid.to_string()),
                ek: Some(Base64UrlUnpadded::encode_string(&mlkem_ct)),
            },
            encrypted_key: Base64UrlUnpadded::encode_string(&wrapped),
        });
    }

    let jwe = HybridJwe {
        protected: protected_b64,
        recipients: jwe_recipients,
        iv: Base64UrlUnpadded::encode_string(&iv),
        ciphertext: Base64UrlUnpadded::encode_string(&ciphertext),
        tag: Base64UrlUnpadded::encode_string(&tag),
    };

    serde_json::to_string(&jwe).map_err(|e| DIDCommError::Serialization(format!("JWE: {e}")))
}

/// Encrypt for one or more recipients with `HPKE-10-KE` anoncrypt: the CEK is
/// sealed to each recipient's MLKEM1024-P384 public key
/// (not claimed CNSA 2.0 compliant, see [`ALG_ANONCRYPT_HPKE_10_KE`]), with the HPKE encapsulated key as the per-recipient `ek`.
///
/// Not part of DIDComm v2.1. Anonymous only: no sender key is needed or bound.
#[cfg(feature = "post-quantum")]
pub fn anoncrypt_hpke_10_ke(
    plaintext: &[u8],
    recipients: &[(&str, &affinidi_crypto::hpke_10_ke::PublicKey)], // (kid, public_key)
) -> Result<String, DIDCommError> {
    use affinidi_crypto::hpke_10_ke;

    if recipients.is_empty() {
        return Err(DIDCommError::InvalidMessage("no recipients".into()));
    }
    if recipients.iter().any(|(kid, _)| kid.is_empty()) {
        return Err(DIDCommError::InvalidMessage(
            "recipient KID must not be empty".into(),
        ));
    }

    let cek = Zeroizing::new(content_encryption::generate_cek());
    let iv = content_encryption::generate_iv();

    let protected_header = HpkeProtectedHeader {
        typ: Some("application/didcomm-encrypted+json".into()),
        alg: ALG_ANONCRYPT_HPKE_10_KE.into(),
        enc: CONTENT_ENC.into(),
    };
    let protected_str = serde_json::to_string(&protected_header)
        .map_err(|e| DIDCommError::Serialization(format!("protected header: {e}")))?;
    let protected_b64 = Base64UrlUnpadded::encode_string(protected_str.as_bytes());

    let (ciphertext, tag) =
        content_encryption::encrypt(plaintext, &cek, &iv, protected_b64.as_bytes())?;

    let mut jwe_recipients = Vec::with_capacity(recipients.len());
    for (kid, recipient_pub) in recipients {
        let sealed = hpke_10_ke::seal_cek(CONTENT_ENC, cek.as_slice(), recipient_pub)?;
        jwe_recipients.push(HybridRecipient {
            header: HybridRecipientHeader {
                kid: kid.to_string(),
                pq_kid: None,
                ek: Some(Base64UrlUnpadded::encode_string(&sealed.ek)),
            },
            encrypted_key: Base64UrlUnpadded::encode_string(&sealed.encrypted_key),
        });
    }

    let jwe = HybridJwe {
        protected: protected_b64,
        recipients: jwe_recipients,
        iv: Base64UrlUnpadded::encode_string(&iv),
        ciphertext: Base64UrlUnpadded::encode_string(&ciphertext),
        tag: Base64UrlUnpadded::encode_string(&tag),
    };

    serde_json::to_string(&jwe).map_err(|e| DIDCommError::Serialization(format!("JWE: {e}")))
}

/// Test-only sender-side `ECDH-1PU+A256KW` KEK, written out by hand. With
/// `length_prefixed_tag = false` it reproduces the pre-#322 KEK, which fed
/// the cc_tag into the Concat KDF without its 32-bit length prefix. It lives
/// here rather than in affinidi-crypto so the non-conformant KDF is not
/// published; `kek_helper_matches_conformant_derivation` pins the conformant
/// variant to `ecdh::derive_sender_key_1pu`, so the legacy one differs only
/// in the prefix.
#[cfg(test)]
pub(crate) fn sender_kek_1pu_for_test(
    ephemeral: &EphemeralKeyPair,
    sender_private: &PrivateKeyAgreement,
    recipient_pub: &PublicKeyAgreement,
    apu: &[u8],
    apv: &[u8],
    cc_tag: &[u8],
    length_prefixed_tag: bool,
) -> Result<Zeroizing<[u8; 32]>, DIDCommError> {
    let ze = ephemeral.private.diffie_hellman(recipient_pub)?;
    let zs = sender_private.diffie_hellman(recipient_pub)?;
    // A 256-bit output is one SHA-256 round of the Concat KDF.
    let mut h = Sha256::new();
    h.update(1u32.to_be_bytes());
    h.update(ze.as_slice());
    h.update(zs.as_slice());
    for field in [&b"ECDH-1PU+A256KW"[..], apu, apv] {
        h.update((field.len() as u32).to_be_bytes());
        h.update(field);
    }
    h.update(256u32.to_be_bytes());
    if length_prefixed_tag {
        h.update((cc_tag.len() as u32).to_be_bytes());
    }
    h.update(cc_tag);
    Ok(Zeroizing::new(h.finalize().into()))
}

/// Test-only authcrypt that wraps the CEK under the **legacy** (pre-0.14,
/// unprefixed-tag) ECDH-1PU KEK — i.e. a JWE exactly as an unpatched peer
/// would emit it. Used to check the recipient refuses it (issue #322).
/// Mirrors [`authcrypt`] but for a single recipient.
#[cfg(test)]
pub(crate) fn authcrypt_legacy(
    plaintext: &[u8],
    sender_kid: &str,
    sender_private: &PrivateKeyAgreement,
    recipient_kid: &str,
    recipient_pub: &PublicKeyAgreement,
) -> Result<String, DIDCommError> {
    let curve = recipient_pub.curve();
    let ephemeral = EphemeralKeyPair::generate(curve);

    let apu_raw = sender_kid.as_bytes();
    let apv_raw = compute_apv(std::iter::once(recipient_kid));

    let cek = Zeroizing::new(content_encryption::generate_cek());
    let iv = content_encryption::generate_iv();

    let protected_header = ProtectedHeader {
        typ: Some("application/didcomm-encrypted+json".into()),
        alg: "ECDH-1PU+A256KW".into(),
        enc: "A256CBC-HS512".into(),
        skid: Some(sender_kid.to_string()),
        apu: Some(Base64UrlUnpadded::encode_string(apu_raw)),
        apv: Base64UrlUnpadded::encode_string(&apv_raw),
        epk: ephemeral.public.to_jwk(),
    };
    let protected_str = serde_json::to_string(&protected_header)
        .map_err(|e| DIDCommError::Serialization(format!("protected header: {e}")))?;
    let protected_b64 = Base64UrlUnpadded::encode_string(protected_str.as_bytes());

    let (ciphertext, tag) =
        content_encryption::encrypt(plaintext, &cek, &iv, protected_b64.as_bytes())?;

    let kek = sender_kek_1pu_for_test(
        &ephemeral,
        sender_private,
        recipient_pub,
        apu_raw,
        &apv_raw,
        &tag,
        false,
    )?;
    let wrapped = aes_kw::wrap(&kek, cek.as_slice())?;

    let jwe = Jwe {
        protected: protected_b64,
        recipients: vec![Recipient {
            header: PerRecipientHeader {
                kid: recipient_kid.to_string(),
            },
            encrypted_key: Base64UrlUnpadded::encode_string(&wrapped),
        }],
        iv: Base64UrlUnpadded::encode_string(&iv),
        ciphertext: Base64UrlUnpadded::encode_string(&ciphertext),
        tag: Base64UrlUnpadded::encode_string(&tag),
    };

    serde_json::to_string(&jwe).map_err(|e| DIDCommError::Serialization(format!("JWE: {e}")))
}

/// Test-only authcrypt that writes `skid` and `apu` independently, so a
/// header naming two different senders (or omitting one) can be built. The
/// KEK is derived over `apu`, as a sender choosing these headers would.
#[cfg(test)]
pub(crate) fn authcrypt_with_party_info(
    plaintext: &[u8],
    skid: Option<&str>,
    apu: Option<&str>,
    sender_private: &PrivateKeyAgreement,
    recipient_kid: &str,
    recipient_pub: &PublicKeyAgreement,
) -> Result<String, DIDCommError> {
    let ephemeral = EphemeralKeyPair::generate(recipient_pub.curve());

    let apu_raw = apu.map(str::as_bytes).unwrap_or_default();
    let apv_raw = compute_apv(std::iter::once(recipient_kid));

    let cek = Zeroizing::new(content_encryption::generate_cek());
    let iv = content_encryption::generate_iv();

    let protected_header = ProtectedHeader {
        typ: Some("application/didcomm-encrypted+json".into()),
        alg: "ECDH-1PU+A256KW".into(),
        enc: "A256CBC-HS512".into(),
        skid: skid.map(str::to_string),
        apu: apu.map(|apu| Base64UrlUnpadded::encode_string(apu.as_bytes())),
        apv: Base64UrlUnpadded::encode_string(&apv_raw),
        epk: ephemeral.public.to_jwk(),
    };
    let protected_str = serde_json::to_string(&protected_header)
        .map_err(|e| DIDCommError::Serialization(format!("protected header: {e}")))?;
    let protected_b64 = Base64UrlUnpadded::encode_string(protected_str.as_bytes());

    let (ciphertext, tag) =
        content_encryption::encrypt(plaintext, &cek, &iv, protected_b64.as_bytes())?;

    let kek = ecdh::derive_sender_key_1pu(
        &ephemeral,
        sender_private,
        recipient_pub,
        apu_raw,
        &apv_raw,
        &tag,
    )?;
    let wrapped = aes_kw::wrap(&kek, cek.as_slice())?;

    let jwe = Jwe {
        protected: protected_b64,
        recipients: vec![Recipient {
            header: PerRecipientHeader {
                kid: recipient_kid.to_string(),
            },
            encrypted_key: Base64UrlUnpadded::encode_string(&wrapped),
        }],
        iv: Base64UrlUnpadded::encode_string(&iv),
        ciphertext: Base64UrlUnpadded::encode_string(&ciphertext),
        tag: Base64UrlUnpadded::encode_string(&tag),
    };

    serde_json::to_string(&jwe).map_err(|e| DIDCommError::Serialization(format!("JWE: {e}")))
}

/// Compute APV: SHA-256 of sorted, dot-joined recipient KIDs.
fn compute_apv<'a>(kids: impl Iterator<Item = &'a str>) -> Vec<u8> {
    let mut sorted: Vec<&str> = kids.collect();
    sorted.sort();
    Sha256::digest(sorted.join(".").as_bytes()).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authcrypt_produces_valid_jwe() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient_pub = recipient.public_key();

        let jwe_str = authcrypt(
            b"Hello, DIDComm!",
            "did:example:alice#key-1",
            &sender,
            &[("did:example:bob#key-1", &recipient_pub)],
        )
        .unwrap();

        let jwe: Jwe = serde_json::from_str(&jwe_str).unwrap();
        assert_eq!(jwe.recipients.len(), 1);
        assert_eq!(jwe.recipients[0].header.kid, "did:example:bob#key-1");

        // Verify protected header
        let header_json = Base64UrlUnpadded::decode_vec(&jwe.protected).unwrap();
        let header: ProtectedHeader = serde_json::from_slice(&header_json).unwrap();
        assert_eq!(header.alg, "ECDH-1PU+A256KW");
        assert_eq!(header.enc, "A256CBC-HS512");
        assert!(header.skid.is_some());
    }

    #[test]
    fn anoncrypt_produces_valid_jwe() {
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient_pub = recipient.public_key();

        let jwe_str = anoncrypt(
            b"Anonymous message",
            &[("did:example:bob#key-1", &recipient_pub)],
        )
        .unwrap();

        let jwe: Jwe = serde_json::from_str(&jwe_str).unwrap();
        assert_eq!(jwe.recipients.len(), 1);

        let header_json = Base64UrlUnpadded::decode_vec(&jwe.protected).unwrap();
        let header: ProtectedHeader = serde_json::from_slice(&header_json).unwrap();
        assert_eq!(header.alg, "ECDH-ES+A256KW");
        assert!(header.skid.is_none());
    }

    #[test]
    fn authcrypt_produces_valid_jwe_p256() {
        let sender = PrivateKeyAgreement::generate(Curve::P256);
        let recipient = PrivateKeyAgreement::generate(Curve::P256);
        let recipient_pub = recipient.public_key();

        let jwe_str = authcrypt(
            b"P-256 message",
            "did:example:alice#p256",
            &sender,
            &[("did:example:bob#p256", &recipient_pub)],
        )
        .unwrap();

        let jwe: Jwe = serde_json::from_str(&jwe_str).unwrap();
        assert_eq!(jwe.recipients.len(), 1);

        let header_json = Base64UrlUnpadded::decode_vec(&jwe.protected).unwrap();
        let header: ProtectedHeader = serde_json::from_slice(&header_json).unwrap();
        assert_eq!(header.alg, "ECDH-1PU+A256KW");
        assert_eq!(header.enc, "A256CBC-HS512");
        assert_eq!(header.epk["crv"], "P-256");
    }

    #[test]
    fn authcrypt_produces_valid_jwe_k256() {
        let sender = PrivateKeyAgreement::generate(Curve::K256);
        let recipient = PrivateKeyAgreement::generate(Curve::K256);
        let recipient_pub = recipient.public_key();

        let jwe_str = authcrypt(
            b"K-256 message",
            "did:example:alice#k256",
            &sender,
            &[("did:example:bob#k256", &recipient_pub)],
        )
        .unwrap();

        let jwe: Jwe = serde_json::from_str(&jwe_str).unwrap();
        assert_eq!(jwe.recipients.len(), 1);

        let header_json = Base64UrlUnpadded::decode_vec(&jwe.protected).unwrap();
        let header: ProtectedHeader = serde_json::from_slice(&header_json).unwrap();
        assert_eq!(header.alg, "ECDH-1PU+A256KW");
        assert_eq!(header.epk["crv"], "secp256k1");
    }

    #[test]
    fn anoncrypt_produces_valid_jwe_p256() {
        let recipient = PrivateKeyAgreement::generate(Curve::P256);
        let recipient_pub = recipient.public_key();

        let jwe_str =
            anoncrypt(b"P-256 anon", &[("did:example:bob#p256", &recipient_pub)]).unwrap();

        let jwe: Jwe = serde_json::from_str(&jwe_str).unwrap();
        let header_json = Base64UrlUnpadded::decode_vec(&jwe.protected).unwrap();
        let header: ProtectedHeader = serde_json::from_slice(&header_json).unwrap();
        assert_eq!(header.alg, "ECDH-ES+A256KW");
        assert_eq!(header.epk["crv"], "P-256");
    }

    #[test]
    fn anoncrypt_produces_valid_jwe_k256() {
        let recipient = PrivateKeyAgreement::generate(Curve::K256);
        let recipient_pub = recipient.public_key();

        let jwe_str =
            anoncrypt(b"K-256 anon", &[("did:example:bob#k256", &recipient_pub)]).unwrap();

        let jwe: Jwe = serde_json::from_str(&jwe_str).unwrap();
        let header_json = Base64UrlUnpadded::decode_vec(&jwe.protected).unwrap();
        let header: ProtectedHeader = serde_json::from_slice(&header_json).unwrap();
        assert_eq!(header.alg, "ECDH-ES+A256KW");
        assert_eq!(header.epk["crv"], "secp256k1");
    }

    #[test]
    fn multi_recipient_anoncrypt() {
        let r1 = PrivateKeyAgreement::generate(Curve::X25519);
        let r2 = PrivateKeyAgreement::generate(Curve::X25519);
        let r3 = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe_str = anoncrypt(
            b"Multi anon",
            &[
                ("did:example:a#key-1", &r1.public_key()),
                ("did:example:b#key-1", &r2.public_key()),
                ("did:example:c#key-1", &r3.public_key()),
            ],
        )
        .unwrap();

        let jwe: Jwe = serde_json::from_str(&jwe_str).unwrap();
        assert_eq!(jwe.recipients.len(), 3);
        assert!(
            jwe.recipients
                .iter()
                .any(|r| r.header.kid == "did:example:a#key-1")
        );
        assert!(
            jwe.recipients
                .iter()
                .any(|r| r.header.kid == "did:example:b#key-1")
        );
        assert!(
            jwe.recipients
                .iter()
                .any(|r| r.header.kid == "did:example:c#key-1")
        );
    }

    #[test]
    fn authcrypt_empty_recipients_fails() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let result = authcrypt(b"msg", "did:example:alice#key-1", &sender, &[]);
        assert!(result.is_err());
    }

    #[test]
    fn anoncrypt_empty_recipients_fails() {
        let result = anoncrypt(b"msg", &[]);
        assert!(result.is_err());
    }

    #[test]
    fn authcrypt_mixed_curves_fails() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let r1 = PrivateKeyAgreement::generate(Curve::X25519);
        let r2 = PrivateKeyAgreement::generate(Curve::P256);

        let result = authcrypt(
            b"mixed",
            "did:example:alice#key-1",
            &sender,
            &[
                ("did:example:bob#x25519", &r1.public_key()),
                ("did:example:carol#p256", &r2.public_key()),
            ],
        );
        assert!(result.is_err());
    }

    #[test]
    fn multi_recipient_authcrypt() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let r1 = PrivateKeyAgreement::generate(Curve::X25519);
        let r2 = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe_str = authcrypt(
            b"Multi-recipient",
            "did:example:alice#key-1",
            &sender,
            &[
                ("did:example:bob#key-1", &r1.public_key()),
                ("did:example:carol#key-1", &r2.public_key()),
            ],
        )
        .unwrap();

        let jwe: Jwe = serde_json::from_str(&jwe_str).unwrap();
        assert_eq!(jwe.recipients.len(), 2);
    }
}
