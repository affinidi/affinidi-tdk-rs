//! JWE decryption — parse and decrypt DIDComm encrypted messages.

use base64ct::{Base64UrlUnpadded, Encoding};

use crate::error::DIDCommError;
use crate::jwe::envelope::*;
use affinidi_crypto::jose::{aes_kw, content_encryption, ecdh, key_agreement::*};
use zeroize::Zeroizing;

/// Result of decrypting a JWE.
pub struct DecryptedJwe {
    /// The decrypted plaintext.
    pub plaintext: Vec<u8>,
    /// The parsed protected header.
    pub header: ProtectedHeader,
    /// Whether authcrypt was used (sender authenticated).
    pub authenticated: bool,
    /// The authcrypt sender key id: the `skid` whose public key the caller
    /// supplied and the message decrypted under. `None` for anoncrypt.
    pub sender_kid: Option<String>,
    /// The recipient KID that was used to decrypt.
    pub recipient_kid: String,
}

impl DecryptedJwe {
    /// Whether the envelope used a hybrid post-quantum `alg` (ECDH-1PU or
    /// ECDH-ES with ML-KEM-768 or ML-KEM-1024) or `HPKE-10-KE`.
    pub fn is_post_quantum(&self) -> bool {
        is_post_quantum_alg(&self.header.alg) || self.header.alg == ALG_ANONCRYPT_HPKE_10_KE
    }
}

/// The ML-KEM key id a hybrid post-quantum JWE names for `recipient_kid`
/// (its per-recipient `pq_kid`), or `None` for a classical JWE or a recipient
/// entry without one. Look up exactly this key and pass it to
/// [`decrypt_bound_pq`].
pub fn recipient_pq_kid(
    jwe_str: &str,
    recipient_kid: &str,
) -> Result<Option<String>, DIDCommError> {
    let jwe: HybridJwe = serde_json::from_str(jwe_str)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid JWE JSON: {e}")))?;
    let header = ProtectedHeader::from_base64url(&jwe.protected)?;
    if !is_post_quantum_alg(&header.alg) {
        return Ok(None);
    }
    Ok(jwe
        .recipients
        .into_iter()
        .find(|r| r.header.kid == recipient_kid)
        .and_then(|r| r.header.pq_kid))
}

/// The key-management `alg` of a JWE's protected header, for choosing the
/// decrypt function: `decrypt_hpke_10_ke` (feature `post-quantum`) for
/// `HPKE-10-KE`, [`decrypt_bound`] or `decrypt_bound_pq_for` (feature `post-quantum`) otherwise. Reads
/// `alg` only; the envelope is not otherwise validated.
pub fn jwe_alg(jwe_str: &str) -> Result<String, DIDCommError> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        protected: String,
    }
    let jwe: Envelope = serde_json::from_str(jwe_str)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid JWE JSON: {e}")))?;
    protected_alg(&jwe.protected)
}

/// The `alg` of a base64url protected header.
fn protected_alg(protected: &str) -> Result<String, DIDCommError> {
    #[derive(serde::Deserialize)]
    struct Protected {
        alg: String,
    }
    let bytes = Base64UrlUnpadded::decode_vec(protected).map_err(|e| {
        DIDCommError::InvalidMessage(format!("invalid protected header base64: {e}"))
    })?;
    let header: Protected = serde_json::from_slice(&bytes)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid protected header JSON: {e}")))?;
    Ok(header.alg)
}

/// The sender key an authcrypt JWE is decrypted against: a key id and the
/// public key that key id resolves to.
///
/// [`decrypt_bound`] refuses the message unless this `kid` is the JWE's `skid`, so a
/// key resolved for one sender cannot authenticate a message naming another.
#[derive(Clone, Copy, Debug)]
pub struct SenderKey<'a> {
    kid: &'a str,
    public: &'a PublicKeyAgreement,
}

impl<'a> SenderKey<'a> {
    pub fn new(kid: &'a str, public: &'a PublicKeyAgreement) -> Self {
        Self { kid, public }
    }

    pub fn kid(&self) -> &'a str {
        self.kid
    }

    pub fn public(&self) -> &'a PublicKeyAgreement {
        self.public
    }
}

/// The key id whose public key is needed to decrypt `jwe_str`.
///
/// `Some(skid)` for authcrypt (ECDH-1PU), after checking the header binds
/// `skid` and `apu` together (see [`ProtectedHeader::authcrypt_sender_kid`]);
/// `None` for anoncrypt. Resolve exactly this key id and pass it back to
/// [`decrypt_bound`] as a [`SenderKey`].
pub fn authcrypt_sender_kid(jwe_str: &str) -> Result<Option<String>, DIDCommError> {
    let jwe: Jwe = serde_json::from_str(jwe_str)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid JWE JSON: {e}")))?;
    let header = ProtectedHeader::from_base64url(&jwe.protected)?;
    Ok(header.authcrypt_sender_kid()?.map(str::to_string))
}

/// Decrypt a JWE string.
///
/// # Arguments
/// * `jwe_str` - The JWE JSON string
/// * `recipient_kid` - The recipient's key ID to look for
/// * `recipient_private` - The recipient's private key agreement key
/// * `sender` - For authcrypt, the sender key named by the JWE `skid`
///   (see [`authcrypt_sender_kid`]). Ignored for anoncrypt.
///
/// # Errors
/// For authcrypt, [`DIDCommError::SenderKeyBinding`] when the header lacks
/// `skid` or `apu`, when `apu` is not `BASE64URL(skid)`, or when `sender` is
/// missing or is for a different key id than `skid`.
pub fn decrypt_bound(
    jwe_str: &str,
    recipient_kid: &str,
    recipient_private: &PrivateKeyAgreement,
    sender: Option<SenderKey<'_>>,
) -> Result<DecryptedJwe, DIDCommError> {
    decrypt_inner(jwe_str, recipient_kid, recipient_private, None, sender)
}

/// Decrypt a JWE that may be a hybrid post-quantum envelope.
///
/// Like [`decrypt_bound`], plus the recipient's ML-KEM private key
/// (`MlKem768PrivateKey`, `MlKem1024PrivateKey` or `MlKemPrivateKey`), used
/// only when the JWE `alg` is a hybrid one. A classical JWE decrypts exactly
/// as with [`decrypt_bound`] and the ML-KEM key is ignored. Find the key with
/// [`recipient_pq_kid`].
///
/// A hybrid `alg` for a different ML-KEM parameter set than the key's is
/// refused.
#[cfg(feature = "post-quantum")]
pub fn decrypt_bound_pq_for<K: affinidi_crypto::ml_kem::MlKemPrivate>(
    jwe_str: &str,
    recipient_kid: &str,
    recipient_private: &PrivateKeyAgreement,
    recipient_pq: &K,
    sender: Option<SenderKey<'_>>,
) -> Result<DecryptedJwe, DIDCommError> {
    decrypt_inner(
        jwe_str,
        recipient_kid,
        recipient_private,
        Some(recipient_pq),
        sender,
    )
}

/// [`decrypt_bound_pq_for`] with an ML-KEM-768 private key. Kept with its
/// original signature; use [`decrypt_bound_pq_for`] for an ML-KEM-1024 key
/// or a set chosen at run time.
#[cfg(feature = "post-quantum")]
pub fn decrypt_bound_pq(
    jwe_str: &str,
    recipient_kid: &str,
    recipient_private: &PrivateKeyAgreement,
    recipient_pq: &affinidi_crypto::ml_kem::MlKem768PrivateKey,
    sender: Option<SenderKey<'_>>,
) -> Result<DecryptedJwe, DIDCommError> {
    decrypt_bound_pq_for(
        jwe_str,
        recipient_kid,
        recipient_private,
        recipient_pq,
        sender,
    )
}

#[cfg(feature = "post-quantum")]
type PqPrivate<'a> = Option<&'a dyn affinidi_crypto::ml_kem::MlKemPrivate>;
#[cfg(not(feature = "post-quantum"))]
type PqPrivate<'a> = Option<&'a std::convert::Infallible>;

fn decrypt_inner(
    jwe_str: &str,
    recipient_kid: &str,
    recipient_private: &PrivateKeyAgreement,
    recipient_pq: PqPrivate<'_>,
    sender: Option<SenderKey<'_>>,
) -> Result<DecryptedJwe, DIDCommError> {
    // The hybrid wire shape is a superset of `Jwe`: a classical envelope
    // parses with no `pq_kid` / `ek`, which only the post-quantum `alg`s read.
    let jwe: HybridJwe = serde_json::from_str(jwe_str)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid JWE JSON: {e}")))?;

    if protected_alg(&jwe.protected)? == ALG_ANONCRYPT_HPKE_10_KE {
        return Err(DIDCommError::UnsupportedAlgorithm(format!(
            "{ALG_ANONCRYPT_HPKE_10_KE} has its own decrypt function (feature `post-quantum`)"
        )));
    }
    let header = ProtectedHeader::from_base64url(&jwe.protected)?;

    let iv_bytes = Base64UrlUnpadded::decode_vec(&jwe.iv)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid IV: {e}")))?;
    let iv: [u8; 16] = iv_bytes
        .try_into()
        .map_err(|_| DIDCommError::InvalidMessage("IV must be 16 bytes".into()))?;

    let ciphertext = Base64UrlUnpadded::decode_vec(&jwe.ciphertext)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid ciphertext: {e}")))?;

    let tag_bytes = Base64UrlUnpadded::decode_vec(&jwe.tag)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid tag: {e}")))?;
    let tag: [u8; 32] = tag_bytes
        .try_into()
        .map_err(|_| DIDCommError::InvalidMessage("tag must be 32 bytes".into()))?;

    let recipient = jwe
        .recipients
        .iter()
        .find(|r| r.header.kid == recipient_kid)
        .ok_or_else(|| {
            DIDCommError::InvalidMessage(format!("recipient {recipient_kid} not found in JWE"))
        })?;

    let wrapped_key = Base64UrlUnpadded::decode_vec(&recipient.encrypted_key)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid encrypted_key: {e}")))?;

    let epk = PublicKeyAgreement::from_jwk(&header.epk)?;

    let apv_raw = Base64UrlUnpadded::decode_vec(&header.apv)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid apv: {e}")))?;

    let (cek_bytes, authenticated, sender_kid) = match header.alg.as_str() {
        ALG_AUTHCRYPT => {
            let skid = header.authcrypt_sender_kid()?.ok_or_else(|| {
                DIDCommError::SenderKeyBinding("authcrypt header has no `skid`".into())
            })?;
            let sender = sender.ok_or_else(|| {
                DIDCommError::SenderKeyBinding(format!(
                    "authcrypt requires the public key of sender {skid}"
                ))
            })?;
            if sender.kid() != skid {
                return Err(DIDCommError::SenderKeyBinding(format!(
                    "sender key supplied for {} but the message was sent by {skid}",
                    sender.kid()
                )));
            }
            let apu_raw = skid.as_bytes();

            let kek = kek_256(ecdh::derive_key_1pu_recipient(
                recipient_private,
                sender.public(),
                &epk,
                ALG_AUTHCRYPT.as_bytes(),
                apu_raw,
                &apv_raw,
                &tag,
                256,
            )?)?;

            let cek = aes_kw::unwrap(&kek, &wrapped_key)?;
            (cek, true, Some(skid.to_string()))
        }
        ALG_ANONCRYPT => {
            let apu_raw = header
                .apu
                .as_ref()
                .map(|s| Base64UrlUnpadded::decode_vec(s))
                .transpose()
                .map_err(|e| DIDCommError::InvalidMessage(format!("invalid apu: {e}")))?
                .unwrap_or_default();
            let kek = kek_256(ecdh::derive_key_es_recipient(
                recipient_private,
                &epk,
                ALG_ANONCRYPT.as_bytes(),
                &apu_raw,
                &apv_raw,
                256,
            )?)?;
            let cek = aes_kw::unwrap(&kek, &wrapped_key)?;
            (cek, false, None)
        }
        alg if is_post_quantum_alg(alg) => {
            let authcrypt = pq_alg_is_authcrypt(alg) == Some(true);
            let sender_binding = if authcrypt {
                let skid = header.authcrypt_sender_kid()?.ok_or_else(|| {
                    DIDCommError::SenderKeyBinding("authcrypt header has no `skid`".into())
                })?;
                let sender = sender.ok_or_else(|| {
                    DIDCommError::SenderKeyBinding(format!(
                        "authcrypt requires the public key of sender {skid}"
                    ))
                })?;
                if sender.kid() != skid {
                    return Err(DIDCommError::SenderKeyBinding(format!(
                        "sender key supplied for {} but the message was sent by {skid}",
                        sender.kid()
                    )));
                }
                Some((skid, sender))
            } else {
                None
            };
            let cek = pq_unwrap(
                &header,
                &recipient.header,
                recipient_private,
                recipient_pq,
                &epk,
                sender_binding.map(|(_, s)| s),
                &apv_raw,
                &tag,
                &wrapped_key,
            )?;
            (
                cek,
                authcrypt,
                sender_binding.map(|(skid, _)| skid.to_string()),
            )
        }
        alg => {
            return Err(DIDCommError::UnsupportedAlgorithm(format!(
                "unsupported alg: {alg}"
            )));
        }
    };

    let cek: Zeroizing<[u8; 64]> = Zeroizing::new(
        cek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| DIDCommError::KeyWrap("unwrapped CEK wrong size".into()))?,
    );

    let plaintext =
        content_encryption::decrypt(&ciphertext, &cek, &iv, jwe.protected.as_bytes(), &tag)?;

    Ok(DecryptedJwe {
        plaintext,
        header,
        authenticated,
        sender_kid,
        recipient_kid: recipient_kid.to_string(),
    })
}

/// Unwraps the CEK of a hybrid post-quantum recipient entry.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "post-quantum")]
fn pq_unwrap(
    header: &ProtectedHeader,
    recipient: &HybridRecipientHeader,
    recipient_private: &PrivateKeyAgreement,
    recipient_pq: PqPrivate<'_>,
    epk: &PublicKeyAgreement,
    sender: Option<SenderKey<'_>>,
    apv: &[u8],
    tag: &[u8],
    wrapped_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DIDCommError> {
    use affinidi_crypto::jose::hybrid;

    let (set, _) = hybrid::parse_alg(&header.alg).ok_or_else(|| {
        DIDCommError::UnsupportedAlgorithm(format!("unsupported alg: {}", header.alg))
    })?;
    let recipient_pq = recipient_pq.ok_or_else(|| {
        DIDCommError::KeyAgreement(format!(
            "post-quantum envelope: the recipient's {set} key is required"
        ))
    })?;
    if recipient_pq.parameter_set() != set {
        return Err(DIDCommError::KeyAgreement(format!(
            "{} needs an {set} key, got an {} key",
            header.alg,
            recipient_pq.parameter_set()
        )));
    }
    let ek = recipient.ek.as_deref().ok_or_else(|| {
        DIDCommError::InvalidMessage("post-quantum recipient entry has no `ek`".into())
    })?;
    if recipient.pq_kid.as_deref().is_none_or(str::is_empty) {
        return Err(DIDCommError::InvalidMessage(
            "post-quantum recipient entry has no `pq_kid`".into(),
        ));
    }
    let mlkem_ct = Base64UrlUnpadded::decode_vec(ek)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid `ek`: {e}")))?;
    let pq_secret = recipient_pq.decapsulate(&mlkem_ct)?;

    let apu = header
        .apu
        .as_ref()
        .map(|s| Base64UrlUnpadded::decode_vec(s))
        .transpose()
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid apu: {e}")))?
        .unwrap_or_default();

    let kek = match sender {
        Some(sender) => hybrid::derive_recipient_key_1pu_pq_for(
            set,
            recipient_private,
            sender.public(),
            epk,
            &pq_secret,
            &mlkem_ct,
            &apu,
            apv,
            tag,
        )?,
        None => hybrid::derive_recipient_key_es_pq_for(
            set,
            recipient_private,
            epk,
            &pq_secret,
            &mlkem_ct,
            &apu,
            apv,
        )?,
    };
    Ok(aes_kw::unwrap(&kek, wrapped_key)?)
}

#[allow(clippy::too_many_arguments)]
#[cfg(not(feature = "post-quantum"))]
fn pq_unwrap(
    header: &ProtectedHeader,
    _recipient: &HybridRecipientHeader,
    _recipient_private: &PrivateKeyAgreement,
    _recipient_pq: PqPrivate<'_>,
    _epk: &PublicKeyAgreement,
    _sender: Option<SenderKey<'_>>,
    _apv: &[u8],
    _tag: &[u8],
    _wrapped_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DIDCommError> {
    Err(DIDCommError::UnsupportedAlgorithm(format!(
        "{}: built without the `post-quantum` feature",
        header.alg
    )))
}

/// What a key holder needs to recover the CEK of one `HPKE-10-KE` recipient
/// entry. Holds no private key and no CEK; `Debug` prints lengths only.
#[cfg(feature = "post-quantum")]
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Hpke10KeUnwrapRequest {
    /// Key-management `alg` (always `HPKE-10-KE`).
    pub alg: String,
    /// Content encryption `enc` (always `A256CBC-HS512`).
    pub enc: String,
    /// The protected header exactly as received (base64url).
    pub protected: String,
    /// The recipient key id the request is for.
    pub recipient_kid: String,
    /// The recipient's `ek` (HPKE encapsulated key), decoded.
    pub ek: Vec<u8>,
    /// The recipient's `encrypted_key` (the sealed CEK), decoded.
    pub encrypted_key: Vec<u8>,
}

#[cfg(feature = "post-quantum")]
impl std::fmt::Debug for Hpke10KeUnwrapRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            alg,
            enc,
            protected: _,
            recipient_kid,
            ek,
            encrypted_key,
        } = self;
        f.debug_struct("Hpke10KeUnwrapRequest")
            .field("alg", alg)
            .field("enc", enc)
            .field("recipient_kid", recipient_kid)
            .field("ek_len", &ek.len())
            .field("encrypted_key_len", &encrypted_key.len())
            .finish()
    }
}

/// Step 1 of a split `HPKE-10-KE` decrypt: validate the JWE and extract what
/// the holder of `recipient_kid`'s private key needs to unwrap the CEK.
///
/// Refuses any other `alg` or `enc`, an unknown recipient, a recipient
/// entry without `ek` and a malformed IV, ciphertext or tag, before any unwrap.
/// Continue with [`decrypt_hpke_10_ke_with_cek`].
#[cfg(feature = "post-quantum")]
pub fn hpke_10_ke_unwrap_request(
    jwe_str: &str,
    recipient_kid: &str,
) -> Result<Hpke10KeUnwrapRequest, DIDCommError> {
    let jwe: HybridJwe = serde_json::from_str(jwe_str)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid JWE JSON: {e}")))?;
    let header = HpkeProtectedHeader::from_base64url(&jwe.protected)?;
    check_hpke_header(&header)?;

    decode_content_parts(&jwe)?;
    let recipient = require_recipient(&jwe, recipient_kid)?;
    let ek = recipient.header.ek.as_deref().ok_or_else(|| {
        DIDCommError::InvalidMessage("HPKE-10-KE recipient entry has no `ek`".into())
    })?;
    let ek = Base64UrlUnpadded::decode_vec(ek)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid `ek`: {e}")))?;
    let encrypted_key = Base64UrlUnpadded::decode_vec(&recipient.encrypted_key)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid encrypted_key: {e}")))?;

    Ok(Hpke10KeUnwrapRequest {
        alg: header.alg,
        enc: header.enc,
        protected: jwe.protected,
        recipient_kid: recipient_kid.to_string(),
        ek,
        encrypted_key,
    })
}

/// IV, ciphertext and tag, length-checked.
#[cfg(feature = "post-quantum")]
type ContentParts = ([u8; 16], Vec<u8>, [u8; 32]);

/// Decode the content parts of a JWE.
#[cfg(feature = "post-quantum")]
fn decode_content_parts(jwe: &HybridJwe) -> Result<ContentParts, DIDCommError> {
    let iv: [u8; 16] = Base64UrlUnpadded::decode_vec(&jwe.iv)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid IV: {e}")))?
        .try_into()
        .map_err(|_| DIDCommError::InvalidMessage("IV must be 16 bytes".into()))?;
    let ciphertext = Base64UrlUnpadded::decode_vec(&jwe.ciphertext)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid ciphertext: {e}")))?;
    let tag: [u8; 32] = Base64UrlUnpadded::decode_vec(&jwe.tag)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid tag: {e}")))?
        .try_into()
        .map_err(|_| DIDCommError::InvalidMessage("tag must be 32 bytes".into()))?;
    Ok((iv, ciphertext, tag))
}

#[cfg(feature = "post-quantum")]
fn require_recipient<'a>(
    jwe: &'a HybridJwe,
    recipient_kid: &str,
) -> Result<&'a HybridRecipient, DIDCommError> {
    jwe.recipients
        .iter()
        .find(|r| r.header.kid == recipient_kid)
        .ok_or_else(|| {
            DIDCommError::InvalidMessage(format!("recipient {recipient_kid} not found in JWE"))
        })
}

#[cfg(feature = "post-quantum")]
fn check_hpke_header(header: &HpkeProtectedHeader) -> Result<(), DIDCommError> {
    if header.alg != ALG_ANONCRYPT_HPKE_10_KE {
        return Err(DIDCommError::UnsupportedAlgorithm(format!(
            "unsupported alg: {}",
            header.alg
        )));
    }
    if header.enc != CONTENT_ENC {
        return Err(DIDCommError::UnsupportedAlgorithm(format!(
            "unsupported enc: {}",
            header.enc
        )));
    }
    Ok(())
}

/// Step 2 of a split `HPKE-10-KE` decrypt: decrypt the content with a CEK the
/// caller recovered for `recipient_kid` (see [`hpke_10_ke_unwrap_request`]).
///
/// Refuses a CEK of the wrong size, and a wrong CEK or tampered content with
/// the same error as a tampered ciphertext, and a `recipient_kid` that is not a
/// recipient of the JWE. `recipient_kid` is otherwise only reported back.
#[cfg(feature = "post-quantum")]
pub fn decrypt_hpke_10_ke_with_cek(
    jwe_str: &str,
    recipient_kid: &str,
    cek: Zeroizing<Vec<u8>>,
) -> Result<DecryptedJwe, DIDCommError> {
    let jwe: HybridJwe = serde_json::from_str(jwe_str)
        .map_err(|e| DIDCommError::InvalidMessage(format!("invalid JWE JSON: {e}")))?;
    let header = HpkeProtectedHeader::from_base64url(&jwe.protected)?;
    check_hpke_header(&header)?;

    let (iv, ciphertext, tag) = decode_content_parts(&jwe)?;
    require_recipient(&jwe, recipient_kid)?;

    let cek: Zeroizing<[u8; 64]> = Zeroizing::new(
        cek.as_slice()
            .try_into()
            .map_err(|_| DIDCommError::KeyWrap("unwrapped CEK wrong size".into()))?,
    );

    let plaintext =
        content_encryption::decrypt(&ciphertext, &cek, &iv, jwe.protected.as_bytes(), &tag)?;

    Ok(DecryptedJwe {
        plaintext,
        header: ProtectedHeader {
            typ: header.typ,
            alg: header.alg,
            enc: header.enc,
            skid: None,
            apu: None,
            apv: String::new(),
            epk: serde_json::Value::Null,
        },
        authenticated: false,
        sender_kid: None,
        recipient_kid: recipient_kid.to_string(),
    })
}

/// Decrypt an `HPKE-10-KE` JWE (see [`jwe_alg`]) with the recipient's key.
///
/// Anonymous: `authenticated` is false and `sender_kid` is `None`. The returned
/// header has an empty `apv` and a null `epk`, which this `alg` does not use.
/// Refuses any other `alg` or `enc`, a recipient entry without `ek`, and a
/// wrong key or tampered `ek` / `encrypted_key` with one generic key-wrap
/// error. A local composition of [`hpke_10_ke_unwrap_request`],
/// `affinidi_crypto::hpke_10_ke::unwrap_cek` and [`decrypt_hpke_10_ke_with_cek`].
#[cfg(feature = "post-quantum")]
pub fn decrypt_hpke_10_ke(
    jwe_str: &str,
    recipient_kid: &str,
    recipient_key: &affinidi_crypto::hpke_10_ke::PrivateKey,
) -> Result<DecryptedJwe, DIDCommError> {
    let req = hpke_10_ke_unwrap_request(jwe_str, recipient_kid)?;
    let cek = affinidi_crypto::hpke_10_ke::unwrap_cek(
        &req.alg,
        &req.enc,
        &req.ek,
        &req.encrypted_key,
        recipient_key,
    )?;
    decrypt_hpke_10_ke_with_cek(jwe_str, recipient_kid, cek)
}

/// Copies a 256-bit KEK out of the derived bytes; both copies are wiped on
/// drop.
fn kek_256(derived: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>, DIDCommError> {
    let kek: [u8; 32] = derived
        .as_slice()
        .try_into()
        .map_err(|_| DIDCommError::KeyAgreement("KEK wrong size".into()))?;
    Ok(Zeroizing::new(kek))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwe::encrypt;

    #[test]
    fn authcrypt_roundtrip_x25519() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe_str = encrypt::authcrypt(
            b"Hello authcrypt!",
            "did:example:alice#key-1",
            &sender,
            &[("did:example:bob#key-1", &recipient.public_key())],
        )
        .unwrap();

        let result = decrypt_bound(
            &jwe_str,
            "did:example:bob#key-1",
            &recipient,
            Some(SenderKey::new(
                "did:example:alice#key-1",
                &sender.public_key(),
            )),
        )
        .unwrap();

        assert_eq!(result.plaintext, b"Hello authcrypt!");
        assert!(result.authenticated);
        assert!(result.sender_kid.is_some());
    }

    #[test]
    fn anoncrypt_roundtrip_x25519() {
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe_str = encrypt::anoncrypt(
            b"Hello anoncrypt!",
            &[("did:example:bob#key-1", &recipient.public_key())],
        )
        .unwrap();

        let result = decrypt_bound(&jwe_str, "did:example:bob#key-1", &recipient, None).unwrap();

        assert_eq!(result.plaintext, b"Hello anoncrypt!");
        assert!(!result.authenticated);
    }

    #[test]
    fn authcrypt_roundtrip_p384_p521() {
        // Full ECDH-1PU JWE roundtrip on the larger NIST curves: the wire
        // layer is curve-agnostic (ephemeral is generated on the recipient's
        // curve), so these must pack and unpack like the others.
        for curve in [Curve::P384, Curve::P521] {
            let sender = PrivateKeyAgreement::generate(curve);
            let recipient = PrivateKeyAgreement::generate(curve);

            let jwe_str = encrypt::authcrypt(
                b"big-curve authcrypt",
                "did:example:alice#ec",
                &sender,
                &[("did:example:bob#ec", &recipient.public_key())],
            )
            .unwrap();

            let result = decrypt_bound(
                &jwe_str,
                "did:example:bob#ec",
                &recipient,
                Some(SenderKey::new("did:example:alice#ec", &sender.public_key())),
            )
            .unwrap();

            assert_eq!(result.plaintext, b"big-curve authcrypt", "curve {curve:?}");
            assert!(result.authenticated, "curve {curve:?}");
        }
    }

    #[test]
    fn anoncrypt_roundtrip_p384_p521() {
        for curve in [Curve::P384, Curve::P521] {
            let recipient = PrivateKeyAgreement::generate(curve);

            let jwe_str = encrypt::anoncrypt(
                b"big-curve anoncrypt",
                &[("did:example:bob#ec", &recipient.public_key())],
            )
            .unwrap();

            let result = decrypt_bound(&jwe_str, "did:example:bob#ec", &recipient, None).unwrap();

            assert_eq!(result.plaintext, b"big-curve anoncrypt", "curve {curve:?}");
            assert!(!result.authenticated, "curve {curve:?}");
        }
    }

    #[test]
    fn authcrypt_roundtrip_p256() {
        let sender = PrivateKeyAgreement::generate(Curve::P256);
        let recipient = PrivateKeyAgreement::generate(Curve::P256);

        let jwe_str = encrypt::authcrypt(
            b"P-256 authcrypt",
            "did:example:alice#p256-key",
            &sender,
            &[("did:example:bob#p256-key", &recipient.public_key())],
        )
        .unwrap();

        let result = decrypt_bound(
            &jwe_str,
            "did:example:bob#p256-key",
            &recipient,
            Some(SenderKey::new(
                "did:example:alice#p256-key",
                &sender.public_key(),
            )),
        )
        .unwrap();

        assert_eq!(result.plaintext, b"P-256 authcrypt");
    }

    #[test]
    fn anoncrypt_roundtrip_k256() {
        let recipient = PrivateKeyAgreement::generate(Curve::K256);

        let jwe_str = encrypt::anoncrypt(
            b"K-256 anoncrypt",
            &[("did:example:bob#k256-key", &recipient.public_key())],
        )
        .unwrap();

        let result = decrypt_bound(&jwe_str, "did:example:bob#k256-key", &recipient, None).unwrap();

        assert_eq!(result.plaintext, b"K-256 anoncrypt");
    }

    #[test]
    fn authcrypt_roundtrip_k256() {
        let sender = PrivateKeyAgreement::generate(Curve::K256);
        let recipient = PrivateKeyAgreement::generate(Curve::K256);

        let jwe_str = encrypt::authcrypt(
            b"K-256 authcrypt",
            "did:example:alice#k256-key",
            &sender,
            &[("did:example:bob#k256-key", &recipient.public_key())],
        )
        .unwrap();

        let result = decrypt_bound(
            &jwe_str,
            "did:example:bob#k256-key",
            &recipient,
            Some(SenderKey::new(
                "did:example:alice#k256-key",
                &sender.public_key(),
            )),
        )
        .unwrap();

        assert_eq!(result.plaintext, b"K-256 authcrypt");
        assert!(result.authenticated);
    }

    #[test]
    fn anoncrypt_roundtrip_p256() {
        let recipient = PrivateKeyAgreement::generate(Curve::P256);

        let jwe_str = encrypt::anoncrypt(
            b"P-256 anoncrypt",
            &[("did:example:bob#p256-key", &recipient.public_key())],
        )
        .unwrap();

        let result = decrypt_bound(&jwe_str, "did:example:bob#p256-key", &recipient, None).unwrap();

        assert_eq!(result.plaintext, b"P-256 anoncrypt");
        assert!(!result.authenticated);
    }

    #[test]
    fn multi_recipient_anoncrypt_x25519() {
        let r1 = PrivateKeyAgreement::generate(Curve::X25519);
        let r2 = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe_str = encrypt::anoncrypt(
            b"multi-recipient anoncrypt",
            &[
                ("did:example:bob#key-1", &r1.public_key()),
                ("did:example:carol#key-1", &r2.public_key()),
            ],
        )
        .unwrap();

        // Both recipients should be able to decrypt
        let result1 = decrypt_bound(&jwe_str, "did:example:bob#key-1", &r1, None).unwrap();
        assert_eq!(result1.plaintext, b"multi-recipient anoncrypt");
        assert!(!result1.authenticated);

        let result2 = decrypt_bound(&jwe_str, "did:example:carol#key-1", &r2, None).unwrap();
        assert_eq!(result2.plaintext, b"multi-recipient anoncrypt");
    }

    #[test]
    fn multi_recipient_authcrypt_p256() {
        let sender = PrivateKeyAgreement::generate(Curve::P256);
        let r1 = PrivateKeyAgreement::generate(Curve::P256);
        let r2 = PrivateKeyAgreement::generate(Curve::P256);

        let jwe_str = encrypt::authcrypt(
            b"multi P-256 authcrypt",
            "did:example:alice#p256",
            &sender,
            &[
                ("did:example:bob#p256", &r1.public_key()),
                ("did:example:carol#p256", &r2.public_key()),
            ],
        )
        .unwrap();

        let result1 = decrypt_bound(
            &jwe_str,
            "did:example:bob#p256",
            &r1,
            Some(SenderKey::new(
                "did:example:alice#p256",
                &sender.public_key(),
            )),
        )
        .unwrap();
        assert_eq!(result1.plaintext, b"multi P-256 authcrypt");
        assert!(result1.authenticated);

        let result2 = decrypt_bound(
            &jwe_str,
            "did:example:carol#p256",
            &r2,
            Some(SenderKey::new(
                "did:example:alice#p256",
                &sender.public_key(),
            )),
        )
        .unwrap();
        assert_eq!(result2.plaintext, b"multi P-256 authcrypt");
        assert!(result2.authenticated);
    }

    #[test]
    fn multi_recipient_authcrypt_k256() {
        let sender = PrivateKeyAgreement::generate(Curve::K256);
        let r1 = PrivateKeyAgreement::generate(Curve::K256);
        let r2 = PrivateKeyAgreement::generate(Curve::K256);

        let jwe_str = encrypt::authcrypt(
            b"multi K-256 authcrypt",
            "did:example:alice#k256",
            &sender,
            &[
                ("did:example:bob#k256", &r1.public_key()),
                ("did:example:carol#k256", &r2.public_key()),
            ],
        )
        .unwrap();

        let result1 = decrypt_bound(
            &jwe_str,
            "did:example:bob#k256",
            &r1,
            Some(SenderKey::new(
                "did:example:alice#k256",
                &sender.public_key(),
            )),
        )
        .unwrap();
        assert_eq!(result1.plaintext, b"multi K-256 authcrypt");

        let result2 = decrypt_bound(
            &jwe_str,
            "did:example:carol#k256",
            &r2,
            Some(SenderKey::new(
                "did:example:alice#k256",
                &sender.public_key(),
            )),
        )
        .unwrap();
        assert_eq!(result2.plaintext, b"multi K-256 authcrypt");
    }

    #[test]
    fn multi_recipient_anoncrypt_p256() {
        let r1 = PrivateKeyAgreement::generate(Curve::P256);
        let r2 = PrivateKeyAgreement::generate(Curve::P256);
        let r3 = PrivateKeyAgreement::generate(Curve::P256);

        let jwe_str = encrypt::anoncrypt(
            b"triple P-256 anoncrypt",
            &[
                ("did:example:a#p256", &r1.public_key()),
                ("did:example:b#p256", &r2.public_key()),
                ("did:example:c#p256", &r3.public_key()),
            ],
        )
        .unwrap();

        for (kid, key) in [
            ("did:example:a#p256", &r1),
            ("did:example:b#p256", &r2),
            ("did:example:c#p256", &r3),
        ] {
            let result = decrypt_bound(&jwe_str, kid, key, None).unwrap();
            assert_eq!(result.plaintext, b"triple P-256 anoncrypt");
        }
    }

    #[test]
    fn multi_recipient_anoncrypt_k256() {
        let r1 = PrivateKeyAgreement::generate(Curve::K256);
        let r2 = PrivateKeyAgreement::generate(Curve::K256);

        let jwe_str = encrypt::anoncrypt(
            b"multi K-256 anoncrypt",
            &[
                ("did:example:bob#k256", &r1.public_key()),
                ("did:example:carol#k256", &r2.public_key()),
            ],
        )
        .unwrap();

        let result1 = decrypt_bound(&jwe_str, "did:example:bob#k256", &r1, None).unwrap();
        assert_eq!(result1.plaintext, b"multi K-256 anoncrypt");

        let result2 = decrypt_bound(&jwe_str, "did:example:carol#k256", &r2, None).unwrap();
        assert_eq!(result2.plaintext, b"multi K-256 anoncrypt");
    }

    #[test]
    fn cross_curve_authcrypt_fails() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient = PrivateKeyAgreement::generate(Curve::P256);

        let result = encrypt::authcrypt(
            b"cross-curve",
            "did:example:alice#x25519",
            &sender,
            &[("did:example:bob#p256", &recipient.public_key())],
        );

        // Sender (X25519) and ephemeral must match recipient curve (P256),
        // so the ECDH should fail
        assert!(result.is_err());
    }

    #[test]
    fn cross_curve_anoncrypt_recipients_fails() {
        let r1 = PrivateKeyAgreement::generate(Curve::X25519);
        let r2 = PrivateKeyAgreement::generate(Curve::P256);

        let result = encrypt::anoncrypt(
            b"mixed curves",
            &[
                ("did:example:bob#x25519", &r1.public_key()),
                ("did:example:carol#p256", &r2.public_key()),
            ],
        );

        assert!(result.is_err());
    }

    #[test]
    fn authcrypt_wrong_sender_key_fails() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let wrong_sender = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe_str = encrypt::authcrypt(
            b"secret",
            "did:example:alice#key-1",
            &sender,
            &[("did:example:bob#key-1", &recipient.public_key())],
        )
        .unwrap();

        // Decrypt with wrong sender public key should fail
        let result = decrypt_bound(
            &jwe_str,
            "did:example:bob#key-1",
            &recipient,
            Some(SenderKey::new(
                "did:example:alice#key-1",
                &wrong_sender.public_key(),
            )),
        );
        assert!(result.is_err());
    }

    #[test]
    fn authcrypt_large_payload() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let payload = vec![0x42u8; 100_000]; // 100KB payload

        let jwe_str = encrypt::authcrypt(
            &payload,
            "did:example:alice#key-1",
            &sender,
            &[("did:example:bob#key-1", &recipient.public_key())],
        )
        .unwrap();

        let result = decrypt_bound(
            &jwe_str,
            "did:example:bob#key-1",
            &recipient,
            Some(SenderKey::new(
                "did:example:alice#key-1",
                &sender.public_key(),
            )),
        )
        .unwrap();

        assert_eq!(result.plaintext, payload);
    }

    #[test]
    fn wrong_recipient_key_fails() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let wrong = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe_str = encrypt::authcrypt(
            b"secret",
            "did:example:alice#key-1",
            &sender,
            &[("did:example:bob#key-1", &recipient.public_key())],
        )
        .unwrap();

        assert!(
            decrypt_bound(
                &jwe_str,
                "did:example:bob#key-1",
                &wrong,
                Some(SenderKey::new(
                    "did:example:alice#key-1",
                    &sender.public_key()
                )),
            )
            .is_err()
        );
    }

    // ── #322: the pre-0.14 (unprefixed-tag) KEK is no longer accepted ──

    /// Guards the rejection tests below: if the hand-written KDF in
    /// `sender_kek_1pu_for_test` drifted, the "legacy" JWE would be rejected
    /// for the wrong reason and the tests would pass vacuously.
    #[test]
    fn kek_helper_matches_conformant_derivation() {
        for curve in [Curve::X25519, Curve::P256] {
            let sender = PrivateKeyAgreement::generate(curve);
            let recipient = PrivateKeyAgreement::generate(curve).public_key();
            let ephemeral = EphemeralKeyPair::generate(curve);
            let (apu, apv, tag) = (b"alice".as_slice(), b"bob".as_slice(), [7u8; 32]);
            let expected =
                ecdh::derive_sender_key_1pu(&ephemeral, &sender, &recipient, apu, apv, &tag)
                    .unwrap();
            let prefixed = encrypt::sender_kek_1pu_for_test(
                &ephemeral, &sender, &recipient, apu, apv, &tag, true,
            )
            .unwrap();
            let legacy = encrypt::sender_kek_1pu_for_test(
                &ephemeral, &sender, &recipient, apu, apv, &tag, false,
            )
            .unwrap();
            assert_eq!(*prefixed, *expected);
            assert_ne!(*legacy, *expected);
        }
    }

    fn legacy_sender_is_rejected(curve: Curve) {
        let sender = PrivateKeyAgreement::generate(curve);
        let recipient = PrivateKeyAgreement::generate(curve);

        let jwe_str = encrypt::authcrypt_legacy(
            b"from a legacy peer",
            "did:example:alice#key-1",
            &sender,
            "did:example:bob#key-1",
            &recipient.public_key(),
        )
        .unwrap();

        assert!(
            decrypt_bound(
                &jwe_str,
                "did:example:bob#key-1",
                &recipient,
                Some(SenderKey::new(
                    "did:example:alice#key-1",
                    &sender.public_key()
                )),
            )
            .is_err()
        );
    }

    #[test]
    fn legacy_kek_rejected_x25519() {
        legacy_sender_is_rejected(Curve::X25519);
    }

    #[test]
    fn legacy_kek_rejected_p256() {
        legacy_sender_is_rejected(Curve::P256);
    }

    #[test]
    fn legacy_kek_rejected_k256() {
        legacy_sender_is_rejected(Curve::K256);
    }

    // ── sender key binding: `skid`, `apu` and the supplied key must agree ──

    const ALICE: &str = "did:example:alice#key-1";
    const MALLORY: &str = "did:example:mallory#key-1";
    const BOB: &str = "did:example:bob#key-1";

    fn assert_sender_binding_error(result: Result<DecryptedJwe, DIDCommError>) {
        match result {
            Err(DIDCommError::SenderKeyBinding(_)) => {}
            Err(other) => panic!("expected SenderKeyBinding, got {other:?}"),
            Ok(_) => panic!("expected SenderKeyBinding, but the JWE decrypted"),
        }
    }

    /// `skid` names the key that decrypts; `apu` names someone else. The
    /// message decrypts under the `skid` key, so only the binding check stops
    /// it from being reported as sent by the `apu` party.
    #[test]
    fn authcrypt_apu_naming_another_sender_is_rejected() {
        let mallory = PrivateKeyAgreement::generate(Curve::X25519);
        let bob = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe = encrypt::authcrypt_with_party_info(
            b"hi",
            Some(MALLORY),
            Some(ALICE),
            &mallory,
            BOB,
            &bob.public_key(),
        )
        .unwrap();

        assert_sender_binding_error(decrypt_bound(
            &jwe,
            BOB,
            &bob,
            Some(SenderKey::new(MALLORY, &mallory.public_key())),
        ));
        assert_eq!(
            authcrypt_sender_kid(&jwe).unwrap_err().to_string(),
            "authcrypt sender key binding failed: authcrypt `apu` does not encode the `skid`"
        );
    }

    #[test]
    fn authcrypt_skid_naming_another_sender_is_rejected() {
        let mallory = PrivateKeyAgreement::generate(Curve::X25519);
        let alice = PrivateKeyAgreement::generate(Curve::X25519);
        let bob = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe = encrypt::authcrypt_with_party_info(
            b"hi",
            Some(ALICE),
            Some(MALLORY),
            &mallory,
            BOB,
            &bob.public_key(),
        )
        .unwrap();

        for sender in [
            SenderKey::new(ALICE, &alice.public_key()),
            SenderKey::new(MALLORY, &mallory.public_key()),
        ] {
            assert_sender_binding_error(decrypt_bound(&jwe, BOB, &bob, Some(sender)));
        }
        assert!(authcrypt_sender_kid(&jwe).is_err());
    }

    #[test]
    fn authcrypt_without_skid_is_rejected() {
        let alice = PrivateKeyAgreement::generate(Curve::X25519);
        let bob = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe = encrypt::authcrypt_with_party_info(
            b"hi",
            None,
            Some(ALICE),
            &alice,
            BOB,
            &bob.public_key(),
        )
        .unwrap();

        assert_sender_binding_error(decrypt_bound(
            &jwe,
            BOB,
            &bob,
            Some(SenderKey::new(ALICE, &alice.public_key())),
        ));
        assert!(authcrypt_sender_kid(&jwe).is_err());
    }

    #[test]
    fn authcrypt_without_apu_is_rejected() {
        let alice = PrivateKeyAgreement::generate(Curve::X25519);
        let bob = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe = encrypt::authcrypt_with_party_info(
            b"hi",
            Some(ALICE),
            None,
            &alice,
            BOB,
            &bob.public_key(),
        )
        .unwrap();

        assert_sender_binding_error(decrypt_bound(
            &jwe,
            BOB,
            &bob,
            Some(SenderKey::new(ALICE, &alice.public_key())),
        ));
        assert!(authcrypt_sender_kid(&jwe).is_err());
    }

    #[test]
    fn authcrypt_with_empty_skid_is_rejected() {
        let alice = PrivateKeyAgreement::generate(Curve::X25519);
        let bob = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe = encrypt::authcrypt_with_party_info(
            b"hi",
            Some(""),
            Some(""),
            &alice,
            BOB,
            &bob.public_key(),
        )
        .unwrap();

        assert_sender_binding_error(decrypt_bound(
            &jwe,
            BOB,
            &bob,
            Some(SenderKey::new("", &alice.public_key())),
        ));
    }

    /// The caller resolved a key for one sender, but the message names
    /// another. Refused before any key agreement, whichever key was passed.
    #[test]
    fn authcrypt_sender_key_for_a_different_kid_is_rejected() {
        let alice = PrivateKeyAgreement::generate(Curve::X25519);
        let bob = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe = encrypt::authcrypt(b"hi", ALICE, &alice, &[(BOB, &bob.public_key())]).unwrap();

        assert_sender_binding_error(decrypt_bound(
            &jwe,
            BOB,
            &bob,
            Some(SenderKey::new(MALLORY, &alice.public_key())),
        ));
    }

    #[test]
    fn authcrypt_without_sender_key_is_rejected() {
        let alice = PrivateKeyAgreement::generate(Curve::X25519);
        let bob = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe = encrypt::authcrypt(b"hi", ALICE, &alice, &[(BOB, &bob.public_key())]).unwrap();

        assert_sender_binding_error(decrypt_bound(&jwe, BOB, &bob, None));
    }

    #[test]
    fn authcrypt_reports_the_bound_skid() {
        let alice = PrivateKeyAgreement::generate(Curve::X25519);
        let bob = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe = encrypt::authcrypt(b"hi", ALICE, &alice, &[(BOB, &bob.public_key())]).unwrap();

        assert_eq!(authcrypt_sender_kid(&jwe).unwrap().as_deref(), Some(ALICE));
        let result = decrypt_bound(
            &jwe,
            BOB,
            &bob,
            Some(SenderKey::new(ALICE, &alice.public_key())),
        )
        .unwrap();
        assert!(result.authenticated);
        assert_eq!(result.sender_kid.as_deref(), Some(ALICE));
    }

    /// Anoncrypt has no sender: no `skid` is required, a supplied sender key
    /// is ignored, and no sender is reported.
    #[test]
    fn anoncrypt_is_unaffected_by_sender_binding() {
        let alice = PrivateKeyAgreement::generate(Curve::X25519);
        let bob = PrivateKeyAgreement::generate(Curve::X25519);

        let jwe = encrypt::anoncrypt(b"anon", &[(BOB, &bob.public_key())]).unwrap();

        assert_eq!(authcrypt_sender_kid(&jwe).unwrap(), None);
        for sender in [None, Some(SenderKey::new(MALLORY, &alice.public_key()))] {
            let result = decrypt_bound(&jwe, BOB, &bob, sender).unwrap();
            assert_eq!(result.plaintext, b"anon");
            assert!(!result.authenticated);
            assert_eq!(result.sender_kid, None);
        }
    }
}
