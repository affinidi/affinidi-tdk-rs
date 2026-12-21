//! JWE envelope structures — wire-compatible with the DIDComm v2.1 spec
//! and the existing affinidi-messaging-didcomm crate.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::DIDCommError;

/// JOSE `alg` for DIDComm authcrypt.
pub const ALG_AUTHCRYPT: &str = "ECDH-1PU+A256KW";
/// JOSE `alg` for DIDComm anoncrypt.
pub const ALG_ANONCRYPT: &str = "ECDH-ES+A256KW";

/// JOSE `alg` for hybrid post-quantum authcrypt (ECDH-1PU + ML-KEM-768).
///
/// An Affinidi extension, not part of DIDComm v2.1: sent only to recipients
/// whose DID document advertises an ML-KEM-768 key and the
/// [`PQ_HYBRID_PROFILE`] accept profile. Every other message keeps the
/// standard `alg` values above.
pub const ALG_AUTHCRYPT_PQ: &str = "ECDH-1PU+MLKEM768+A256KW";
/// JOSE `alg` for hybrid post-quantum anoncrypt (ECDH-ES + ML-KEM-768).
pub const ALG_ANONCRYPT_PQ: &str = "ECDH-ES+MLKEM768+A256KW";
/// The `accept` entry on a `DIDCommMessaging` service that says the
/// endpoint opens hybrid post-quantum envelopes.
pub const PQ_HYBRID_PROFILE: &str = "didcomm/v2;env=pq-hybrid";

/// JOSE `alg` for hybrid post-quantum authcrypt with ML-KEM-1024 (the CNSA
/// 2.0 parameter set). Same extension and opt-in as [`ALG_AUTHCRYPT_PQ`].
pub const ALG_AUTHCRYPT_PQ_1024: &str = "ECDH-1PU+MLKEM1024+A256KW";
/// JOSE `alg` for hybrid post-quantum anoncrypt with ML-KEM-1024.
pub const ALG_ANONCRYPT_PQ_1024: &str = "ECDH-ES+MLKEM1024+A256KW";

/// JOSE `alg` for HPKE anoncrypt with MLKEM1024-P384, SHAKE256 and AES-256-GCM
/// (`draft-ietf-jose-hpke-pq`, Table 3). Anonymous only; an Affinidi extension to
/// DIDComm v2.1, beside the hybrid algs above. ML-KEM-1024 is the CNSA 2.0
/// parameter set; the P-384 half and SHAKE256 KDF are not, so the suite is not
/// claimed CNSA 2.0 compliant.
pub const ALG_ANONCRYPT_HPKE_10_KE: &str = "HPKE-10-KE";

/// The content encryption algorithm of the `HPKE-10-KE` path.
#[cfg(feature = "post-quantum")]
pub(crate) const CONTENT_ENC: &str = "A256CBC-HS512";

/// Whether `alg` is one of the hybrid post-quantum key-management algorithms.
pub fn is_post_quantum_alg(alg: &str) -> bool {
    pq_alg_is_authcrypt(alg).is_some()
}

/// `Some(true)` for a hybrid authcrypt `alg`, `Some(false)` for a hybrid
/// anoncrypt one, `None` otherwise.
pub(crate) fn pq_alg_is_authcrypt(alg: &str) -> Option<bool> {
    match alg {
        ALG_AUTHCRYPT_PQ | ALG_AUTHCRYPT_PQ_1024 => Some(true),
        ALG_ANONCRYPT_PQ | ALG_ANONCRYPT_PQ_1024 => Some(false),
        _ => None,
    }
}

/// JWE in JSON Serialization (General form).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Jwe {
    /// BASE64URL(UTF8(JWE Protected Header)) — also used as AAD
    pub protected: String,
    /// Array of recipient-specific objects
    pub recipients: Vec<Recipient>,
    /// BASE64URL(JWE Initialization Vector)
    pub iv: String,
    /// BASE64URL(JWE Ciphertext)
    pub ciphertext: String,
    /// BASE64URL(JWE Authentication Tag)
    pub tag: String,
}

/// JWE protected header for DIDComm encrypted messages.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ProtectedHeader {
    /// Media type: "application/didcomm-encrypted+json"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// Key management algorithm: "ECDH-1PU+A256KW" or "ECDH-ES+A256KW"
    pub alg: String,
    /// Content encryption algorithm: "A256CBC-HS512"
    pub enc: String,
    /// Sender KID (authcrypt only)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skid: Option<String>,
    /// BASE64URL(skid) — PartyUInfo
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apu: Option<String>,
    /// BASE64URL(SHA256(sorted recipient kids joined by ".")) — PartyVInfo
    pub apv: String,
    /// Ephemeral public key as JWK
    pub epk: Value,
}

impl ProtectedHeader {
    /// Decode a JWE's base64url `protected` member.
    pub fn from_base64url(protected: &str) -> Result<Self, DIDCommError> {
        let bytes = Base64UrlUnpadded::decode_vec(protected).map_err(|e| {
            DIDCommError::InvalidMessage(format!("invalid protected header base64: {e}"))
        })?;
        serde_json::from_slice(&bytes).map_err(|e| {
            DIDCommError::InvalidMessage(format!("invalid protected header JSON: {e}"))
        })
    }

    /// The sender key id of an authcrypt (ECDH-1PU, classical or hybrid
    /// post-quantum) header, `None` for any other `alg`.
    ///
    /// For ECDH-1PU the header must carry both `skid` and `apu`, `skid` must be
    /// a DID URL with a `#fragment` naming one key, and `apu` must be exactly
    /// `BASE64URL(skid)`. `apu` is the PartyUInfo the key derivation
    /// uses and `skid` is what a recipient resolves the sender key from, so a
    /// header where they differ names two senders and is refused with
    /// [`DIDCommError::SenderKeyBinding`].
    pub fn authcrypt_sender_kid(&self) -> Result<Option<&str>, DIDCommError> {
        if self.alg != ALG_AUTHCRYPT && pq_alg_is_authcrypt(&self.alg) != Some(true) {
            return Ok(None);
        }
        let skid = self.skid.as_deref().ok_or_else(|| {
            DIDCommError::SenderKeyBinding("authcrypt header has no `skid`".into())
        })?;
        if !skid
            .split_once('#')
            .is_some_and(|(did, fragment)| !did.is_empty() && !fragment.is_empty())
        {
            return Err(DIDCommError::SenderKeyBinding(format!(
                "authcrypt `skid` {skid:?} is not a DID URL naming a key (`did#fragment`)"
            )));
        }
        let apu = self.apu.as_deref().ok_or_else(|| {
            DIDCommError::SenderKeyBinding("authcrypt header has no `apu`".into())
        })?;
        let apu_raw = Base64UrlUnpadded::decode_vec(apu)
            .map_err(|e| DIDCommError::SenderKeyBinding(format!("invalid `apu`: {e}")))?;
        if apu_raw != skid.as_bytes() {
            return Err(DIDCommError::SenderKeyBinding(
                "authcrypt `apu` does not encode the `skid`".into(),
            ));
        }
        Ok(Some(skid))
    }
}

/// The protected header of an `HPKE-10-KE` JWE: no `epk` or `apv`, since the
/// per-recipient `ek` carries the encapsulated key and HPKE the context.
#[cfg(feature = "post-quantum")]
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct HpkeProtectedHeader {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    pub alg: String,
    pub enc: String,
}

#[cfg(feature = "post-quantum")]
impl HpkeProtectedHeader {
    pub(crate) fn from_base64url(protected: &str) -> Result<Self, DIDCommError> {
        let bytes = Base64UrlUnpadded::decode_vec(protected).map_err(|e| {
            DIDCommError::InvalidMessage(format!("invalid protected header base64: {e}"))
        })?;
        serde_json::from_slice(&bytes).map_err(|e| {
            DIDCommError::InvalidMessage(format!("invalid protected header JSON: {e}"))
        })
    }
}

/// Per-recipient data in JWE.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// Per-recipient unprotected header
    pub header: PerRecipientHeader,
    /// BASE64URL(JWE Encrypted Key) — wrapped CEK for this recipient
    pub encrypted_key: String,
}

/// Per-recipient header.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PerRecipientHeader {
    /// Recipient KID as DID URL
    pub kid: String,
}

/// The wire shape of a hybrid post-quantum JWE: [`Jwe`] whose per-recipient
/// headers may also carry `pq_kid` and `ek`.
///
/// Crate-private so [`Jwe`] and [`PerRecipientHeader`] keep their public
/// shape. A hybrid envelope parsed into [`Jwe`] loses `pq_kid` and `ek`, so
/// one is forwarded as the string it arrived as, never re-serialized.
/// Decryption reads every envelope through this type: for a classical
/// envelope the two fields are `None`.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct HybridJwe {
    pub protected: String,
    pub recipients: Vec<HybridRecipient>,
    pub iv: String,
    pub ciphertext: String,
    pub tag: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct HybridRecipient {
    pub header: HybridRecipientHeader,
    pub encrypted_key: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct HybridRecipientHeader {
    /// Recipient KID as DID URL (the classical key-agreement key).
    pub kid: String,
    /// Hybrid envelopes only: the recipient's ML-KEM-768 key id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_kid: Option<String>,
    /// Hybrid envelopes: BASE64URL(ML-KEM ciphertext). `HPKE-10-KE`: the HPKE
    /// encapsulated key, 1665 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ek: Option<String>,
}
