//! Hybrid ECDH + ML-KEM-768 key derivation for the opt-in post-quantum
//! DIDComm envelope (`jose` + `ml-kem` features).
//!
//! **Not a JOSE or DIDComm standard.** These `alg` values are an Affinidi
//! extension, used only between parties whose DID documents both advertise
//! an ML-KEM-768 key and the `didcomm/v2;env=pq-hybrid` profile. The classical
//! derivations in [`super::ecdh`] are untouched.
//!
//! # Construction
//!
//! Each recipient gets a fresh ML-KEM-768 encapsulation alongside the usual
//! ECDH step, and the two shared secrets are concatenated before the Concat
//! KDF — the "Z' = Z ‖ T" hybrid that NIST SP 800-56C rev 2 §2 permits:
//!
//! - anoncrypt (`ECDH-ES+MLKEM768+A256KW`): `Z = Ze ‖ K`
//! - authcrypt (`ECDH-1PU+MLKEM768+A256KW`): `Z = Ze ‖ Zs ‖ K`
//!
//! The KEK is confidential while either the curve or ML-KEM holds. Sender
//! authentication stays the classical 1PU static-static term `Zs`: a future
//! quantum adversary cannot use it to forge a message after the fact.
//!
//! The final, length-prefixed OtherInfo field (the one ECDH-1PU uses for the
//! content tag) carries `SHA-256(ct) ‖ cc_tag`, where `ct` is this
//! recipient's ML-KEM ciphertext and `cc_tag` is the content tag (empty for
//! anoncrypt). That binds the KEK to the exact ciphertext the recipient
//! decapsulated. The hash is fixed-length, so the field parses unambiguously.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::ml_kem::SHARED_SECRET_LEN;

use super::concat_kdf::concat_kdf_1pu;
use super::key_agreement::{EphemeralKeyPair, PrivateKeyAgreement, PublicKeyAgreement};

/// JOSE `alg` for hybrid anoncrypt.
pub const ALG_ANONCRYPT_PQ: &str = "ECDH-ES+MLKEM768+A256KW";
/// JOSE `alg` for hybrid authcrypt.
pub const ALG_AUTHCRYPT_PQ: &str = "ECDH-1PU+MLKEM768+A256KW";

type PqSecret = [u8; SHARED_SECRET_LEN];

fn joined(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut z = Zeroizing::new(Vec::with_capacity(parts.iter().map(|p| p.len()).sum()));
    for part in parts {
        z.extend_from_slice(part);
    }
    z
}

fn binding(mlkem_ct: &[u8], cc_tag: &[u8]) -> Vec<u8> {
    let mut out = Sha256::digest(mlkem_ct).to_vec();
    out.extend_from_slice(cc_tag);
    out
}

fn kek_256(kek: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let kek: [u8; 32] = kek
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::KeyAgreement("derived key wrong size".into()))?;
    Ok(Zeroizing::new(kek))
}

/// Sender-side hybrid anoncrypt KEK for one recipient.
pub fn derive_sender_key_es_pq(
    ephemeral: &EphemeralKeyPair,
    recipient_public: &PublicKeyAgreement,
    pq_secret: &PqSecret,
    mlkem_ct: &[u8],
    apu: &[u8],
    apv: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let ze = ephemeral.private.diffie_hellman(recipient_public)?;
    let z = joined(&[&ze, pq_secret]);
    kek_256(concat_kdf_1pu(
        &z,
        ALG_ANONCRYPT_PQ.as_bytes(),
        apu,
        apv,
        256,
        &binding(mlkem_ct, &[]),
    )?)
}

/// Recipient-side hybrid anoncrypt KEK.
pub fn derive_recipient_key_es_pq(
    recipient_private: &PrivateKeyAgreement,
    ephemeral_public: &PublicKeyAgreement,
    pq_secret: &PqSecret,
    mlkem_ct: &[u8],
    apu: &[u8],
    apv: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let ze = recipient_private.diffie_hellman(ephemeral_public)?;
    let z = joined(&[&ze, pq_secret]);
    kek_256(concat_kdf_1pu(
        &z,
        ALG_ANONCRYPT_PQ.as_bytes(),
        apu,
        apv,
        256,
        &binding(mlkem_ct, &[]),
    )?)
}

/// Sender-side hybrid authcrypt KEK for one recipient.
#[allow(clippy::too_many_arguments)]
pub fn derive_sender_key_1pu_pq(
    ephemeral: &EphemeralKeyPair,
    sender_private: &PrivateKeyAgreement,
    recipient_public: &PublicKeyAgreement,
    pq_secret: &PqSecret,
    mlkem_ct: &[u8],
    apu: &[u8],
    apv: &[u8],
    cc_tag: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let ze = ephemeral.private.diffie_hellman(recipient_public)?;
    let zs = sender_private.diffie_hellman(recipient_public)?;
    let z = joined(&[&ze, &zs, pq_secret]);
    kek_256(concat_kdf_1pu(
        &z,
        ALG_AUTHCRYPT_PQ.as_bytes(),
        apu,
        apv,
        256,
        &binding(mlkem_ct, cc_tag),
    )?)
}

/// Recipient-side hybrid authcrypt KEK.
#[allow(clippy::too_many_arguments)]
pub fn derive_recipient_key_1pu_pq(
    recipient_private: &PrivateKeyAgreement,
    sender_public: &PublicKeyAgreement,
    ephemeral_public: &PublicKeyAgreement,
    pq_secret: &PqSecret,
    mlkem_ct: &[u8],
    apu: &[u8],
    apv: &[u8],
    cc_tag: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let ze = recipient_private.diffie_hellman(ephemeral_public)?;
    let zs = recipient_private.diffie_hellman(sender_public)?;
    let z = joined(&[&ze, &zs, pq_secret]);
    kek_256(concat_kdf_1pu(
        &z,
        ALG_AUTHCRYPT_PQ.as_bytes(),
        apu,
        apv,
        256,
        &binding(mlkem_ct, cc_tag),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::key_agreement::Curve;
    use crate::ml_kem::MlKem768PrivateKey;

    #[test]
    fn anoncrypt_sender_and_recipient_agree() {
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let pq = MlKem768PrivateKey::generate();
        let eph = EphemeralKeyPair::generate(Curve::X25519);
        let (ct, k) = pq.public_key().encapsulate();

        let send =
            derive_sender_key_es_pq(&eph, &recipient.public_key(), &k, &ct, b"", b"apv").unwrap();
        let k2 = pq.decapsulate(&ct).unwrap();
        let recv =
            derive_recipient_key_es_pq(&recipient, &eph.public, &k2, &ct, b"", b"apv").unwrap();
        assert_eq!(*send, *recv);
    }

    #[test]
    fn authcrypt_sender_and_recipient_agree_and_bind_every_input() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let pq = MlKem768PrivateKey::generate();
        let eph = EphemeralKeyPair::generate(Curve::X25519);
        let (ct, k) = pq.public_key().encapsulate();

        let send = derive_sender_key_1pu_pq(
            &eph,
            &sender,
            &recipient.public_key(),
            &k,
            &ct,
            b"apu",
            b"apv",
            b"tag",
        )
        .unwrap();
        let recv = derive_recipient_key_1pu_pq(
            &recipient,
            &sender.public_key(),
            &eph.public,
            &k,
            &ct,
            b"apu",
            b"apv",
            b"tag",
        )
        .unwrap();
        assert_eq!(*send, *recv);

        // A different PQ secret, ciphertext or content tag changes the KEK.
        let other_k = [9u8; 32];
        let mut other_ct = ct.clone();
        other_ct[0] ^= 1;
        for (kk, cc, tag) in [
            (&other_k, &ct, &b"tag"[..]),
            (&k, &other_ct, &b"tag"[..]),
            (&k, &ct, &b"tah"[..]),
        ] {
            let kek = derive_recipient_key_1pu_pq(
                &recipient,
                &sender.public_key(),
                &eph.public,
                kk,
                cc,
                b"apu",
                b"apv",
                tag,
            )
            .unwrap();
            assert_ne!(*kek, *send);
        }
    }

    #[test]
    fn hybrid_kek_differs_from_the_classical_one() {
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let eph = EphemeralKeyPair::generate(Curve::X25519);
        let classical =
            super::super::ecdh::derive_sender_key(&eph, &recipient.public_key(), b"", b"apv")
                .unwrap();
        let hybrid = derive_sender_key_es_pq(
            &eph,
            &recipient.public_key(),
            &[0u8; 32],
            &[0u8; 1088],
            b"",
            b"apv",
        )
        .unwrap();
        assert_ne!(*classical, *hybrid);
    }
}
