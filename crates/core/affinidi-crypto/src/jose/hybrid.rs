//! Hybrid ECDH + ML-KEM key derivation for the opt-in post-quantum
//! DIDComm envelope (`jose` + `ml-kem` features).
//!
//! **Not a JOSE or DIDComm standard.** These `alg` values are an Affinidi
//! extension, used only between parties whose DID documents both advertise
//! an ML-KEM key and the `didcomm/v2;env=pq-hybrid` profile. The classical
//! derivations in [`super::ecdh`] are untouched.
//!
//! There is one pair of `alg` values per ML-KEM parameter set
//! ([`ParameterSet`]); the `alg` is the Concat KDF AlgorithmID, so a KEK
//! derived for one set never matches the other. The un-suffixed functions and
//! constants are ML-KEM-768; the `_for` functions take the set.
//!
//! # Construction
//!
//! Each recipient gets a fresh ML-KEM encapsulation alongside the usual
//! ECDH step, and the two shared secrets are concatenated before the Concat
//! KDF — the "Z' = Z ‖ T" hybrid that NIST SP 800-56C rev 2 §2 permits:
//!
//! - anoncrypt (`ECDH-ES+MLKEM768+A256KW`, `ECDH-ES+MLKEM1024+A256KW`):
//!   `Z = Ze ‖ K`
//! - authcrypt (`ECDH-1PU+MLKEM768+A256KW`, `ECDH-1PU+MLKEM1024+A256KW`):
//!   `Z = Ze ‖ Zs ‖ K`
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
use crate::ml_kem::{ParameterSet, SHARED_SECRET_LEN};

use super::concat_kdf::concat_kdf_1pu;
use super::key_agreement::{EphemeralKeyPair, PrivateKeyAgreement, PublicKeyAgreement};

/// JOSE `alg` for hybrid anoncrypt with ML-KEM-768.
pub const ALG_ANONCRYPT_PQ: &str = "ECDH-ES+MLKEM768+A256KW";
/// JOSE `alg` for hybrid authcrypt with ML-KEM-768.
pub const ALG_AUTHCRYPT_PQ: &str = "ECDH-1PU+MLKEM768+A256KW";
/// JOSE `alg` for hybrid anoncrypt with ML-KEM-1024.
pub const ALG_ANONCRYPT_PQ_1024: &str = "ECDH-ES+MLKEM1024+A256KW";
/// JOSE `alg` for hybrid authcrypt with ML-KEM-1024.
pub const ALG_AUTHCRYPT_PQ_1024: &str = "ECDH-1PU+MLKEM1024+A256KW";

/// The hybrid anoncrypt `alg` for `set`.
pub fn anoncrypt_alg(set: ParameterSet) -> &'static str {
    match set {
        ParameterSet::MlKem768 => ALG_ANONCRYPT_PQ,
        ParameterSet::MlKem1024 => ALG_ANONCRYPT_PQ_1024,
    }
}

/// The hybrid authcrypt `alg` for `set`.
pub fn authcrypt_alg(set: ParameterSet) -> &'static str {
    match set {
        ParameterSet::MlKem768 => ALG_AUTHCRYPT_PQ,
        ParameterSet::MlKem1024 => ALG_AUTHCRYPT_PQ_1024,
    }
}

/// The ML-KEM set and mode of a hybrid `alg`: `Some((set, true))` for
/// authcrypt, `Some((set, false))` for anoncrypt, `None` for any other `alg`.
pub fn parse_alg(alg: &str) -> Option<(ParameterSet, bool)> {
    ParameterSet::ALL.iter().copied().find_map(|set| {
        if alg == authcrypt_alg(set) {
            Some((set, true))
        } else if alg == anoncrypt_alg(set) {
            Some((set, false))
        } else {
            None
        }
    })
}

type PqSecret = [u8; SHARED_SECRET_LEN];

fn joined(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut z = Zeroizing::new(Vec::with_capacity(parts.iter().map(|p| p.len()).sum()));
    for part in parts {
        z.extend_from_slice(part);
    }
    z
}

/// The KDF's SuppPrivInfo: `SHA-256(mlkem_ct) || cc_tag`. Refuses a
/// ciphertext of the wrong length for `set`, so this does not depend on the
/// caller having decapsulated (which checks the same) first.
fn binding(set: ParameterSet, mlkem_ct: &[u8], cc_tag: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if mlkem_ct.len() != set.ciphertext_len() {
        return Err(CryptoError::KeyAgreement(format!(
            "{set} ciphertext must be {} bytes, got {}",
            set.ciphertext_len(),
            mlkem_ct.len()
        )));
    }
    let mut out = Sha256::digest(mlkem_ct).to_vec();
    out.extend_from_slice(cc_tag);
    Ok(out)
}

fn kek_256(kek: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let kek: [u8; 32] = kek
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::KeyAgreement("derived key wrong size".into()))?;
    Ok(Zeroizing::new(kek))
}

/// Sender-side hybrid anoncrypt KEK for one recipient (ML-KEM-768).
pub fn derive_sender_key_es_pq(
    ephemeral: &EphemeralKeyPair,
    recipient_public: &PublicKeyAgreement,
    pq_secret: &PqSecret,
    mlkem_ct: &[u8],
    apu: &[u8],
    apv: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    derive_sender_key_es_pq_for(
        ParameterSet::MlKem768,
        ephemeral,
        recipient_public,
        pq_secret,
        mlkem_ct,
        apu,
        apv,
    )
}

/// Sender-side hybrid anoncrypt KEK for one recipient, for the ML-KEM `set`.
pub fn derive_sender_key_es_pq_for(
    set: ParameterSet,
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
        anoncrypt_alg(set).as_bytes(),
        apu,
        apv,
        256,
        &binding(set, mlkem_ct, &[])?,
    )?)
}

/// Recipient-side hybrid anoncrypt KEK (ML-KEM-768).
pub fn derive_recipient_key_es_pq(
    recipient_private: &PrivateKeyAgreement,
    ephemeral_public: &PublicKeyAgreement,
    pq_secret: &PqSecret,
    mlkem_ct: &[u8],
    apu: &[u8],
    apv: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    derive_recipient_key_es_pq_for(
        ParameterSet::MlKem768,
        recipient_private,
        ephemeral_public,
        pq_secret,
        mlkem_ct,
        apu,
        apv,
    )
}

/// Recipient-side hybrid anoncrypt KEK, for the ML-KEM `set`.
pub fn derive_recipient_key_es_pq_for(
    set: ParameterSet,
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
        anoncrypt_alg(set).as_bytes(),
        apu,
        apv,
        256,
        &binding(set, mlkem_ct, &[])?,
    )?)
}

/// Sender-side hybrid authcrypt KEK for one recipient (ML-KEM-768).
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
    derive_sender_key_1pu_pq_for(
        ParameterSet::MlKem768,
        ephemeral,
        sender_private,
        recipient_public,
        pq_secret,
        mlkem_ct,
        apu,
        apv,
        cc_tag,
    )
}

/// Sender-side hybrid authcrypt KEK for one recipient, for the ML-KEM `set`.
#[allow(clippy::too_many_arguments)]
pub fn derive_sender_key_1pu_pq_for(
    set: ParameterSet,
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
        authcrypt_alg(set).as_bytes(),
        apu,
        apv,
        256,
        &binding(set, mlkem_ct, cc_tag)?,
    )?)
}

/// Recipient-side hybrid authcrypt KEK (ML-KEM-768).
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
    derive_recipient_key_1pu_pq_for(
        ParameterSet::MlKem768,
        recipient_private,
        sender_public,
        ephemeral_public,
        pq_secret,
        mlkem_ct,
        apu,
        apv,
        cc_tag,
    )
}

/// Recipient-side hybrid authcrypt KEK, for the ML-KEM `set`.
#[allow(clippy::too_many_arguments)]
pub fn derive_recipient_key_1pu_pq_for(
    set: ParameterSet,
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
        authcrypt_alg(set).as_bytes(),
        apu,
        apv,
        256,
        &binding(set, mlkem_ct, cc_tag)?,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::key_agreement::Curve;
    use crate::ml_kem::{MlKem768PrivateKey, MlKem1024PrivateKey};

    /// Every KEK derivation refuses a ciphertext of the wrong length for its
    /// set, without relying on an earlier decapsulation to have checked it.
    #[test]
    fn kek_derivation_refuses_a_ciphertext_of_the_wrong_length() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let eph = EphemeralKeyPair::generate(Curve::X25519);
        let (ct1024, k) = MlKem1024PrivateKey::generate().public_key().encapsulate();
        let (ct768, _) = MlKem768PrivateKey::generate().public_key().encapsulate();
        let truncated = &ct1024[..ct1024.len() - 1];
        let r = recipient.public_key();
        let s = sender.public_key();
        for (set, ct) in [
            (ParameterSet::MlKem768, &ct1024[..]),
            (ParameterSet::MlKem1024, &ct768[..]),
            (ParameterSet::MlKem1024, truncated),
            (ParameterSet::MlKem1024, &[][..]),
        ] {
            assert!(derive_sender_key_es_pq_for(set, &eph, &r, &k, ct, b"", b"apv").is_err());
            assert!(
                derive_recipient_key_es_pq_for(set, &recipient, &eph.public, &k, ct, b"", b"apv")
                    .is_err()
            );
            assert!(
                derive_sender_key_1pu_pq_for(set, &eph, &sender, &r, &k, ct, b"apu", b"apv", b"t")
                    .is_err()
            );
            assert!(
                derive_recipient_key_1pu_pq_for(
                    set,
                    &recipient,
                    &s,
                    &eph.public,
                    &k,
                    ct,
                    b"apu",
                    b"apv",
                    b"t"
                )
                .is_err()
            );
        }
        // The right length for the set is accepted.
        assert!(
            derive_sender_key_es_pq_for(
                ParameterSet::MlKem1024,
                &eph,
                &r,
                &k,
                &ct1024,
                b"",
                b"apv"
            )
            .is_ok()
        );
    }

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

    #[test]
    fn mlkem1024_authcrypt_agrees_and_its_alg_separates_it_from_768() {
        let sender = PrivateKeyAgreement::generate(Curve::X25519);
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let pq = MlKem1024PrivateKey::generate();
        let eph = EphemeralKeyPair::generate(Curve::X25519);
        let (ct, k) = pq.public_key().encapsulate();
        let derive = |set| {
            derive_sender_key_1pu_pq_for(
                set,
                &eph,
                &sender,
                &recipient.public_key(),
                &k,
                &ct,
                b"apu",
                b"apv",
                b"tag",
            )
        };
        let send = derive(ParameterSet::MlKem1024).unwrap();
        let k2 = pq.decapsulate(&ct).unwrap();
        let recv = derive_recipient_key_1pu_pq_for(
            ParameterSet::MlKem1024,
            &recipient,
            &sender.public_key(),
            &eph.public,
            &k2,
            &ct,
            b"apu",
            b"apv",
            b"tag",
        )
        .unwrap();
        assert_eq!(*send, *recv);
        // A 1024 ciphertext cannot be derived under 768 at all (wrong length);
        // the alg is also the KDF AlgorithmID, which the envelope tests cover.
        assert!(derive(ParameterSet::MlKem768).is_err());
    }

    #[test]
    fn mlkem1024_anoncrypt_agrees() {
        let recipient = PrivateKeyAgreement::generate(Curve::X25519);
        let pq = MlKem1024PrivateKey::generate();
        let eph = EphemeralKeyPair::generate(Curve::X25519);
        let (ct, k) = pq.public_key().encapsulate();
        let send = derive_sender_key_es_pq_for(
            ParameterSet::MlKem1024,
            &eph,
            &recipient.public_key(),
            &k,
            &ct,
            b"",
            b"apv",
        )
        .unwrap();
        let recv = derive_recipient_key_es_pq_for(
            ParameterSet::MlKem1024,
            &recipient,
            &eph.public,
            &pq.decapsulate(&ct).unwrap(),
            &ct,
            b"",
            b"apv",
        )
        .unwrap();
        assert_eq!(*send, *recv);
    }

    #[test]
    fn parse_alg_maps_every_hybrid_alg() {
        assert_eq!(
            parse_alg(ALG_AUTHCRYPT_PQ_1024),
            Some((ParameterSet::MlKem1024, true))
        );
        assert_eq!(
            parse_alg(ALG_ANONCRYPT_PQ_1024),
            Some((ParameterSet::MlKem1024, false))
        );
        assert_eq!(
            parse_alg(ALG_AUTHCRYPT_PQ),
            Some((ParameterSet::MlKem768, true))
        );
        assert_eq!(
            parse_alg(ALG_ANONCRYPT_PQ),
            Some((ParameterSet::MlKem768, false))
        );
        assert_eq!(parse_alg("ECDH-1PU+A256KW"), None);
    }
}
