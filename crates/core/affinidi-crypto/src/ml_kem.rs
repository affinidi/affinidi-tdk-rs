//! ML-KEM-768 (FIPS 203) key encapsulation.
//!
//! The post-quantum half of the opt-in hybrid DIDComm envelope: a sender
//! encapsulates a fresh 32-byte shared secret to the recipient's ML-KEM-768
//! public key, and the recipient decapsulates it with the private key. That
//! secret is combined with the classical ECDH secret in the JOSE Concat KDF
//! (see `jose::hybrid`), so the result stays confidential while either half is
//! unbroken.
//!
//! Private keys are generated and held as the 64-byte seed `d ‖ z` (FIPS 203
//! §6.1), the form the `ml-kem` crate recommends. A key can also be loaded
//! from, and exported as, the 2400-byte expanded decapsulation key: that is
//! the only ML-KEM private form with a registered multicodec (`mlkem-768-priv`,
//! 0x1314) and the one `@noble/post-quantum` uses, so it is the persistence
//! and interop format. [`MlKem768PrivateKey::from_bytes`] takes either length.
//! Public keys are the
//! 1184-byte FIPS 203 encapsulation key, validated on decode (the §7.2
//! modulus check), so a malformed key is refused before it is used.

use ml_kem::array::Array;
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, KeyExport, Seed};
use rand_10::{RngExt, SeedableRng};
use zeroize::Zeroizing;

use crate::{CryptoError, KeyType, error::Result};

/// Length of an ML-KEM-768 public (encapsulation) key.
pub const PUBLIC_KEY_LEN: usize = 1184;
/// Length of the private-key seed `d ‖ z`.
pub const SEED_LEN: usize = 64;
/// Length of an ML-KEM-768 ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Length of the shared secret.
pub const SHARED_SECRET_LEN: usize = 32;
/// Length of the expanded FIPS 203 decapsulation key (`mlkem-768-priv`).
pub const EXPANDED_PRIVATE_KEY_LEN: usize = 2400;

/// Generated ML-KEM-768 key pair. `private_bytes` is always the 64-byte seed.
#[derive(Clone)]
pub struct KeyPair {
    pub key_type: KeyType,
    pub private_bytes: Vec<u8>,
    pub public_bytes: Vec<u8>,
}

key_pair_hygiene!();

fn os_rng() -> rand_10::rngs::StdRng {
    // Seeded straight from the OS: key seeds and encapsulation randomness must
    // come from a cryptographically secure source.
    rand_10::rngs::StdRng::try_from_rng(&mut rand_10::rngs::SysRng)
        .expect("OS entropy unavailable while seeding key RNG")
}

/// Generates an ML-KEM-768 key pair, optionally from a 64-byte seed.
pub fn generate_ml_kem_768(seed: Option<&[u8; SEED_LEN]>) -> KeyPair {
    let mut raw = Zeroizing::new([0u8; SEED_LEN]);
    match seed {
        Some(s) => raw.copy_from_slice(s),
        None => os_rng().fill(raw.as_mut_slice()),
    }
    let private = MlKem768PrivateKey::from_seed_array(&raw);
    KeyPair {
        key_type: KeyType::MlKem768,
        private_bytes: raw.to_vec(),
        public_bytes: private.public_key().to_bytes(),
    }
}

/// An ML-KEM-768 public (encapsulation) key.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem768PublicKey(EncapsulationKey);

impl std::fmt::Debug for MlKem768PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKem768PublicKey(..)")
    }
}

impl MlKem768PublicKey {
    /// Decodes and validates a 1184-byte FIPS 203 encapsulation key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(CryptoError::KeyError(format!(
                "ML-KEM-768 public key must be {PUBLIC_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let array = Array::try_from(bytes)
            .map_err(|_| CryptoError::KeyError("ML-KEM-768 public key length".into()))?;
        EncapsulationKey::new(&array)
            .map(Self)
            .map_err(|_| CryptoError::KeyError("invalid ML-KEM-768 public key".into()))
    }

    /// The 1184-byte encoded key.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Encapsulates a fresh shared secret to this key: returns the 1088-byte
    /// ciphertext for the recipient and the 32-byte shared secret.
    pub fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>) {
        let (ct, ss) = self.0.encapsulate_with_rng(&mut os_rng());
        let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        secret.copy_from_slice(ss.as_slice());
        (ct.to_vec(), secret)
    }
}

/// An ML-KEM-768 private (decapsulation) key. Wiped on drop.
#[derive(Clone)]
pub struct MlKem768PrivateKey(DecapsulationKey);

impl std::fmt::Debug for MlKem768PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKem768PrivateKey([REDACTED])")
    }
}

impl MlKem768PrivateKey {
    /// Builds the key from its 64-byte seed `d ‖ z`.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let raw: &[u8; SEED_LEN] = seed.try_into().map_err(|_| {
            CryptoError::KeyError(format!(
                "ML-KEM-768 private key seed must be {SEED_LEN} bytes, got {}",
                seed.len()
            ))
        })?;
        Ok(Self::from_seed_array(raw))
    }

    /// Builds the key from either its 64-byte seed or its 2400-byte expanded
    /// FIPS 203 form. The expanded form is validated (its embedded public-key
    /// hash must match).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            SEED_LEN => Self::from_seed(bytes),
            EXPANDED_PRIVATE_KEY_LEN => {
                let array =
                    Zeroizing::new(Array::try_from(bytes).map_err(|_| {
                        CryptoError::KeyError("ML-KEM-768 expanded key length".into())
                    })?);
                // The `ml-kem` crate deprecates the expanded form in favour of
                // seeds, but it is the registered multicodec form and the one
                // other ML-KEM libraries exchange, so it is accepted here.
                #[allow(deprecated)]
                let dk =
                    <DecapsulationKey as ml_kem::ExpandedKeyEncoding>::from_expanded_bytes(&array)
                        .map_err(|_| {
                            CryptoError::KeyError("invalid ML-KEM-768 private key".into())
                        })?;
                Ok(Self(dk))
            }
            n => Err(CryptoError::KeyError(format!(
                "ML-KEM-768 private key must be {SEED_LEN} or {EXPANDED_PRIVATE_KEY_LEN} bytes, got {n}"
            ))),
        }
    }

    /// The 2400-byte expanded FIPS 203 decapsulation key, for persistence
    /// under the `mlkem-768-priv` multicodec. Wiped on drop.
    pub fn to_expanded_bytes(&self) -> Zeroizing<Vec<u8>> {
        #[allow(deprecated)]
        let expanded =
            <DecapsulationKey as ml_kem::ExpandedKeyEncoding>::to_expanded_bytes(&self.0);
        Zeroizing::new(expanded.to_vec())
    }

    fn from_seed_array(seed: &[u8; SEED_LEN]) -> Self {
        let seed = Zeroizing::new(Seed::from(*seed));
        Self(DecapsulationKey::from_seed(*seed))
    }

    /// Generates a new random key.
    pub fn generate() -> Self {
        let mut raw = Zeroizing::new([0u8; SEED_LEN]);
        os_rng().fill(raw.as_mut_slice());
        Self::from_seed_array(&raw)
    }

    /// The matching public key.
    pub fn public_key(&self) -> MlKem768PublicKey {
        MlKem768PublicKey(self.0.encapsulation_key().clone())
    }

    /// Decapsulates a ciphertext. A ciphertext of the wrong length is an
    /// error; a well-formed but wrong ciphertext yields an unrelated secret
    /// (FIPS 203 implicit rejection), which then fails the key unwrap.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>> {
        if ciphertext.len() != CIPHERTEXT_LEN {
            return Err(CryptoError::KeyAgreement(format!(
                "ML-KEM-768 ciphertext must be {CIPHERTEXT_LEN} bytes, got {}",
                ciphertext.len()
            )));
        }
        let ss = self
            .0
            .decapsulate_slice(ciphertext)
            .map_err(|_| CryptoError::KeyAgreement("ML-KEM-768 ciphertext length".into()))?;
        let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        secret.copy_from_slice(ss.as_slice());
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulate_decapsulate_round_trip() {
        let sk = MlKem768PrivateKey::generate();
        let pk = MlKem768PublicKey::from_bytes(&sk.public_key().to_bytes()).unwrap();
        let (ct, k_send) = pk.encapsulate();
        assert_eq!(ct.len(), CIPHERTEXT_LEN);
        let k_recv = sk.decapsulate(&ct).unwrap();
        assert_eq!(*k_send, *k_recv);
    }

    #[test]
    fn seed_is_deterministic() {
        let kp = generate_ml_kem_768(Some(&[7u8; SEED_LEN]));
        let again = generate_ml_kem_768(Some(&[7u8; SEED_LEN]));
        assert_eq!(kp.public_bytes, again.public_bytes);
        assert_eq!(kp.public_bytes.len(), PUBLIC_KEY_LEN);
        assert_eq!(kp.private_bytes.len(), SEED_LEN);
        let sk = MlKem768PrivateKey::from_seed(&kp.private_bytes).unwrap();
        assert_eq!(sk.public_key().to_bytes(), kp.public_bytes);
    }

    #[test]
    fn wrong_key_yields_a_different_secret() {
        let alice = MlKem768PrivateKey::generate();
        let mallory = MlKem768PrivateKey::generate();
        let (ct, k) = alice.public_key().encapsulate();
        assert_ne!(*mallory.decapsulate(&ct).unwrap(), *k);
    }

    #[test]
    fn rejects_bad_lengths() {
        assert!(MlKem768PublicKey::from_bytes(&[0u8; 100]).is_err());
        assert!(MlKem768PrivateKey::from_seed(&[0u8; 32]).is_err());
        let sk = MlKem768PrivateKey::generate();
        assert!(sk.decapsulate(&[0u8; 10]).is_err());
    }

    #[test]
    fn rejects_a_public_key_that_fails_the_modulus_check() {
        // All-0xff coefficients exceed q = 3329, so FIPS 203 §7.2 refuses it.
        assert!(MlKem768PublicKey::from_bytes(&[0xffu8; PUBLIC_KEY_LEN]).is_err());
    }

    #[test]
    fn expanded_form_round_trips_and_decapsulates() {
        let sk = MlKem768PrivateKey::generate();
        let expanded = sk.to_expanded_bytes();
        assert_eq!(expanded.len(), EXPANDED_PRIVATE_KEY_LEN);
        let loaded = MlKem768PrivateKey::from_bytes(&expanded).unwrap();
        assert_eq!(loaded.public_key(), sk.public_key());
        let (ct, k) = sk.public_key().encapsulate();
        assert_eq!(*loaded.decapsulate(&ct).unwrap(), *k);
        assert_eq!(*loaded.to_expanded_bytes(), *expanded);
    }

    #[test]
    fn expanded_form_with_a_tampered_hash_is_refused() {
        let mut expanded = MlKem768PrivateKey::generate().to_expanded_bytes().to_vec();
        // Bytes 2336..2368 hold H(ek); corrupting them must fail validation.
        expanded[2340] ^= 0xff;
        assert!(MlKem768PrivateKey::from_bytes(&expanded).is_err());
    }

    #[test]
    fn debug_redacts_the_private_key() {
        let sk = MlKem768PrivateKey::generate();
        assert!(format!("{sk:?}").contains("REDACTED"));
    }
}
