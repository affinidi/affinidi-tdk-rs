//! ML-KEM-768 and ML-KEM-1024 (FIPS 203) key encapsulation.
//!
//! The post-quantum half of the opt-in hybrid DIDComm envelope: a sender
//! encapsulates a fresh 32-byte shared secret to the recipient's ML-KEM
//! public key, and the recipient decapsulates it with the private key. That
//! secret is combined with the classical ECDH secret in the JOSE Concat KDF
//! (see `jose::hybrid`), so the result stays confidential while either half is
//! unbroken.
//!
//! Private keys are generated and held as the 64-byte seed `d ‖ z` (FIPS 203
//! §6.1), the form the `ml-kem` crate recommends. A key can also be loaded
//! from, and exported as, the expanded decapsulation key (2400 bytes for
//! ML-KEM-768, 3168 for ML-KEM-1024): that is the only ML-KEM private form
//! with a registered multicodec (`mlkem-768-priv` 0x1314, `mlkem-1024-priv`
//! 0x1315) and the one `@noble/post-quantum` uses, so it is the persistence
//! and interop format. `from_bytes` takes either length. Public keys are the
//! FIPS 203 encapsulation key (1184 / 1568 bytes), validated on decode (the
//! §7.2 modulus check), so a malformed key is refused before it is used.
//!
//! Each parameter set has its own key types ([`MlKem768PublicKey`],
//! [`MlKem1024PublicKey`], …). [`ParameterSet`] names the set, and
//! [`MlKemPublicKey`] / [`MlKemPrivateKey`] hold a key of either set when the
//! set is only known at run time (from a multicodec or a `KeyType`). The
//! [`MlKemPublic`] and [`MlKemPrivate`] traits are what the JOSE layer
//! encrypts and decrypts with.

use ml_kem::array::Array;
use ml_kem::{Decapsulate, Encapsulate, KeyExport, Seed};
use rand_10::{RngExt, SeedableRng};
use zeroize::Zeroizing;

use crate::{CryptoError, KeyType, error::Result};

/// Length of an ML-KEM-768 public (encapsulation) key.
pub const PUBLIC_KEY_LEN: usize = 1184;
/// Length of the private-key seed `d ‖ z` (both parameter sets).
pub const SEED_LEN: usize = 64;
/// Length of an ML-KEM-768 ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Length of the shared secret (both parameter sets).
pub const SHARED_SECRET_LEN: usize = 32;
/// Length of the expanded FIPS 203 decapsulation key (`mlkem-768-priv`).
pub const EXPANDED_PRIVATE_KEY_LEN: usize = 2400;

/// Length of an ML-KEM-1024 public (encapsulation) key.
pub const ML_KEM_1024_PUBLIC_KEY_LEN: usize = 1568;
/// Length of an ML-KEM-1024 ciphertext.
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;
/// Length of the expanded ML-KEM-1024 decapsulation key (`mlkem-1024-priv`).
pub const ML_KEM_1024_EXPANDED_PRIVATE_KEY_LEN: usize = 3168;

/// An ML-KEM parameter set implemented here.
///
/// `#[non_exhaustive]`: ML-KEM-512 is deliberately absent (below the
/// category the envelope targets) but a later set may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParameterSet {
    /// ML-KEM-768 (FIPS 203 security category 3).
    MlKem768,
    /// ML-KEM-1024 (FIPS 203 security category 5), the CNSA 2.0 parameter set.
    MlKem1024,
}

impl ParameterSet {
    /// Every set, strongest first: the order key negotiation prefers them in.
    pub const ALL: &'static [ParameterSet] = &[Self::MlKem1024, Self::MlKem768];

    /// The matching [`KeyType`].
    pub fn key_type(self) -> KeyType {
        match self {
            Self::MlKem768 => KeyType::MlKem768,
            Self::MlKem1024 => KeyType::MlKem1024,
        }
    }

    /// The set of an ML-KEM [`KeyType`], `None` for any other key type.
    pub fn from_key_type(key_type: KeyType) -> Option<Self> {
        match key_type {
            KeyType::MlKem768 => Some(Self::MlKem768),
            KeyType::MlKem1024 => Some(Self::MlKem1024),
            _ => None,
        }
    }

    /// The `mlkem-*-pub` multicodec.
    pub fn public_codec(self) -> u64 {
        match self {
            Self::MlKem768 => affinidi_encoding::ML_KEM_768_PUB,
            Self::MlKem1024 => affinidi_encoding::ML_KEM_1024_PUB,
        }
    }

    /// The `mlkem-*-priv` multicodec (the expanded decapsulation key).
    pub fn private_codec(self) -> u64 {
        match self {
            Self::MlKem768 => affinidi_encoding::ML_KEM_768_PRIV,
            Self::MlKem1024 => affinidi_encoding::ML_KEM_1024_PRIV,
        }
    }

    /// The set whose public-key multicodec is `codec`.
    pub fn from_public_codec(codec: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|s| s.public_codec() == codec)
    }

    /// The set whose private-key multicodec is `codec`.
    pub fn from_private_codec(codec: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|s| s.private_codec() == codec)
    }

    /// Encapsulation-key length (FIPS 203 Table 3).
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlKem768 => PUBLIC_KEY_LEN,
            Self::MlKem1024 => ML_KEM_1024_PUBLIC_KEY_LEN,
        }
    }

    /// Ciphertext length (FIPS 203 Table 3).
    pub fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => CIPHERTEXT_LEN,
            Self::MlKem1024 => ML_KEM_1024_CIPHERTEXT_LEN,
        }
    }

    /// Expanded decapsulation-key length (FIPS 203 Table 3).
    pub fn expanded_private_key_len(self) -> usize {
        match self {
            Self::MlKem768 => EXPANDED_PRIVATE_KEY_LEN,
            Self::MlKem1024 => ML_KEM_1024_EXPANDED_PRIVATE_KEY_LEN,
        }
    }

    /// Generates a key pair of this set, optionally from a 64-byte seed.
    pub fn generate(self, seed: Option<&[u8; SEED_LEN]>) -> KeyPair {
        match self {
            Self::MlKem768 => generate_ml_kem_768(seed),
            Self::MlKem1024 => generate_ml_kem_1024(seed),
        }
    }
}

impl std::fmt::Display for ParameterSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        })
    }
}

/// Generated ML-KEM key pair. `private_bytes` is always the 64-byte seed.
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

fn seed_or_random(seed: Option<&[u8; SEED_LEN]>) -> Zeroizing<[u8; SEED_LEN]> {
    let mut raw = Zeroizing::new([0u8; SEED_LEN]);
    match seed {
        Some(s) => raw.copy_from_slice(s),
        None => os_rng().fill(raw.as_mut_slice()),
    }
    raw
}

/// Generates an ML-KEM-768 key pair, optionally from a 64-byte seed.
pub fn generate_ml_kem_768(seed: Option<&[u8; SEED_LEN]>) -> KeyPair {
    let raw = seed_or_random(seed);
    let private = MlKem768PrivateKey::from_seed_array(&raw);
    KeyPair {
        key_type: KeyType::MlKem768,
        private_bytes: raw.to_vec(),
        public_bytes: private.public_key().to_bytes(),
    }
}

/// Generates an ML-KEM-1024 key pair, optionally from a 64-byte seed `d ‖ z`.
pub fn generate_ml_kem_1024(seed: Option<&[u8; SEED_LEN]>) -> KeyPair {
    let raw = seed_or_random(seed);
    let private = MlKem1024PrivateKey::from_seed_array(&raw);
    KeyPair {
        key_type: KeyType::MlKem1024,
        private_bytes: raw.to_vec(),
        public_bytes: private.public_key().to_bytes(),
    }
}

mod sealed {
    pub trait Sealed {}
}

/// An ML-KEM public (encapsulation) key of some parameter set. Sealed.
pub trait MlKemPublic: sealed::Sealed + std::fmt::Debug {
    /// The key's parameter set.
    fn parameter_set(&self) -> ParameterSet;

    /// Encapsulates a fresh shared secret to this key: returns the
    /// ciphertext for the recipient and the 32-byte shared secret.
    fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>);
}

/// An ML-KEM private (decapsulation) key of some parameter set. Sealed.
pub trait MlKemPrivate: sealed::Sealed + std::fmt::Debug {
    /// The key's parameter set.
    fn parameter_set(&self) -> ParameterSet;

    /// Decapsulates a ciphertext. A ciphertext of the wrong length is an
    /// error; a well-formed but wrong ciphertext yields an unrelated secret
    /// (FIPS 203 implicit rejection), which then fails the key unwrap.
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>>;
}

macro_rules! ml_kem_keys {
    ($set:ident, $name:literal, $module:ident, $public:ident, $private:ident,
     $pk_len:expr, $ct_len:expr, $expanded_len:expr) => {
        #[doc = concat!("An ", $name, " public (encapsulation) key.")]
        #[derive(Clone, PartialEq, Eq)]
        pub struct $public(ml_kem::$module::EncapsulationKey);

        impl std::fmt::Debug for $public {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($public), "(..)"))
            }
        }

        impl $public {
            /// Decodes and validates a FIPS 203 encapsulation key.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                if bytes.len() != $pk_len {
                    return Err(CryptoError::KeyError(format!(
                        concat!($name, " public key must be {} bytes, got {}"),
                        $pk_len,
                        bytes.len()
                    )));
                }
                let array = Array::try_from(bytes).map_err(|_| {
                    CryptoError::KeyError(concat!($name, " public key length").into())
                })?;
                ml_kem::$module::EncapsulationKey::new(&array)
                    .map(Self)
                    .map_err(|_| CryptoError::KeyError(concat!("invalid ", $name, " public key").into()))
            }

            /// The encoded key.
            pub fn to_bytes(&self) -> Vec<u8> {
                self.0.to_bytes().to_vec()
            }

            /// Encapsulates a fresh shared secret to this key: returns the
            /// ciphertext for the recipient and the 32-byte shared secret.
            pub fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>) {
                let (ct, ss) = self.0.encapsulate_with_rng(&mut os_rng());
                let ss = Zeroizing::new(ss);
                let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
                secret.copy_from_slice(ss.as_slice());
                (ct.to_vec(), secret)
            }
        }

        impl sealed::Sealed for $public {}

        impl MlKemPublic for $public {
            fn parameter_set(&self) -> ParameterSet {
                ParameterSet::$set
            }

            fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>) {
                $public::encapsulate(self)
            }
        }

        #[doc = concat!("An ", $name, " private (decapsulation) key. Wiped on drop.")]
        #[derive(Clone)]
        pub struct $private(ml_kem::$module::DecapsulationKey);

        impl std::fmt::Debug for $private {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($private), "([REDACTED])"))
            }
        }

        impl $private {
            /// Builds the key from its 64-byte seed `d ‖ z`.
            pub fn from_seed(seed: &[u8]) -> Result<Self> {
                let raw: &[u8; SEED_LEN] = seed.try_into().map_err(|_| {
                    CryptoError::KeyError(format!(
                        concat!($name, " private key seed must be {} bytes, got {}"),
                        SEED_LEN,
                        seed.len()
                    ))
                })?;
                Ok(Self::from_seed_array(raw))
            }

            /// Builds the key from either its 64-byte seed or its expanded
            /// FIPS 203 form. The expanded form is validated (its
            /// embedded public-key hash must match).
            pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                match bytes.len() {
                    SEED_LEN => Self::from_seed(bytes),
                    n if n == $expanded_len => {
                        let array = Zeroizing::new(Array::try_from(bytes).map_err(|_| {
                            CryptoError::KeyError(concat!($name, " expanded key length").into())
                        })?);
                        // The `ml-kem` crate deprecates the expanded form in
                        // favour of seeds, but it is the registered multicodec
                        // form and the one other ML-KEM libraries exchange, so
                        // it is accepted here.
                        #[allow(deprecated)]
                        let dk = <ml_kem::$module::DecapsulationKey as ml_kem::ExpandedKeyEncoding>::from_expanded_bytes(&array)
                            .map_err(|_| CryptoError::KeyError(concat!("invalid ", $name, " private key").into()))?;
                        Ok(Self(dk))
                    }
                    n => Err(CryptoError::KeyError(format!(
                        concat!($name, " private key must be {} or {} bytes, got {}"),
                        SEED_LEN,
                        $expanded_len,
                        n
                    ))),
                }
            }

            /// The expanded FIPS 203 decapsulation key, for persistence under
            /// the `mlkem-*-priv` multicodec. Wiped on drop.
            pub fn to_expanded_bytes(&self) -> Zeroizing<Vec<u8>> {
                #[allow(deprecated)]
                let expanded = Zeroizing::new(<ml_kem::$module::DecapsulationKey as ml_kem::ExpandedKeyEncoding>::to_expanded_bytes(&self.0));
                Zeroizing::new(expanded.to_vec())
            }

            fn from_seed_array(seed: &[u8; SEED_LEN]) -> Self {
                let seed = Zeroizing::new(Seed::from(*seed));
                Self(ml_kem::$module::DecapsulationKey::from_seed(*seed))
            }

            /// Generates a new random key.
            pub fn generate() -> Self {
                Self::from_seed_array(&seed_or_random(None))
            }

            /// The matching public key.
            pub fn public_key(&self) -> $public {
                $public(self.0.encapsulation_key().clone())
            }

            /// Decapsulates a ciphertext. A ciphertext of the wrong length is
            /// an error; a well-formed but wrong ciphertext yields an
            /// unrelated secret (FIPS 203 implicit rejection), which then
            /// fails the key unwrap.
            pub fn decapsulate(
                &self,
                ciphertext: &[u8],
            ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>> {
                if ciphertext.len() != $ct_len {
                    return Err(CryptoError::KeyAgreement(format!(
                        concat!($name, " ciphertext must be {} bytes, got {}"),
                        $ct_len,
                        ciphertext.len()
                    )));
                }
                let ss = Zeroizing::new(self.0.decapsulate_slice(ciphertext).map_err(|_| {
                    CryptoError::KeyAgreement(concat!($name, " ciphertext length").into())
                })?);
                let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
                secret.copy_from_slice(ss.as_slice());
                Ok(secret)
            }
        }

        impl sealed::Sealed for $private {}

        impl MlKemPrivate for $private {
            fn parameter_set(&self) -> ParameterSet {
                ParameterSet::$set
            }

            fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>> {
                $private::decapsulate(self, ciphertext)
            }
        }
    };
}

ml_kem_keys!(
    MlKem768,
    "ML-KEM-768",
    ml_kem_768,
    MlKem768PublicKey,
    MlKem768PrivateKey,
    PUBLIC_KEY_LEN,
    CIPHERTEXT_LEN,
    EXPANDED_PRIVATE_KEY_LEN
);

ml_kem_keys!(
    MlKem1024,
    "ML-KEM-1024",
    ml_kem_1024,
    MlKem1024PublicKey,
    MlKem1024PrivateKey,
    ML_KEM_1024_PUBLIC_KEY_LEN,
    ML_KEM_1024_CIPHERTEXT_LEN,
    ML_KEM_1024_EXPANDED_PRIVATE_KEY_LEN
);

/// An ML-KEM public key whose parameter set is known only at run time.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MlKemPublicKey {
    MlKem768(MlKem768PublicKey),
    MlKem1024(MlKem1024PublicKey),
}

impl MlKemPublicKey {
    /// Decodes and validates an encapsulation key of `set`.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self> {
        Ok(match set {
            ParameterSet::MlKem768 => Self::MlKem768(MlKem768PublicKey::from_bytes(bytes)?),
            ParameterSet::MlKem1024 => Self::MlKem1024(MlKem1024PublicKey::from_bytes(bytes)?),
        })
    }

    /// Decodes a key published under an `mlkem-*-pub` multicodec; any other
    /// codec is refused.
    pub fn from_codec(codec: u64, bytes: &[u8]) -> Result<Self> {
        let set = ParameterSet::from_public_codec(codec).ok_or_else(|| {
            CryptoError::UnsupportedKeyType(format!(
                "multicodec 0x{codec:x} is not an ML-KEM public key"
            ))
        })?;
        Self::from_bytes(set, bytes)
    }

    /// The encoded key.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::MlKem768(k) => k.to_bytes(),
            Self::MlKem1024(k) => k.to_bytes(),
        }
    }
}

impl sealed::Sealed for MlKemPublicKey {}

impl MlKemPublic for MlKemPublicKey {
    fn parameter_set(&self) -> ParameterSet {
        match self {
            Self::MlKem768(_) => ParameterSet::MlKem768,
            Self::MlKem1024(_) => ParameterSet::MlKem1024,
        }
    }

    fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>) {
        match self {
            Self::MlKem768(k) => k.encapsulate(),
            Self::MlKem1024(k) => k.encapsulate(),
        }
    }
}

impl From<MlKem768PublicKey> for MlKemPublicKey {
    fn from(k: MlKem768PublicKey) -> Self {
        Self::MlKem768(k)
    }
}

impl From<MlKem1024PublicKey> for MlKemPublicKey {
    fn from(k: MlKem1024PublicKey) -> Self {
        Self::MlKem1024(k)
    }
}

/// An ML-KEM private key whose parameter set is known only at run time.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum MlKemPrivateKey {
    MlKem768(MlKem768PrivateKey),
    MlKem1024(MlKem1024PrivateKey),
}

impl MlKemPrivateKey {
    /// Builds a key of `set` from its 64-byte seed or its expanded form.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self> {
        Ok(match set {
            ParameterSet::MlKem768 => Self::MlKem768(MlKem768PrivateKey::from_bytes(bytes)?),
            ParameterSet::MlKem1024 => Self::MlKem1024(MlKem1024PrivateKey::from_bytes(bytes)?),
        })
    }

    /// The matching public key.
    pub fn public_key(&self) -> MlKemPublicKey {
        match self {
            Self::MlKem768(k) => MlKemPublicKey::MlKem768(k.public_key()),
            Self::MlKem1024(k) => MlKemPublicKey::MlKem1024(k.public_key()),
        }
    }

    /// The expanded FIPS 203 decapsulation key. Wiped on drop.
    pub fn to_expanded_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::MlKem768(k) => k.to_expanded_bytes(),
            Self::MlKem1024(k) => k.to_expanded_bytes(),
        }
    }
}

impl sealed::Sealed for MlKemPrivateKey {}

impl MlKemPrivate for MlKemPrivateKey {
    fn parameter_set(&self) -> ParameterSet {
        match self {
            Self::MlKem768(_) => ParameterSet::MlKem768,
            Self::MlKem1024(_) => ParameterSet::MlKem1024,
        }
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>> {
        match self {
            Self::MlKem768(k) => k.decapsulate(ciphertext),
            Self::MlKem1024(k) => k.decapsulate(ciphertext),
        }
    }
}

impl From<MlKem768PrivateKey> for MlKemPrivateKey {
    fn from(k: MlKem768PrivateKey) -> Self {
        Self::MlKem768(k)
    }
}

impl From<MlKem1024PrivateKey> for MlKemPrivateKey {
    fn from(k: MlKem1024PrivateKey) -> Self {
        Self::MlKem1024(k)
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

    #[test]
    fn mlkem1024_matches_an_independent_known_answer() {
        use sha2::{Digest, Sha256};
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        // d = 0x00..0x1f, z = 0x20..0x3f; digests from an independent
        // FIPS 203 implementation (kyber-py) of ML-KEM.KeyGen_internal(d, z).
        let seed: [u8; SEED_LEN] = core::array::from_fn(|i| i as u8);
        let kp = generate_ml_kem_1024(Some(&seed));
        assert_eq!(kp.key_type, KeyType::MlKem1024);
        assert_eq!(kp.public_bytes.len(), ML_KEM_1024_PUBLIC_KEY_LEN);
        assert_eq!(
            hex(&Sha256::digest(&kp.public_bytes)),
            "c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530"
        );
        let expanded = MlKem1024PrivateKey::from_seed(&seed)
            .unwrap()
            .to_expanded_bytes();
        assert_eq!(expanded.len(), ML_KEM_1024_EXPANDED_PRIVATE_KEY_LEN);
        assert_eq!(
            hex(&Sha256::digest(&*expanded)),
            "3a2a676c5a242ee683cb6097c8f3e64fbef4d90267f9250ec2beab8f99621fad"
        );
    }

    #[test]
    fn mlkem1024_round_trips_and_rejects_wrong_lengths() {
        let sk = MlKem1024PrivateKey::generate();
        let pk = MlKem1024PublicKey::from_bytes(&sk.public_key().to_bytes()).unwrap();
        let (ct, k) = pk.encapsulate();
        assert_eq!(ct.len(), ML_KEM_1024_CIPHERTEXT_LEN);
        assert_eq!(*sk.decapsulate(&ct).unwrap(), *k);

        let loaded = MlKem1024PrivateKey::from_bytes(&sk.to_expanded_bytes()).unwrap();
        assert_eq!(*loaded.decapsulate(&ct).unwrap(), *k);

        // A 768 ciphertext or key is the wrong length for 1024, and back.
        assert!(sk.decapsulate(&[0u8; CIPHERTEXT_LEN]).is_err());
        assert!(MlKem1024PublicKey::from_bytes(&[0u8; PUBLIC_KEY_LEN]).is_err());
        assert!(MlKem768PublicKey::from_bytes(&pk.to_bytes()).is_err());
        assert!(MlKem1024PrivateKey::from_bytes(&[0u8; EXPANDED_PRIVATE_KEY_LEN]).is_err());
        assert!(MlKem1024PublicKey::from_bytes(&[0xffu8; ML_KEM_1024_PUBLIC_KEY_LEN]).is_err());
    }

    #[test]
    fn mlkem1024_implicit_rejection_and_tampered_expanded_key() {
        let alice = MlKem1024PrivateKey::generate();
        let (ct, k) = alice.public_key().encapsulate();
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_ne!(*alice.decapsulate(&bad).unwrap(), *k);
        assert_ne!(
            *MlKem1024PrivateKey::generate().decapsulate(&ct).unwrap(),
            *k
        );

        let mut expanded = alice.to_expanded_bytes().to_vec();
        // Bytes 3104..3136 hold H(ek).
        expanded[3110] ^= 0xff;
        assert!(MlKem1024PrivateKey::from_bytes(&expanded).is_err());
    }

    #[test]
    fn parameter_set_maps_codecs_and_dispatches() {
        for &set in ParameterSet::ALL {
            assert_eq!(
                ParameterSet::from_public_codec(set.public_codec()),
                Some(set)
            );
            assert_eq!(
                ParameterSet::from_private_codec(set.private_codec()),
                Some(set)
            );
            assert_eq!(ParameterSet::from_key_type(set.key_type()), Some(set));
            let kp = set.generate(None);
            assert_eq!(kp.public_bytes.len(), set.public_key_len());
            let sk = MlKemPrivateKey::from_bytes(set, &kp.private_bytes).unwrap();
            assert_eq!(sk.to_expanded_bytes().len(), set.expanded_private_key_len());
            let pk = MlKemPublicKey::from_codec(set.public_codec(), &kp.public_bytes).unwrap();
            assert_eq!(pk.parameter_set(), set);
            let (ct, k) = pk.encapsulate();
            assert_eq!(ct.len(), set.ciphertext_len());
            assert_eq!(*sk.decapsulate(&ct).unwrap(), *k);
        }
        assert_eq!(ParameterSet::ALL[0], ParameterSet::MlKem1024);
        assert_eq!(ParameterSet::from_public_codec(0xed), None);
        assert!(MlKemPublicKey::from_codec(0xed, &[0u8; 32]).is_err());
    }
}
