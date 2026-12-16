//! The `MLKEM768-X25519` hybrid KEM key of the Trust Spanning Protocol.
//!
//! TSP Rev 3 §8.2.1 seals post-quantum messages under HPKE-Base with the hybrid
//! KEM `MLKEM768-X25519` (KEM `0x647a`, `draft-ietf-hpke-pq`), whose
//! construction is X-Wing. This module mints and checks the key a party
//! publishes for it (`keys/_shared/0.5` §10). It does no encryption: the TSP
//! crate seals and opens, and only needs the 32-byte seed this produces.
//!
//! **A key for TSP only.** The bytes are the same shape as the X-Wing key that
//! sealed transfer version 2 publishes as `XWingKeyAgreementKey2026`, but the
//! two are different keys with different roles (`keys/_shared/0.5` §10). The
//! key type here is [`KeyType::MlKem768X25519`]; it is published as a plain
//! `Multikey` under the provisional multicodec [`MULTICODEC_PUB`], never as an
//! `XWingKeyAgreementKey2026`.
//!
//! The private key is a **32-byte seed**, and that is the whole key:
//! `DeriveKeyPair` expands it to the ML-KEM-768 and X25519 halves. No
//! multicodec is registered for the seed, so it has no exported form
//! (`keys/_shared/0.5` §10.4): persist the 32 bytes, or the derivation that
//! produced them, under the custodian's own key record.

use hpke::kem::XWing;
use hpke::{Deserializable, Kem as KemTrait, Serializable};
use rand_10::RngExt;
use zeroize::Zeroizing;

use crate::{CryptoError, KeyType, error::Result};

/// The multicodec the public key is published under (`keys/_shared/0.5`
/// §10.1).
///
/// **Provisional.** `0x300000` is in the multicodec private-use range and is
/// the code TSP Rev 3's own test vectors use. Expect it to move when a code is
/// registered.
pub const MULTICODEC_PUB: u64 = 0x300000;

/// The public key: ML-KEM-768's 1184-byte encapsulation key, then X25519's 32.
pub const PUBLIC_KEY_LEN: usize = 1216;

/// The private key: a 32-byte seed, the whole key.
pub const SEED_LEN: usize = 32;

/// The length of the ML-KEM-768 half at the start of the public key.
const ML_KEM_768_PUBLIC_LEN: usize = 1184;

/// A generated `MLKEM768-X25519` key pair.
pub struct KeyPair {
    /// The 32-byte private seed, wiped on drop.
    pub seed: Zeroizing<[u8; SEED_LEN]>,
    /// The 1216-byte public key.
    pub public_key: Box<[u8; PUBLIC_KEY_LEN]>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("seed", &"[REDACTED]")
            .field("public_key_len", &self.public_key.len())
            .finish()
    }
}

/// The key type this module produces.
pub const KEY_TYPE: KeyType = KeyType::MlKem768X25519;

/// Mint a key pair, from `seed` when given, else from a fresh random seed.
///
/// The seed must be the party's own fresh material: never computed from a
/// secret whose public key the party also publishes as a classical key, in
/// particular never from its X25519 key-agreement secret (`keys/_shared/0.5`
/// §10.4).
pub fn generate(seed: Option<&[u8; SEED_LEN]>) -> KeyPair {
    let seed = match seed {
        Some(s) => Zeroizing::new(*s),
        None => {
            let mut s = Zeroizing::new([0u8; SEED_LEN]);
            rand_10::rng().fill(&mut s[..]);
            s
        }
    };
    let public_key =
        public_key_from_seed(&seed).expect("every 32-byte value is a valid MLKEM768-X25519 seed");
    KeyPair { seed, public_key }
}

/// The 1216-byte public key a 32-byte seed derives.
pub fn public_key_from_seed(seed: &[u8; SEED_LEN]) -> Result<Box<[u8; PUBLIC_KEY_LEN]>> {
    let sk = <XWing as KemTrait>::PrivateKey::from_bytes(seed)
        .map_err(|e| CryptoError::KeyError(format!("invalid MLKEM768-X25519 seed: {e:?}")))?;
    <XWing as KemTrait>::sk_to_pk(&sk)
        .to_bytes()
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .map_err(|_| CryptoError::KeyError("derived MLKEM768-X25519 key is not 1216 bytes".into()))
}

/// Check a published public key before encrypting to it (`keys/_shared/0.5`
/// §10.2 item 3): exactly 1216 bytes, of which the first 1184 pass FIPS 203
/// §7.2's encapsulation-key check.
pub fn check_public_key(bytes: &[u8]) -> Result<()> {
    if bytes.len() != PUBLIC_KEY_LEN {
        return Err(CryptoError::KeyError(format!(
            "an MLKEM768-X25519 public key is {PUBLIC_KEY_LEN} bytes, not {}",
            bytes.len()
        )));
    }
    crate::ml_kem::MlKemPublicKey::from_bytes(
        crate::ml_kem::ParameterSet::MlKem768,
        &bytes[..ML_KEM_768_PUBLIC_LEN],
    )
    .map(|_| ())
    .map_err(|e| CryptoError::KeyError(format!("MLKEM768-X25519 public key: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kem_and_sizes_are_the_tsp_ones() {
        assert_eq!(<XWing as KemTrait>::KEM_ID, 0x647a);
        assert_eq!(<XWing as KemTrait>::PublicKey::size(), PUBLIC_KEY_LEN);
        assert_eq!(<XWing as KemTrait>::PrivateKey::size(), SEED_LEN);
    }

    #[test]
    fn a_seed_derives_one_public_key() {
        let a = generate(Some(&[7u8; 32]));
        let b = generate(Some(&[7u8; 32]));
        assert_eq!(a.public_key, b.public_key);
        assert_eq!(*a.seed, [7u8; 32]);
        check_public_key(a.public_key.as_slice()).expect("a derived key passes its check");
        let c = generate(None);
        assert_ne!(c.public_key, a.public_key);
    }

    #[test]
    fn a_malformed_public_key_is_refused() {
        assert!(check_public_key(&[0u8; PUBLIC_KEY_LEN - 1]).is_err());
        // All-0xff coefficients exceed q = 3329: FIPS 203 §7.2 refuses it.
        assert!(check_public_key(&[0xffu8; PUBLIC_KEY_LEN]).is_err());
    }

    #[test]
    fn debug_never_prints_the_seed() {
        let k = generate(Some(&[9u8; 32]));
        assert!(!format!("{k:?}").contains('9'));
    }
}
