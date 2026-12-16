//! `MLKEM768-X25519` Secrets: the hybrid KEM key TSP encrypts to
//! (`keys/_shared/0.5` §10, TSP Rev 3 §8.2.1).
//!
//! `private_bytes` is the 32-byte seed, the whole key, which is what
//! `affinidi_tsp::message::direct::DecryptionKey::MlKem768X25519` takes;
//! `public_bytes` is the 1216-byte public key, published as a `Multikey` under
//! the provisional multicodec `0x300000` (see
//! [`get_public_keymultibase`](Secret::get_public_keymultibase)).
//!
//! **For TSP only.** The key has the same shape as sealed transfer's X-Wing key
//! but is a different key: it is never published as an
//! `XWingKeyAgreementKey2026` and never opens a sealed transfer.
//!
//! **Not exportable as a multibase string.** No multicodec is registered for
//! the seed (§10.4), so
//! [`get_private_keymultibase`](Secret::get_private_keymultibase) is an error
//! and `secret_material` is left empty, as for SLH-DSA. Persist the seed
//! ([`get_private_bytes`](Secret::get_private_bytes)) or the derivation that
//! produced it, and reload with [`Secret::from_mlkem768_x25519_seed`].

use affinidi_crypto::KeyType;
use affinidi_crypto::mlkem768_x25519::{self, SEED_LEN};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use rand::{TryRng, rngs::SysRng};

use crate::errors::{Result, SecretsResolverError};
use crate::secrets::{Secret, SecretMaterial, SecretType};

fn random_kid() -> String {
    BASE64_URL_SAFE_NO_PAD.encode(SysRng.try_next_u64().unwrap().to_ne_bytes())
}

impl Secret {
    /// Creates an `MLKEM768-X25519` TSP encryption key.
    /// `kid`: Key ID, if none specified a random value is assigned.
    /// `seed`: Optional 32-byte seed for deterministic generation. It must be
    /// fresh key material of its own, never a secret whose public key is also
    /// published as a classical key (§10.4).
    pub fn generate_mlkem768_x25519(kid: Option<&str>, seed: Option<&[u8; SEED_LEN]>) -> Self {
        let kp = mlkem768_x25519::generate(seed);
        Secret {
            id: kid.map(str::to_string).unwrap_or_else(random_kid),
            type_: SecretType::Multikey,
            secret_material: SecretMaterial::PrivateKeyMultibase(String::new()),
            private_bytes: kp.seed.to_vec(),
            public_bytes: kp.public_key.to_vec(),
            key_type: KeyType::MlKem768X25519,
        }
    }

    /// Reloads an `MLKEM768-X25519` secret from its 32-byte seed.
    /// `kid`: Key ID, if none specified a random value is assigned.
    pub fn from_mlkem768_x25519_seed(kid: Option<&str>, seed: &[u8]) -> Result<Self> {
        let seed: &[u8; SEED_LEN] = seed.try_into().map_err(|_| {
            SecretsResolverError::KeyError(format!(
                "an MLKEM768-X25519 seed is {SEED_LEN} bytes, not {}",
                seed.len()
            ))
        })?;
        Ok(Self::generate_mlkem768_x25519(kid, Some(seed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_encoding::MultiEncoded;

    #[test]
    fn sizes_type_and_public_multikey() {
        let s = Secret::generate_mlkem768_x25519(Some("did:example:a#tsp-kem-0"), Some(&[4u8; 32]));
        assert_eq!(s.get_key_type(), KeyType::MlKem768X25519);
        assert_eq!(s.get_private_bytes(), &[4u8; 32]);
        assert_eq!(s.get_public_bytes().len(), 1216);

        let mb = s.get_public_keymultibase().unwrap();
        assert!(mb.starts_with('z'));
        let raw = affinidi_encoding::decode_base58btc(&mb).unwrap();
        let multi = MultiEncoded::new(&raw).unwrap();
        assert_eq!(multi.codec(), 0x300000);
        assert_eq!(multi.data(), s.get_public_bytes());
    }

    #[test]
    fn the_seed_reloads_the_same_key() {
        let a = Secret::generate_mlkem768_x25519(Some("k"), None);
        let b = Secret::from_mlkem768_x25519_seed(Some("k"), a.get_private_bytes()).unwrap();
        assert_eq!(a.get_public_bytes(), b.get_public_bytes());
        assert!(Secret::from_mlkem768_x25519_seed(Some("k"), &[1u8; 31]).is_err());
    }

    /// No private-key multicodec is registered for the seed, so the secret
    /// cannot be written as a multibase string. Change this when one is.
    #[test]
    fn the_seed_has_no_multibase_export() {
        let s = Secret::generate_mlkem768_x25519(Some("k"), Some(&[4u8; 32]));
        assert!(s.get_private_keymultibase().is_err());
    }
}
