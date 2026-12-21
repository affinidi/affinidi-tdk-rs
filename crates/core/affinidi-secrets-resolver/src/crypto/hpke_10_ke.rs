//! `HPKE-10-KE` Secrets: the JOSE key-encryption key (MLKEM1024-P384,
//! `draft-ietf-jose-hpke-pq`).
//!
//! `private_bytes` is the 32-byte seed, the whole key; `public_bytes` is the
//! 1665-byte public key. No multicodec is registered for either, so the key
//! has no multibase form: it is published and stored as an AKP JWK
//! ([`Secret::to_hpke_10_ke_jwk`], [`Secret::from_jwk`]).

use affinidi_crypto::JWK;
use affinidi_crypto::KeyType;
use affinidi_crypto::hpke_10_ke::{self, PrivateKey, SEED_LEN};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use rand::{TryRng, rngs::SysRng};

use crate::errors::{Result, SecretsResolverError};
use crate::secrets::{Secret, SecretMaterial, SecretType};

fn random_kid() -> String {
    BASE64_URL_SAFE_NO_PAD.encode(SysRng.try_next_u64().unwrap().to_ne_bytes())
}

impl Secret {
    /// Creates an `HPKE-10-KE` key-encryption key.
    /// `kid`: Key ID, if none specified a random value is assigned.
    /// `seed`: Optional 32-byte seed for deterministic generation.
    pub fn generate_hpke_10_ke(kid: Option<&str>, seed: Option<&[u8; SEED_LEN]>) -> Self {
        let key = seed.map_or_else(PrivateKey::generate, PrivateKey::from_seed);
        let id = kid.map(str::to_string).unwrap_or_else(random_kid);
        let mut jwk = hpke_10_ke::private_jwk(&key);
        jwk.key_id = Some(id.clone());
        Secret {
            id,
            type_: SecretType::JsonWebKey2020,
            secret_material: SecretMaterial::JWK(jwk),
            private_bytes: key.seed().to_vec(),
            public_bytes: key.public_key().to_bytes().to_vec(),
            key_type: KeyType::Hpke10Ke,
        }
    }

    /// Reloads an `HPKE-10-KE` secret from its 32-byte seed.
    /// `kid`: Key ID, if none specified a random value is assigned.
    pub fn from_hpke_10_ke_seed(kid: Option<&str>, seed: &[u8]) -> Result<Self> {
        let seed: &[u8; SEED_LEN] = seed.try_into().map_err(|_| {
            SecretsResolverError::KeyError(format!(
                "an HPKE-10-KE seed is {SEED_LEN} bytes, not {}",
                seed.len()
            ))
        })?;
        Ok(Self::generate_hpke_10_ke(kid, Some(seed)))
    }

    /// The private key of an `HPKE-10-KE` secret, for `hpke_10_ke::unwrap_cek`.
    ///
    /// Refused for any other key type.
    pub fn to_hpke_10_ke_key(&self) -> Result<PrivateKey> {
        if self.key_type != KeyType::Hpke10Ke {
            return Err(SecretsResolverError::KeyError(format!(
                "{:?} is not an HPKE-10-KE key",
                self.key_type
            )));
        }
        Ok(PrivateKey::from_bytes(&self.private_bytes)?)
    }

    /// The private AKP JWK of an `HPKE-10-KE` secret: `alg`, `pub` and the
    /// seed as `priv`, with this secret's id as `kid`.
    ///
    /// Refused for any other key type.
    pub fn to_hpke_10_ke_jwk(&self) -> Result<JWK> {
        let mut jwk = hpke_10_ke::private_jwk(&self.to_hpke_10_ke_key()?);
        jwk.key_id = Some(self.id.clone());
        Ok(jwk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sizes_type_and_no_multibase() {
        let s = Secret::generate_hpke_10_ke(Some("did:example:a#kem-0"), Some(&[4u8; 32]));
        assert_eq!(s.get_key_type(), KeyType::Hpke10Ke);
        assert_eq!(s.get_private_bytes(), &[4u8; 32]);
        assert_eq!(s.get_public_bytes().len(), 1665);
        assert!(s.get_public_keymultibase().is_err());
        assert!(s.get_private_keymultibase().is_err());
    }

    #[test]
    fn test_seed_and_jwk_reload_the_same_key() {
        let a = Secret::generate_hpke_10_ke(Some("did:example:a#kem-0"), None);
        let b = Secret::from_hpke_10_ke_seed(Some("k"), a.get_private_bytes()).unwrap();
        assert_eq!(a.get_public_bytes(), b.get_public_bytes());
        assert!(Secret::from_hpke_10_ke_seed(Some("k"), &[1u8; 31]).is_err());

        let jwk = a.to_hpke_10_ke_jwk().unwrap();
        let c = Secret::from_jwk(&jwk).unwrap();
        assert_eq!(c.id, "did:example:a#kem-0");
        assert_eq!(c.get_key_type(), KeyType::Hpke10Ke);
        assert_eq!(c.get_private_bytes(), a.get_private_bytes());
        assert_eq!(c.get_public_bytes(), a.get_public_bytes());
    }

    #[test]
    fn test_other_key_types_have_no_hpke_jwk() {
        let mut s = Secret::generate_hpke_10_ke(Some("k"), None);
        s.key_type = KeyType::Ed25519;
        assert!(s.to_hpke_10_ke_jwk().is_err());
        assert!(s.to_hpke_10_ke_key().is_err());
    }
}
