//! ML-KEM-768 (FIPS 203) Secret generation, for the opt-in hybrid PQ DIDComm
//! envelope.
//!
//! `private_bytes` always holds the 2400-byte expanded decapsulation key, the
//! form registered as `mlkem-768-priv` (0x1314), so a freshly generated secret
//! and one reloaded from its multibase are byte-identical. `public_bytes` is
//! the 1184-byte encapsulation key (`mlkem-768-pub`, 0x120c).

use affinidi_crypto::KeyType;
use affinidi_crypto::ml_kem::{MlKem768PrivateKey, SEED_LEN, generate_ml_kem_768};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use rand::{TryRng, rngs::SysRng};

use crate::errors::{Result, SecretsResolverError};
use crate::secrets::{Secret, SecretMaterial, SecretType};

fn random_kid() -> String {
    BASE64_URL_SAFE_NO_PAD.encode(SysRng.try_next_u64().unwrap().to_ne_bytes())
}

impl Secret {
    /// Creates a random ML-KEM-768 key-agreement key.
    /// `kid`: Key ID, if none specified a random value is assigned.
    /// `seed`: Optional 64-byte seed `d ‖ z` for deterministic generation.
    pub fn generate_ml_kem_768(kid: Option<&str>, seed: Option<&[u8; SEED_LEN]>) -> Self {
        let parts = generate_ml_kem_768(seed).into_parts();
        let private = MlKem768PrivateKey::from_seed(&parts.private_bytes)
            .expect("a generated seed is always 64 bytes");
        Self::from_ml_kem_768(kid.map(str::to_string).unwrap_or_else(random_kid), &private)
    }

    /// Loads an ML-KEM-768 secret from its 64-byte seed or 2400-byte expanded
    /// decapsulation key.
    /// `kid`: Key ID, if none specified a random value is assigned.
    pub fn from_ml_kem_768_bytes(kid: Option<&str>, private: &[u8]) -> Result<Self> {
        let key = MlKem768PrivateKey::from_bytes(private)
            .map_err(|e| SecretsResolverError::KeyError(format!("ML-KEM-768: {e}")))?;
        Ok(Self::from_ml_kem_768(
            kid.map(str::to_string).unwrap_or_else(random_kid),
            &key,
        ))
    }

    fn from_ml_kem_768(id: String, key: &MlKem768PrivateKey) -> Self {
        let mut secret = Secret {
            id,
            type_: SecretType::Multikey,
            secret_material: SecretMaterial::PrivateKeyMultibase(String::new()),
            private_bytes: std::mem::take(&mut *key.to_expanded_bytes()),
            public_bytes: key.public_key().to_bytes(),
            key_type: KeyType::MlKem768,
        };
        let multibase = secret
            .get_private_keymultibase()
            .expect("ML-KEM-768 has a registered private-key multicodec");
        secret.secret_material = SecretMaterial::PrivateKeyMultibase(multibase);
        secret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_secret_round_trips_through_multibase() {
        let secret = Secret::generate_ml_kem_768(Some("did:example:a#pq"), Some(&[3u8; 64]));
        assert_eq!(secret.get_key_type(), KeyType::MlKem768);
        assert_eq!(secret.get_public_bytes().len(), 1184);
        assert_eq!(secret.get_private_bytes().len(), 2400);

        let multibase = secret.get_private_keymultibase().unwrap();
        let loaded = Secret::from_multibase(&multibase, Some("did:example:a#pq")).unwrap();
        assert_eq!(loaded.get_key_type(), KeyType::MlKem768);
        assert_eq!(loaded.get_private_bytes(), secret.get_private_bytes());
        assert_eq!(loaded.get_public_bytes(), secret.get_public_bytes());

        let public = secret.get_public_keymultibase().unwrap();
        assert!(public.starts_with('z'));
    }

    #[test]
    fn seed_and_expanded_forms_load_the_same_key() {
        let a = Secret::from_ml_kem_768_bytes(Some("k"), &[5u8; 64]).unwrap();
        let b = Secret::from_ml_kem_768_bytes(Some("k"), a.get_private_bytes()).unwrap();
        assert_eq!(a.get_public_bytes(), b.get_public_bytes());
        assert!(Secret::from_ml_kem_768_bytes(Some("k"), &[0u8; 10]).is_err());
    }
}
