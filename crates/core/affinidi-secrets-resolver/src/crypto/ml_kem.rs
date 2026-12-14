//! ML-KEM-768 and ML-KEM-1024 (FIPS 203) Secret generation, for the opt-in
//! hybrid PQ DIDComm envelope.
//!
//! `private_bytes` always holds the expanded decapsulation key (2400 / 3168
//! bytes), the form registered as `mlkem-768-priv` (0x1314) and
//! `mlkem-1024-priv` (0x1315), so a freshly generated secret and one reloaded
//! from its multibase are byte-identical. `public_bytes` is the encapsulation
//! key (`mlkem-768-pub` 0x120c, 1184 bytes; `mlkem-1024-pub` 0x120d, 1568
//! bytes).

use affinidi_crypto::ml_kem::{MlKemPrivateKey, ParameterSet, SEED_LEN};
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
        Self::generate_ml_kem(ParameterSet::MlKem768, kid, seed)
    }

    /// Creates a random ML-KEM-1024 key-agreement key.
    /// `kid`: Key ID, if none specified a random value is assigned.
    /// `seed`: Optional 64-byte seed `d ‖ z` for deterministic generation.
    pub fn generate_ml_kem_1024(kid: Option<&str>, seed: Option<&[u8; SEED_LEN]>) -> Self {
        Self::generate_ml_kem(ParameterSet::MlKem1024, kid, seed)
    }

    /// Creates a random ML-KEM key-agreement key of `set`.
    /// `kid`: Key ID, if none specified a random value is assigned.
    /// `seed`: Optional 64-byte seed `d ‖ z` for deterministic generation.
    pub fn generate_ml_kem(
        set: ParameterSet,
        kid: Option<&str>,
        seed: Option<&[u8; SEED_LEN]>,
    ) -> Self {
        let parts = set.generate(seed).into_parts();
        let private = MlKemPrivateKey::from_bytes(set, &parts.private_bytes)
            .expect("a generated seed is always 64 bytes");
        Self::from_ml_kem(kid.map(str::to_string).unwrap_or_else(random_kid), &private)
    }

    /// Loads an ML-KEM-768 secret from its 64-byte seed or 2400-byte expanded
    /// decapsulation key.
    /// `kid`: Key ID, if none specified a random value is assigned.
    pub fn from_ml_kem_768_bytes(kid: Option<&str>, private: &[u8]) -> Result<Self> {
        Self::from_ml_kem_bytes(ParameterSet::MlKem768, kid, private)
    }

    /// Loads an ML-KEM-1024 secret from its 64-byte seed or 3168-byte
    /// expanded decapsulation key.
    /// `kid`: Key ID, if none specified a random value is assigned.
    pub fn from_ml_kem_1024_bytes(kid: Option<&str>, private: &[u8]) -> Result<Self> {
        Self::from_ml_kem_bytes(ParameterSet::MlKem1024, kid, private)
    }

    /// Loads an ML-KEM secret of `set` from its 64-byte seed or expanded
    /// decapsulation key.
    /// `kid`: Key ID, if none specified a random value is assigned.
    pub fn from_ml_kem_bytes(set: ParameterSet, kid: Option<&str>, private: &[u8]) -> Result<Self> {
        let key = MlKemPrivateKey::from_bytes(set, private)
            .map_err(|e| SecretsResolverError::KeyError(format!("{set}: {e}")))?;
        Ok(Self::from_ml_kem(
            kid.map(str::to_string).unwrap_or_else(random_kid),
            &key,
        ))
    }

    fn from_ml_kem(id: String, key: &MlKemPrivateKey) -> Self {
        use affinidi_crypto::ml_kem::MlKemPrivate;
        let mut secret = Secret {
            id,
            type_: SecretType::Multikey,
            secret_material: SecretMaterial::PrivateKeyMultibase(String::new()),
            private_bytes: std::mem::take(&mut *key.to_expanded_bytes()),
            public_bytes: key.public_key().to_bytes(),
            key_type: key.parameter_set().key_type(),
        };
        let multibase = secret
            .get_private_keymultibase()
            .expect("ML-KEM has a registered private-key multicodec");
        secret.secret_material = SecretMaterial::PrivateKeyMultibase(multibase);
        secret
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_crypto::KeyType;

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

    #[test]
    fn mlkem1024_secret_round_trips_through_multibase() {
        let secret = Secret::generate_ml_kem_1024(Some("did:example:a#pq"), Some(&[3u8; 64]));
        assert_eq!(secret.get_key_type(), KeyType::MlKem1024);
        assert_eq!(secret.get_public_bytes().len(), 1568);
        assert_eq!(secret.get_private_bytes().len(), 3168);

        let multibase = secret.get_private_keymultibase().unwrap();
        let loaded = Secret::from_multibase(&multibase, Some("did:example:a#pq")).unwrap();
        assert_eq!(loaded.get_key_type(), KeyType::MlKem1024);
        assert_eq!(loaded.get_private_bytes(), secret.get_private_bytes());
        assert_eq!(loaded.get_public_bytes(), secret.get_public_bytes());

        // The public multikey carries the mlkem-1024-pub codec (0x120d).
        let public = secret.get_public_keymultibase().unwrap();
        let (codec, bytes) = affinidi_encoding::decode_multikey_with_codec(&public).unwrap();
        assert_eq!(codec, affinidi_encoding::ML_KEM_1024_PUB);
        assert_eq!(bytes, secret.get_public_bytes());

        // The same seed under 768 is a different, shorter key.
        let other = Secret::generate_ml_kem_768(Some("k"), Some(&[3u8; 64]));
        assert_ne!(
            other.get_public_bytes().len(),
            secret.get_public_bytes().len()
        );
        assert!(Secret::from_ml_kem_1024_bytes(Some("k"), other.get_private_bytes()).is_err());
    }
}
