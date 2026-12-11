//! ML-DSA (FIPS 204) Secret generation.
//!
//! Private material is stored as the 32-byte seed `xi`. Public material is
//! the FIPS 204 encoded verifying key. Generated secrets carry their key as
//! `privateKeyMultibase` (the `-priv-seed` multicodec). An RFC 9964 AKP JWK
//! is also read, by [`Secret::from_jwk`], and written, by
//! [`Secret::to_ml_dsa_jwk`].

use affinidi_crypto::KeyType;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use rand::{TryRng, rngs::SysRng};

use crate::secrets::{Secret, SecretMaterial, SecretType};

fn random_kid() -> String {
    BASE64_URL_SAFE_NO_PAD.encode(SysRng.try_next_u64().unwrap().to_ne_bytes())
}

/// Assemble a `Secret` with its `secret_material` populated from the seed.
///
/// `secret_material` is the only part of a `Secret` that serde writes —
/// `private_bytes`, `public_bytes` and `key_type` are all `#[serde(skip)]`, and
/// the key type is recovered on the way back in from the multicodec prefix of
/// this very string. Leaving it empty therefore does not produce a `Secret`
/// that persists badly; it produces one that does not persist at all.
///
/// The encoding is infallible for the three ML-DSA parameter sets: each has a
/// registered `-priv-seed` multicodec and the seed is always 32 bytes.
fn ml_dsa_secret(
    kid: Option<&str>,
    key_type: KeyType,
    kp: affinidi_crypto::ml_dsa::KeyPair,
) -> Secret {
    let mut kp = kp.into_parts();
    let mut secret = Secret {
        id: kid.map(str::to_string).unwrap_or_else(random_kid),
        type_: SecretType::Multikey,
        secret_material: SecretMaterial::PrivateKeyMultibase(String::new()),
        private_bytes: std::mem::take(&mut *kp.private_bytes),
        public_bytes: kp.public_bytes,
        key_type,
    };
    let multibase = secret
        .get_private_keymultibase()
        .expect("ML-DSA seeds have a registered private-key multicodec");
    secret.secret_material = SecretMaterial::PrivateKeyMultibase(multibase);
    secret
}

impl Secret {
    /// Creates a random ML-DSA-44 signing key pair.
    /// `kid`: Key ID, if none specified a random value is assigned.
    /// `seed`: Optional 32-byte seed (xi) for deterministic generation.
    pub fn generate_ml_dsa_44(kid: Option<&str>, seed: Option<&[u8; 32]>) -> Self {
        let kp = affinidi_crypto::ml_dsa::generate_ml_dsa_44(seed);
        ml_dsa_secret(kid, KeyType::MlDsa44, kp)
    }

    /// Creates a random ML-DSA-65 signing key pair.
    pub fn generate_ml_dsa_65(kid: Option<&str>, seed: Option<&[u8; 32]>) -> Self {
        let kp = affinidi_crypto::ml_dsa::generate_ml_dsa_65(seed);
        ml_dsa_secret(kid, KeyType::MlDsa65, kp)
    }

    /// Creates a random ML-DSA-87 signing key pair.
    pub fn generate_ml_dsa_87(kid: Option<&str>, seed: Option<&[u8; 32]>) -> Self {
        let kp = affinidi_crypto::ml_dsa::generate_ml_dsa_87(seed);
        ml_dsa_secret(kid, KeyType::MlDsa87, kp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_crypto::ml_dsa::ParameterSet;
    use serde_json::json;

    /// An AKP JWK (RFC 9964) round-trips through `Secret` for every
    /// parameter set, and the secret it loads is the generated one.
    #[test]
    fn akp_jwk_round_trips_for_every_parameter_set() {
        for set in ParameterSet::ALL {
            let seed = [12u8; 32];
            let generated = match set {
                ParameterSet::MlDsa44 => Secret::generate_ml_dsa_44(Some("k"), Some(&seed)),
                ParameterSet::MlDsa65 => Secret::generate_ml_dsa_65(Some("k"), Some(&seed)),
                _ => Secret::generate_ml_dsa_87(Some("k"), Some(&seed)),
            };
            let jwk = generated.to_ml_dsa_jwk().unwrap();
            let value = serde_json::to_value(&jwk).unwrap();
            assert_eq!(value["kty"], "AKP");
            assert_eq!(value["alg"], set.alg());

            let loaded = Secret::from_jwk_value("did:example:1#k", &value).unwrap();
            assert_eq!(loaded.get_key_type(), set.key_type(), "{set}");
            assert_eq!(loaded.get_private_bytes(), seed.as_slice(), "{set}");
            assert_eq!(
                loaded.get_public_bytes(),
                generated.get_public_bytes(),
                "{set}"
            );
            assert_eq!(
                loaded.get_public_keymultibase().unwrap(),
                generated.get_public_keymultibase().unwrap()
            );

            // The serde round trip every secret store performs.
            let text = serde_json::to_string(&loaded).unwrap();
            let restored: Secret = serde_json::from_str(&text).unwrap();
            assert_eq!(restored.get_public_bytes(), generated.get_public_bytes());
            assert_eq!(restored.get_key_type(), set.key_type());
        }
    }

    fn akp_value(set: ParameterSet, seed: [u8; 32]) -> serde_json::Value {
        serde_json::to_value(affinidi_crypto::ml_dsa::private_jwk(set, &seed)).unwrap()
    }

    #[test]
    fn akp_jwk_with_a_wrong_seed_length_is_refused() {
        let mut value = akp_value(ParameterSet::MlDsa65, [1u8; 32]);
        value["priv"] = json!(BASE64_URL_SAFE_NO_PAD.encode([1u8; 31]));
        let err = Secret::from_jwk_value("k", &value).expect_err("31-byte seed");
        assert!(err.to_string().contains("32-byte"), "{err}");
    }

    #[test]
    fn akp_jwk_whose_alg_does_not_match_the_key_is_refused() {
        let mut value = akp_value(ParameterSet::MlDsa65, [1u8; 32]);
        for alg in ["ML-DSA-44", "ML-DSA-87"] {
            value["alg"] = json!(alg);
            Secret::from_jwk_value("k", &value).expect_err("alg mismatch");
        }
    }

    /// A public AKP JWK is not a secret: it carries no seed.
    #[test]
    fn akp_jwk_without_priv_is_not_a_secret() {
        let mut value = akp_value(ParameterSet::MlDsa44, [1u8; 32]);
        value.as_object_mut().unwrap().remove("priv");
        Secret::from_jwk_value("k", &value).expect_err("no seed");
    }

    #[test]
    fn to_ml_dsa_jwk_is_refused_for_other_keys() {
        let secret = Secret::generate_ed25519(None, Some(&[1u8; 32]));
        secret.to_ml_dsa_jwk().expect_err("Ed25519 has no AKP JWK");
    }

    #[test]
    fn generate_ml_dsa_44_deterministic() {
        let a = Secret::generate_ml_dsa_44(Some("k1"), Some(&[1u8; 32]));
        let b = Secret::generate_ml_dsa_44(Some("k1"), Some(&[1u8; 32]));
        assert_eq!(a.public_bytes, b.public_bytes);
        assert_eq!(a.private_bytes.len(), 32);
        assert_eq!(a.public_bytes.len(), 1312);
    }

    /// A generated ML-DSA secret survives the serde round-trip that every
    /// on-disk secret store performs.
    ///
    /// This is the check the generators previously had no way to pass: they
    /// left `secret_material` empty, so `to_string` wrote
    /// `"privateKeyMultibase": ""` and the read back failed in
    /// `Secret::from_multibase`. The seed was not corrupted — it was simply
    /// never written, and the loss only showed up on the next process start.
    #[test]
    fn ml_dsa_secret_survives_a_serde_round_trip() {
        for (label, original) in [
            (
                "44",
                Secret::generate_ml_dsa_44(Some("k1"), Some(&[7u8; 32])),
            ),
            (
                "65",
                Secret::generate_ml_dsa_65(Some("k2"), Some(&[8u8; 32])),
            ),
            (
                "87",
                Secret::generate_ml_dsa_87(Some("k3"), Some(&[9u8; 32])),
            ),
        ] {
            let json = serde_json::to_string(&original)
                .unwrap_or_else(|e| panic!("ML-DSA-{label} failed to serialise: {e}"));

            // The private half must actually be in the JSON.
            assert!(
                !json.contains(r#""privateKeyMultibase":"""#),
                "ML-DSA-{label} serialised an empty private key: {json}"
            );

            let restored: Secret = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("ML-DSA-{label} failed to deserialise: {e}"));

            assert_eq!(restored.id, original.id, "ML-DSA-{label} kid");
            assert_eq!(
                restored.private_bytes, original.private_bytes,
                "ML-DSA-{label} seed"
            );
            // The key type is carried only by the multicodec prefix of the
            // private-key string, so this asserts the prefix survived too.
            assert_eq!(
                restored.key_type, original.key_type,
                "ML-DSA-{label} key type"
            );
            assert_eq!(
                restored.public_bytes, original.public_bytes,
                "ML-DSA-{label} public key re-derived from the seed"
            );
        }
    }
}
